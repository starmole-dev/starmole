//! `starmole-oidc`: an auth service verifier that signs people in at an OpenID Connect
//! identity provider with the device flow. It shows the person signing in a link and a
//! code, waits while they sign in there, and turns the ID token into a user and groups.
//! The tokens stay on the auth service; the machine signing in never sees them.
//!
//! ```toml
//! [exchange.verifiers]
//! oidc = "starmole-oidc --issuer https://sso.example.com/realms/eng --client-id starmole"
//! ```
//!
//! Reasons the person signing in should hear go back as `refuse`. Anything else, like an
//! unreachable provider or a bad configuration, goes to stderr, which ends up in the auth
//! service's log.

use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Parser;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use url::Url;

/// Signs people in at an OpenID Connect identity provider, for a starmole auth service.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// The identity provider, as its ID tokens name it in `iss`
    #[arg(long)]
    issuer: Url,
    /// The client registered at the provider for starmole, with the device flow allowed
    #[arg(long)]
    client_id: String,
    /// A file holding the client secret, for providers that want one
    #[arg(long)]
    client_secret_file: Option<PathBuf>,
    #[arg(long, default_value = "openid profile")]
    scope: String,
    /// The claim that names the user
    #[arg(long, default_value = "preferred_username")]
    user_claim: String,
    /// The claim with the groups: a list of names, or an object whose keys are the names
    #[arg(long, default_value = "groups")]
    groups_claim: String,
    /// Only let in people in this group. Repeat it for several; any one will do
    #[arg(long = "require-group", value_name = "GROUP")]
    require_groups: Vec<String>,
}

/// Why a sign-in didn't end with claims.
enum Failure {
    /// Something for the person signing in to hear.
    Refuse(String),
    /// Something for whoever runs the auth service.
    Broken(anyhow::Error),
}

impl From<anyhow::Error> for Failure {
    fn from(e: anyhow::Error) -> Self {
        Failure::Broken(e)
    }
}

const CODE_RAN_OUT: &str = "the sign-in code ran out; run starmole login again";

fn refuse<T>(why: impl Into<String>) -> Result<T, Failure> {
    Err(Failure::Refuse(why.into()))
}

fn main() -> ExitCode {
    let args = Args::parse();
    // The first line has the proof, which a device-flow sign-in doesn't need.
    let mut first = String::new();
    if let Err(e) = std::io::stdin().lock().read_line(&mut first) {
        eprintln!("starmole-oidc: reading stdin: {e}");
        return ExitCode::FAILURE;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a tokio runtime");
    match runtime.block_on(sign_in(&args)) {
        Ok(claims) => {
            println!("{}", json!({ "claims": claims }));
            ExitCode::SUCCESS
        }
        Err(Failure::Refuse(why)) => {
            println!("{}", json!({ "refuse": why }));
            ExitCode::SUCCESS
        }
        Err(Failure::Broken(e)) => {
            eprintln!("starmole-oidc: {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Deserialize)]
struct Provider {
    issuer: String,
    device_authorization_endpoint: Option<Url>,
    token_endpoint: Url,
}

#[derive(Deserialize)]
struct Device {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u64,
    #[serde(default = "five")]
    interval: u64,
}

fn five() -> u64 {
    5
}

#[derive(Deserialize)]
struct Tokens {
    id_token: String,
}

#[derive(Deserialize)]
struct OAuthError {
    error: String,
    error_description: Option<String>,
}

async fn sign_in(args: &Args) -> Result<Value, Failure> {
    let secret = match &args.client_secret_file {
        Some(path) => Some(
            std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?
                .trim()
                .to_owned(),
        ),
        None => None,
    };
    must_be_https(&args.issuer)?;
    // reqwest finds the system's trust store, so a provider with a private CA works.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("setting up HTTPS")?;

    let provider = discover(&http, &args.issuer).await?;
    let device_endpoint = provider.device_authorization_endpoint.ok_or_else(|| {
        anyhow!(
            "{} doesn't offer the device flow (no device_authorization_endpoint)",
            args.issuer
        )
    })?;
    must_be_https(&device_endpoint)?;
    must_be_https(&provider.token_endpoint)?;

    let with_client = |request: reqwest::RequestBuilder| match &secret {
        Some(secret) => request.basic_auth(&args.client_id, Some(secret)),
        None => request,
    };
    let response = with_client(http.post(device_endpoint.clone()))
        .form(&[("client_id", &args.client_id), ("scope", &args.scope)])
        .send()
        .await
        .with_context(|| format!("starting a sign-in at {device_endpoint}"))?;
    let device: Device = ok_json(response, &device_endpoint).await?;
    let show = match &device.verification_uri_complete {
        Some(link) => format!(
            "Sign in at {link} and check the code is {}",
            device.user_code
        ),
        None => format!(
            "Sign in at {} with the code {}",
            device.verification_uri, device.user_code
        ),
    };
    println!("{}", json!({ "show": show }));

    let id_token = wait_for_tokens(&http, &with_client, &provider.token_endpoint, device, args)
        .await?
        .id_token;
    claims(&id_token, &provider.issuer, args, now())
}

async fn discover(http: &reqwest::Client, issuer: &Url) -> anyhow::Result<Provider> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.as_str().trim_end_matches('/')
    );
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("fetching {url}"))?;
    let provider: Provider = ok_json(response, &url).await?;
    // Every check on the ID token rests on this: tokens are only taken from the issuer
    // the auth service was told to trust.
    if provider.issuer.trim_end_matches('/') != issuer.as_str().trim_end_matches('/') {
        bail!(
            "{url} says the issuer is {}; --issuer must match it",
            provider.issuer
        );
    }
    Ok(provider)
}

async fn wait_for_tokens(
    http: &reqwest::Client,
    with_client: &impl Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    token_endpoint: &Url,
    device: Device,
    args: &Args,
) -> Result<Tokens, Failure> {
    let deadline = Instant::now() + Duration::from_secs(device.expires_in);
    let mut interval = device.interval;
    loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        if Instant::now() > deadline {
            return refuse(CODE_RAN_OUT);
        }
        let response = with_client(http.post(token_endpoint.clone()))
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", &device.device_code),
                ("client_id", &args.client_id),
            ])
            .send()
            .await
            .with_context(|| format!("asking {token_endpoint} for tokens"))?;
        if response.status().is_success() {
            return Ok(ok_json(response, token_endpoint).await?);
        }
        let status = response.status();
        let error: OAuthError = response
            .json()
            .await
            .with_context(|| format!("{token_endpoint} answered {status}"))?;
        match error.error.as_str() {
            "authorization_pending" => {}
            "slow_down" => interval += 5,
            "access_denied" => return refuse("the sign-in was turned down"),
            "expired_token" => return refuse(CODE_RAN_OUT),
            other => {
                return Err(anyhow!(
                    "{token_endpoint} answered {other}: {}",
                    error.error_description.unwrap_or_default()
                )
                .into());
            }
        }
    }
}

async fn ok_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    from: impl std::fmt::Display,
) -> anyhow::Result<T> {
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        bail!("{from} answered {status}: {body}");
    }
    response
        .json()
        .await
        .with_context(|| format!("reading what {from} answered"))
}

/// Tokens and the endpoints that hand them out must come over TLS, except on this
/// machine, where a test provider may run.
fn must_be_https(url: &Url) -> anyhow::Result<()> {
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() == "https" || (url.scheme() == "http" && local) {
        Ok(())
    } else {
        bail!("{url} isn't https")
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs()
}

/// What the ID token is worth: the user and groups in it.
///
/// The signature isn't checked. The token came straight from the provider's token
/// endpoint over TLS, which OpenID Connect allows in place of the signature (Core 1.0,
/// 3.1.3.7). Issuer, audience and expiry still are.
fn claims(id_token: &str, issuer: &str, args: &Args, now: u64) -> Result<Value, Failure> {
    let payload = id_token
        .split('.')
        .nth(1)
        .context("the ID token isn't a JWT")?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .context("the ID token isn't a JWT")?;
    let token: Map<String, Value> =
        serde_json::from_slice(&payload).context("the ID token isn't a JWT")?;

    if token.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err(anyhow!("the ID token is from another issuer").into());
    }
    let for_us = match token.get("aud") {
        Some(Value::String(aud)) => *aud == args.client_id,
        Some(Value::Array(auds)) => auds.iter().any(|aud| *aud == *args.client_id),
        _ => false,
    };
    if !for_us {
        return Err(anyhow!("the ID token is for another client").into());
    }
    if token
        .get("exp")
        .and_then(Value::as_u64)
        .is_none_or(|exp| exp <= now)
    {
        return Err(anyhow!("the ID token has run out; is this machine's clock right?").into());
    }

    let Some(user) = token
        .get(&args.user_claim)
        .and_then(Value::as_str)
        .filter(|user| !user.is_empty())
    else {
        return refuse(format!(
            "the identity provider didn't say who you are (no {} claim)",
            args.user_claim
        ));
    };
    // Anyone can put any address on an account at many providers.
    if args.user_claim == "email" && token.get("email_verified") != Some(&Value::Bool(true)) {
        return refuse("the identity provider hasn't verified your email address");
    }
    let groups: Vec<&str> = match token.get(&args.groups_claim) {
        None => Vec::new(),
        Some(Value::Array(groups)) => groups.iter().filter_map(Value::as_str).collect(),
        Some(Value::Object(groups)) => groups.keys().map(String::as_str).collect(),
        Some(_) => {
            return Err(anyhow!("the {} claim isn't a list of groups", args.groups_claim).into());
        }
    };
    if !args.require_groups.is_empty()
        && !groups
            .iter()
            .any(|group| args.require_groups.iter().any(|required| required == group))
    {
        return refuse(format!(
            "{user} isn't in {}",
            args.require_groups.join(" or ")
        ));
    }
    Ok(json!({ "user": user, "groups": groups }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "https://sso.example.com/realms/eng";
    const NOW: u64 = 1_800_000_000;

    fn args(extra: &[&str]) -> Args {
        let base = [
            "starmole-oidc",
            "--issuer",
            ISSUER,
            "--client-id",
            "starmole",
        ];
        Args::parse_from(base.iter().chain(extra))
    }

    fn token(claims: Value) -> String {
        let mut all = json!({ "iss": ISSUER, "aud": "starmole", "exp": NOW + 60 });
        all.as_object_mut()
            .unwrap()
            .extend(claims.as_object().unwrap().clone());
        format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(all.to_string()))
    }

    fn worth(claims: Value, extra: &[&str]) -> Result<Value, Failure> {
        super::claims(&token(claims), ISSUER, &args(extra), NOW)
    }

    fn refused(result: Result<Value, Failure>) -> String {
        match result {
            Err(Failure::Refuse(why)) => why,
            Err(Failure::Broken(e)) => panic!("broken, not refused: {e:#}"),
            Ok(claims) => panic!("let in: {claims}"),
        }
    }

    fn broken(result: Result<Value, Failure>) -> String {
        match result {
            Err(Failure::Broken(e)) => format!("{e:#}"),
            Err(Failure::Refuse(why)) => panic!("refused, not broken: {why}"),
            Ok(claims) => panic!("let in: {claims}"),
        }
    }

    #[test]
    fn user_and_groups_from_the_token() {
        let Ok(claims) = worth(
            json!({ "preferred_username": "alice", "groups": ["eng", "ops"] }),
            &[],
        ) else {
            panic!("refused")
        };
        assert_eq!(claims, json!({ "user": "alice", "groups": ["eng", "ops"] }));
    }

    #[test]
    fn an_unverified_email_is_refused() {
        let email = ["--user-claim", "email"];
        for token in [
            json!({ "email": "alice@example.com" }),
            json!({ "email": "alice@example.com", "email_verified": false }),
            json!({ "email": "alice@example.com", "email_verified": "true" }),
        ] {
            assert!(refused(worth(token, &email)).contains("verified"));
        }
    }

    #[test]
    fn groups_can_be_the_keys_of_an_object() {
        // Zitadel lists project roles this way.
        let Ok(claims) = worth(
            json!({
                "email": "alice@example.com",
                "email_verified": true,
                "roles": { "eng": { "123": "example.com" } }
            }),
            &["--user-claim", "email", "--groups-claim", "roles"],
        ) else {
            panic!("refused")
        };
        assert_eq!(
            claims,
            json!({ "user": "alice@example.com", "groups": ["eng"] })
        );
    }

    #[test]
    fn no_groups_claim_means_no_groups() {
        let Ok(claims) = worth(json!({ "preferred_username": "alice" }), &[]) else {
            panic!("refused")
        };
        assert_eq!(claims, json!({ "user": "alice", "groups": [] }));
    }

    #[test]
    fn audience_may_be_a_list() {
        let result = worth(
            json!({ "preferred_username": "alice", "aud": ["account", "starmole"] }),
            &[],
        );
        assert!(result.is_ok());
    }

    #[test]
    fn required_groups() {
        let alice = json!({ "preferred_username": "alice", "groups": ["eng"] });
        let required = ["--require-group", "ops", "--require-group", "eng"];
        assert!(worth(alice.clone(), &required).is_ok());
        assert_eq!(
            refused(worth(alice, &["--require-group", "ops"])),
            "alice isn't in ops"
        );
    }

    #[test]
    fn refuses_without_a_user() {
        assert!(refused(worth(json!({}), &[])).contains("no preferred_username claim"));
        assert!(refused(worth(json!({ "preferred_username": "" }), &[])).contains("who you are"));
    }

    #[test]
    fn tokens_that_dont_check_out() {
        let alice = |extra: Value| {
            let mut claims = json!({ "preferred_username": "alice" });
            claims
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            worth(claims, &[])
        };
        assert!(broken(alice(json!({ "iss": "https://evil.example.com" }))).contains("issuer"));
        assert!(broken(alice(json!({ "aud": "other" }))).contains("another client"));
        assert!(broken(alice(json!({ "aud": ["other"] }))).contains("another client"));
        assert!(broken(alice(json!({ "exp": NOW }))).contains("run out"));
        assert!(broken(alice(json!({ "exp": null }))).contains("run out"));
        assert!(broken(alice(json!({ "groups": "eng" }))).contains("isn't a list"));
        let garbage = super::claims("not a token", ISSUER, &args(&[]), NOW);
        assert!(broken(garbage).contains("JWT"));
    }

    #[test]
    fn only_https_except_on_this_machine() {
        let ok = |url: &str| must_be_https(&url.parse().unwrap()).is_ok();
        assert!(ok("https://sso.example.com"));
        assert!(ok("http://127.0.0.1:8080/realms/eng"));
        assert!(ok("http://localhost:8080"));
        assert!(ok("http://[::1]:8080"));
        assert!(!ok("http://sso.example.com"));
        assert!(!ok("ftp://sso.example.com"));
    }
}
