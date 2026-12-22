//! `starmole/exchange/1`: signing in at an auth service. A machine shows a proof of some
//! kind, the auth service runs a verifier for that kind, and the two talk until the
//! verifier says what the machine is worth or refuses. The machine then gets a certificate
//! from the auth service, within the limits the network key gave it.
//!
//! Any key may connect: the proof is what counts. The certificate is always for the key
//! that connected.

use std::process::Stdio;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::EndpointId;
use crate::cert::Chain;
use crate::config::ServiceHint;
use crate::framing::{read_frame, write_frame};
use crate::network::NetworkId;
use crate::network_policy::NetworkPolicy;
use crate::sshkey::{is_certificate, openssh_public_key};

pub const ALPN: &[u8] = b"starmole/exchange/1";

/// Opens a sign-in.
#[derive(Debug, Serialize, Deserialize)]
pub struct Hello {
    pub network: NetworkId,
    /// The kind of proof, like `ssh`.
    pub kind: String,
    /// The proof itself, if the machine brings one. Some kinds ask for everything they
    /// need during the conversation instead.
    pub proof: String,
    /// The machine's host name, for a name when it has none and the verifier gives none.
    pub host: Option<String>,
}

impl Hello {
    /// A sign-in from this machine.
    pub fn new(network: NetworkId, kind: String, proof: String) -> Self {
        Self {
            network,
            kind,
            proof,
            host: crate::naming::this_host(),
        }
    }
}

/// [`Hello`] as builds before `host` sent it.
#[derive(Debug, Deserialize)]
pub struct OlderHello {
    network: NetworkId,
    kind: String,
    proof: String,
}

impl From<OlderHello> for Hello {
    fn from(older: OlderHello) -> Self {
        Self {
            network: older.network,
            kind: older.kind,
            proof: older.proof,
            host: None,
        }
    }
}

/// What the auth service says next.
#[derive(Debug, Serialize, Deserialize)]
pub enum Step {
    /// Something to show the person signing in.
    Show(String),
    /// A question for them; the machine replies with an [`Answer`].
    Ask {
        text: String,
        secret: bool,
    },
    Done(Box<Chain>),
    Refused(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Answer(pub String);

/// Signs in on `stream`, showing what the auth service says with `show` and getting answers
/// to its questions from `ask`. Returns the certificate it hands out.
pub async fn sign_in<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    hello: &Hello,
    mut show: impl FnMut(&str),
    mut ask: impl FnMut(&str, bool) -> Result<String>,
) -> Result<Chain> {
    write_frame(stream, hello).await?;
    loop {
        match read_frame(stream).await? {
            Some(Step::Show(text)) => show(&text),
            Some(Step::Ask { text, secret }) => {
                write_frame(stream, &Answer(ask(&text, secret)?)).await?;
            }
            Some(Step::Done(chain)) => return Ok(*chain),
            Some(Step::Refused(why)) => bail!("sign-in refused: {why}"),
            None => bail!("the auth service closed the stream before answering"),
        }
    }
}

/// The auth service to sign in at and the kind of proof to show it: the first service that
/// takes `with` if given, `ssh` when `proof` is an SSH certificate and the service takes
/// those, or else the first kind it takes. The services are those `policy` names. `hint`,
/// from config, only counts while there's no policy.
pub fn pick(
    policy: Option<&NetworkPolicy>,
    hint: Option<&ServiceHint>,
    with: Option<&str>,
    proof: &str,
) -> Option<(EndpointId, String)> {
    let services: Vec<_> = match policy {
        Some(policy) => {
            let auth = policy.body().auth.iter();
            auth.map(|s| (s.node, &s.kinds)).collect()
        }
        None => hint.iter().map(|s| (s.node, &s.kinds)).collect(),
    };
    let (node, kinds) = services
        .into_iter()
        .find(|(_, kinds)| with.is_none_or(|kind| kinds.iter().any(|k| k == kind)))?;
    let takes_ssh = kinds.iter().any(|kind| kind == "ssh");
    let kind = match with {
        Some(kind) => kind,
        None if takes_ssh && is_certificate(proof) => "ssh",
        None => kinds.first()?,
    };
    Some((node, kind.to_string()))
}

/// Runs `[credential] helper` with `node`'s key as an OpenSSH public key on stdin and
/// `STARMOLE_NODE_ID` and `STARMOLE_NETWORK` set, and returns what it prints.
pub async fn run_helper(
    helper: &str,
    node: &EndpointId,
    network: Option<NetworkId>,
) -> Result<String> {
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(helper)
        .env("STARMOLE_NODE_ID", node.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Some(network) = network {
        command.env("STARMOLE_NETWORK", network.to_string());
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("running the credential helper `{helper}`"))?;
    let key = format!("{}\n", openssh_public_key(node, "starmole"));
    let mut stdin = child.stdin.take().expect("stdin is piped");
    // A helper that doesn't read stdin may have exited already; that's fine.
    let _ = stdin.write_all(key.as_bytes()).await;
    drop(stdin);
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        bail!("the credential helper failed ({})", output.status);
    }
    let text =
        String::from_utf8(output.stdout).context("the credential helper printed non-text")?;
    if text.trim().is_empty() {
        bail!("the credential helper printed nothing");
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretKey;
    use crate::cert::{self, Cert, CertBody, Claims, IssuerLimits};
    use crate::network_policy::{AuthService, PolicyBody};

    /// A network policy naming an auth service for each of `kinds`.
    fn policy(kinds: &[&str]) -> NetworkPolicy {
        let key = SecretKey::generate();
        let network = NetworkId::new(key.public());
        let service = |kind: &&str| {
            let node = SecretKey::generate().public();
            let claims = Claims::Issuer(IssuerLimits::default());
            let body = CertBody::new(network, key.public(), node, cert::now(), 3_600, claims);
            AuthService {
                node,
                kinds: vec![kind.to_string()],
                cert: Cert::sign(body, &key).unwrap(),
            }
        };
        let body = PolicyBody {
            network,
            version: 1,
            needs_format: 1,
            auth: kinds.iter().map(service).collect(),
            require_sign_in: None,
            rules: Vec::new(),
        };
        NetworkPolicy::sign(body, &key).unwrap()
    }

    #[test]
    fn the_service_in_config_counts_until_there_is_a_policy() {
        let hint = ServiceHint {
            node: SecretKey::generate().public(),
            kinds: vec!["machine".into(), "oidc".into()],
            addrs: Vec::new(),
        };
        let at = |kind: &str| Some((hint.node, kind.to_string()));
        assert_eq!(pick(None, Some(&hint), None, "proof"), at("machine"));
        assert_eq!(pick(None, Some(&hint), Some("oidc"), "proof"), at("oidc"));
        assert_eq!(pick(None, Some(&hint), Some("ssh"), "proof"), None);
        assert_eq!(pick(None, None, None, "proof"), None);

        let named = policy(&["ssh", "oidc"]);
        let auth = &named.body().auth;
        assert_eq!(
            pick(Some(&named), Some(&hint), Some("oidc"), "proof"),
            Some((auth[1].node, "oidc".into()))
        );
        assert_eq!(
            pick(Some(&named), Some(&hint), Some("machine"), "proof"),
            None
        );
        let none = policy(&[]);
        assert_eq!(
            pick(Some(&none), Some(&hint), None, "proof"),
            None,
            "removed"
        );
    }

    #[tokio::test]
    async fn the_helper_gets_the_key_and_its_output_is_the_credential() {
        let node = SecretKey::generate().public();
        let network = NetworkId::new(SecretKey::generate().public());
        let key = run_helper("cat", &node, None).await.unwrap();
        assert_eq!(key, format!("{}\n", openssh_public_key(&node, "starmole")));
        let env = run_helper(
            "echo \"$STARMOLE_NODE_ID $STARMOLE_NETWORK\"",
            &node,
            Some(network),
        );
        assert_eq!(env.await.unwrap(), format!("{node} {network}\n"));
        let failed = run_helper("cat >/dev/null; exit 3", &node, None).await;
        assert!(failed.unwrap_err().to_string().contains("failed"));
        let silent = run_helper("true", &node, None).await;
        assert!(silent.unwrap_err().to_string().contains("nothing"));
    }
}
