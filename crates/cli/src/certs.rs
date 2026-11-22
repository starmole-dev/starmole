//! `starmole net sign`, `starmole net sign-issuer`, `starmole invite`, `starmole join`, `starmole revoke`, `starmole login`, `starmole cert install` and `starmole cert show`.

use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use ipnet::IpNet;
use starmole::ipc::{self, Request, Response};
use starmole_core::cert::{self, Cert, CertBody, Chain, Claims, IssuerLimits, Member, Revocations};
use starmole_core::config::ConfigDir;
use starmole_core::enroll::InviteSpec;
use starmole_core::install::{self, Installed};
use starmole_core::network::NetworkId;
use starmole_core::sshcert::{SshCert, openssh_public_key};
use starmole_core::{EndpointId, SecretKey, keyfile};
use tokio::io::AsyncWriteExt;

use crate::ThisNode;

/// What a member certificate says about a node.
#[derive(Args)]
pub struct ClaimArgs {
    /// The node's name in the network
    #[arg(long)]
    name: String,
    /// Machine tags, e.g. server,prod
    #[arg(long, value_delimiter = ',')]
    tags: Vec<String>,
    /// The person behind the node
    #[arg(long)]
    user: Option<String>,
    /// The person's groups
    #[arg(long, value_delimiter = ',')]
    groups: Vec<String>,
    /// IPv4 address on the tun device
    #[arg(long)]
    ipv4: Option<Ipv4Addr>,
    /// A subnet the node may advertise (repeatable)
    #[arg(long = "route")]
    routes: Vec<IpNet>,
}

impl ClaimArgs {
    fn into_member(self) -> Member {
        Member {
            name: self.name,
            tags: self.tags,
            user: self.user,
            groups: self.groups,
            ipv4: self.ipv4,
            routes: self.routes,
        }
    }
}

/// A member certificate for a node, signed with the network key.
#[derive(Args)]
pub struct SignArgs {
    /// Node id to certify [default: this node]
    node: Option<EndpointId>,
    #[command(flatten)]
    claims: ClaimArgs,
    /// Lifetime: 30d, 12h, 15m or seconds
    #[arg(long, default_value = "30d", value_parser = parse_duration)]
    ttl: u64,
}

/// An issuer certificate: lets a node invite and renew members within limits.
#[derive(Args)]
pub struct SignIssuerArgs {
    /// Node id of the issuer
    node: EndpointId,
    #[command(flatten)]
    limits: LimitArgs,
}

/// A new auth service.
#[derive(Args)]
pub struct AuthAddArgs {
    /// Node name or id
    node: String,
    /// Kinds of proof it takes, like ssh
    #[arg(long, value_delimiter = ',', required = true)]
    kinds: Vec<String>,
    #[command(flatten)]
    limits: LimitArgs,
}

/// What an issuer may sign, and how long its own certificate lasts.
#[derive(Args)]
pub struct LimitArgs {
    /// Tags it may grant; a trailing * matches by prefix, e.g. server-*
    #[arg(long, value_delimiter = ',')]
    tags: Vec<String>,
    /// Groups it may grant
    #[arg(long, value_delimiter = ',')]
    groups: Vec<String>,
    /// Whether it may name users
    #[arg(long)]
    users: bool,
    /// Networks member IPv4 addresses and routes must fall within (repeatable)
    #[arg(long = "net")]
    nets: Vec<IpNet>,
    /// Longest member certificate it may sign
    #[arg(long, default_value = "30d", value_parser = parse_duration)]
    max_ttl: u64,
    /// Lifetime of the issuer certificate itself
    #[arg(long, default_value = "365d", value_parser = parse_duration)]
    ttl: u64,
}

impl LimitArgs {
    pub fn into_limits(self) -> (IssuerLimits, u64) {
        let limits = IssuerLimits {
            max_ttl: self.max_ttl,
            tags: self.tags,
            groups: self.groups,
            users: self.users,
            nets: self.nets,
        };
        (limits, self.ttl)
    }
}

/// An invite for a new node, redeemed with `starmole join`.
#[derive(Args)]
pub struct InviteArgs {
    #[command(flatten)]
    claims: ClaimArgs,
    /// Certificate lifetime, renewed at two thirds: 30d, 12h, 15m or seconds
    #[arg(long, default_value = "30d", value_parser = parse_duration)]
    ttl: u64,
    /// How long the invite can be redeemed
    #[arg(long, default_value = "1h", value_parser = parse_duration)]
    expires: u64,
    /// Give the name to the new node, taking it from the node that has it
    #[arg(long)]
    replace: bool,
}

#[derive(Subcommand)]
pub enum CertCommand {
    /// Verify a certificate for this node and install it: from `starmole net sign`, an issuer
    /// certificate, or an OpenSSH certificate for the key `starmole id --ssh` prints
    Install {
        /// The certificate text, or - for stdin
        cert: String,
    },
    /// Show the installed certificate, or the one given
    Show {
        /// Certificate text, or - for stdin
        cert: Option<String>,
    },
}

/// The network key, which only the machine that ran `starmole net init` has.
fn network_key(dir: &ConfigDir) -> Result<SecretKey> {
    let path = dir.network_key();
    if !path.exists() {
        bail!(
            "no network key at {}; sign on the machine that ran `starmole net init`",
            path.display()
        );
    }
    keyfile::read(&path)
}

pub fn sign(dir: &ConfigDir, args: SignArgs) -> Result<()> {
    let key = network_key(dir)?;
    let network = NetworkId::new(key.public());
    let node = match args.node {
        Some(node) => node,
        None => super::load_identity(dir)?.public(),
    };
    let body = CertBody::new(
        network,
        key.public(),
        node,
        cert::now(),
        args.ttl,
        Claims::Member(args.claims.into_member()),
    );
    let chain = Chain {
        member: Cert::sign(body, &key)?,
        issuer: None,
    };
    eprint!("{}", describe(&chain));
    eprintln!("install on the node with: starmole cert install <text>");
    println!("{}", chain.to_text());
    Ok(())
}

/// Asks the daemon, which must hold the network key, for an invite.
pub async fn invite(socket: &Path, args: InviteArgs) -> Result<()> {
    let spec = InviteSpec {
        member: args.claims.into_member(),
        cert_ttl: args.ttl,
        token_ttl: args.expires,
        replace: args.replace,
    };
    let name = spec.member.name.clone();
    match ipc::request(socket, &Request::Invite(spec)).await? {
        Response::Invite(token) => {
            eprintln!(
                "invite for {name}, valid {}; on the new node run:",
                human(args.expires)
            );
            eprint!("  starmole join ");
            println!("{token}");
            Ok(())
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

/// Asks the daemon, which must hold the network key, to revoke a node.
pub async fn revoke(socket: &Path, node: &str) -> Result<()> {
    let request = Request::Revoke { node: node.into() };
    match ipc::request(socket, &request).await? {
        Response::Revoked { node } => {
            println!("revoked {node}");
            eprintln!("members drop it as the revocation list spreads, within minutes");
            Ok(())
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

/// Redeems an invite through the daemon.
pub async fn join(socket: &Path, token: &str) -> Result<()> {
    let token = read_arg(token)?;
    let request = Request::Join { token };
    match ipc::request(socket, &request).await? {
        Response::Joined { network, name } => {
            println!("joined network {network} as {name}");
            eprintln!("let peers in with [[allow]] rules in config.toml, then `starmole reload`");
            Ok(())
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

/// Makes a node an auth service through the daemon holding the network key.
pub async fn auth_add(socket: &Path, args: AuthAddArgs) -> Result<()> {
    let (limits, ttl) = args.limits.into_limits();
    let request = Request::AuthAdd {
        node: args.node,
        kinds: args.kinds,
        limits,
        ttl,
    };
    show_policy(socket, request).await
}

/// Sends `request` and prints the network policy that comes back.
pub async fn show_policy(socket: &Path, request: Request) -> Result<()> {
    let policy = match ipc::request(socket, &request).await? {
        Response::Policy(Some(policy)) => policy,
        Response::Policy(None) => {
            println!("no network policy yet");
            return Ok(());
        }
        other => bail!("unexpected response: {other:?}"),
    };
    println!("network policy version {}", policy.body.version);
    if policy.body.auth.is_empty() {
        println!("no auth services");
    }
    for service in &policy.body.auth {
        println!("\nauth service, takes {}", service.kinds.join(", "));
        print!("{}", describe_issuer(&service.cert));
    }
    Ok(())
}

/// Signs an issuer cert: `node` may then invite and renew members within the limits.
pub fn sign_issuer(dir: &ConfigDir, args: SignIssuerArgs) -> Result<()> {
    let key = network_key(dir)?;
    let (limits, ttl) = args.limits.into_limits();
    let body = CertBody::new(
        NetworkId::new(key.public()),
        key.public(),
        args.node,
        cert::now(),
        ttl,
        Claims::Issuer(limits),
    );
    let cert = Cert::sign(body, &key)?;
    eprint!("{}", describe_issuer(&cert));
    eprintln!("install on the issuer with: starmole cert install <text>");
    println!("{}", cert.to_issuer_text());
    Ok(())
}

pub async fn run(dir: &ConfigDir, socket: &Path, command: CertCommand) -> Result<()> {
    match command {
        CertCommand::Install { cert } => {
            let text = read_arg(&cert)?;
            let node = super::this_node(dir, socket).await?;
            install_text(dir, socket, &node, &text).await
        }
        CertCommand::Show { cert } => show(dir, cert.as_deref()),
    }
}

/// Runs `[credential] helper` and installs the credential it prints.
pub async fn login(dir: &ConfigDir, socket: &Path) -> Result<()> {
    let helper = match dir.load_config()?.credential.helper {
        Some(helper) => helper,
        // Someone next to a system daemon may have no config of their own.
        None => ConfigDir::system()
            .load_config()
            .ok()
            .and_then(|system| system.credential.helper)
            .context("no [credential] helper in config.toml")?,
    };
    let node = super::this_node(dir, socket).await?;
    let text = run_helper(&helper, &node.id, node.network).await?;
    install_text(dir, socket, &node, &text).await
}

/// Installs the credential in `text` here when this node's identity is at hand, otherwise
/// through the daemon, as for a user next to a daemon running as root.
async fn install_text(dir: &ConfigDir, socket: &Path, node: &ThisNode, text: &str) -> Result<()> {
    if node.local {
        let (installed, path) = install::install(dir, text, &node.id, node.network)?;
        report(dir, &installed, &path);
        eprintln!("a running daemon picks it up within a few seconds");
        return Ok(());
    }
    let request = Request::Install {
        text: text.to_string(),
    };
    match ipc::request(socket, &request).await? {
        Response::Installed { path } => {
            report(dir, &install::parse(text)?, Path::new(&path));
            Ok(())
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

/// Runs `helper` with this node's key on stdin and returns what it prints.
async fn run_helper(helper: &str, node: &EndpointId, network: Option<NetworkId>) -> Result<String> {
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

/// Prints what was installed and where.
fn report(dir: &ConfigDir, installed: &Installed, path: &Path) {
    let description = match installed {
        Installed::Chain(chain) => describe(chain),
        Installed::Issuer(cert) => describe_issuer(cert),
        Installed::Ssh(cert) => describe_ssh(cert),
    };
    print!("{description}");
    eprintln!("installed {}", path.display());
    if matches!(installed, Installed::Ssh(_)) && dir.cert_file().exists() {
        eprintln!(
            "note: {} is used instead while it's valid",
            dir.cert_file().display()
        );
    }
}

fn show(dir: &ConfigDir, text: Option<&str>) -> Result<()> {
    let text = match text {
        Some(text) => read_arg(text)?,
        None => {
            let (path, ssh_path) = (dir.cert_file(), dir.ssh_cert_file());
            let path = if !path.exists() && ssh_path.exists() {
                ssh_path
            } else {
                path
            };
            std::fs::read_to_string(&path).with_context(|| {
                format!(
                    "no certificate at {}; see `starmole cert install`",
                    path.display()
                )
            })?
        }
    };
    if SshCert::looks_like(&text) {
        return show_ssh(dir, &text);
    }
    if cert::is_issuer_text(&text) {
        print!("{}", describe_issuer(&Cert::from_issuer_text(&text)?));
        return Ok(());
    }
    let chain = Chain::from_text(&text)?;
    print!("{}", describe(&chain));
    let me = super::load_identity(dir).ok().map(|k| k.public());
    let network = dir.load_config().ok().and_then(|c| c.network.id);
    if let (Some(me), Some(network)) = (me, network) {
        match chain.verify(&network, &me, cert::now(), &Revocations::new(network)) {
            Ok(_) => println!("valid     for this node"),
            Err(e) => println!("invalid   for this node: {e}"),
        }
    }
    Ok(())
}

fn show_ssh(dir: &ConfigDir, text: &str) -> Result<()> {
    let cert = SshCert::from_openssh(text)?;
    print!("{}", describe_ssh(&cert));
    if let Ok(key) = super::load_identity(dir) {
        let state = match (
            cert.subject() == Some(key.public()),
            cert.valid_before() > cert::now(),
        ) {
            (false, _) => "for another node",
            (true, false) => "expired",
            (true, true) => "for this node",
        };
        println!("{:<10} {state}", "key");
    }
    Ok(())
}

fn describe_ssh(cert: &SshCert) -> String {
    [
        ("ssh cert", cert.key_id().to_string()),
        ("principals", cert.principals().join(", ")),
        ("signed by", cert.ca_fingerprint()),
        ("expires", expiry(cert.valid_before())),
    ]
    .iter()
    .map(|(label, value)| format!("{label:<10} {value}\n"))
    .collect()
}

/// `-` reads stdin; anything else is the text itself.
fn read_arg(arg: &str) -> Result<String> {
    if arg != "-" {
        return Ok(arg.to_string());
    }
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .context("reading stdin")?;
    Ok(text)
}

fn describe(chain: &Chain) -> String {
    let body = &chain.member.body;
    let mut out = String::new();
    let mut line = |label: &str, value: String| out.push_str(&format!("{label:<9} {value}\n"));
    line("cert", chain.member.id().to_string());
    line("network", body.network.to_string());
    line("node", body.subject.to_string());
    if let Claims::Member(m) = &body.claims {
        line("name", m.name.clone());
        let lists = [("tags", &m.tags), ("groups", &m.groups)];
        for (label, values) in lists.into_iter().filter(|(_, v)| !v.is_empty()) {
            line(label, values.join(", "));
        }
        if let Some(user) = &m.user {
            line("user", user.clone());
        }
        if let Some(ip) = m.ipv4 {
            line("ipv4", ip.to_string());
        }
        if !m.routes.is_empty() {
            let routes: Vec<String> = m.routes.iter().map(ToString::to_string).collect();
            line("routes", routes.join(", "));
        }
    }
    let signer = match &chain.issuer {
        None => "network key".to_string(),
        Some(issuer) => format!("issuer {} ({})", body.issuer.fmt_short(), issuer.id()),
    };
    line("signed by", signer);
    line("expires", expiry(body.not_after));
    out
}

fn describe_issuer(cert: &Cert) -> String {
    let body = &cert.body;
    let mut out = String::new();
    let mut line = |label: &str, value: String| out.push_str(&format!("{label:<9} {value}\n"));
    line("issuer", cert.id().to_string());
    line("network", body.network.to_string());
    line("node", body.subject.to_string());
    if let Claims::Issuer(limits) = &body.claims {
        let none = |v: &[String]| {
            if v.is_empty() {
                "(none)".into()
            } else {
                v.join(", ")
            }
        };
        line("tags", none(&limits.tags));
        line("groups", none(&limits.groups));
        line("users", if limits.users { "yes" } else { "no" }.into());
        let nets: Vec<String> = limits.nets.iter().map(ToString::to_string).collect();
        line("nets", none(&nets));
        line("max ttl", human(limits.max_ttl));
    }
    line("expires", expiry(body.not_after));
    out
}

/// `in 29d 23h`, or `expired 2h 5m ago`.
fn expiry(not_after: u64) -> String {
    let now = cert::now();
    if now >= not_after {
        format!("expired {} ago", human(now - not_after))
    } else {
        format!("in {}", human(not_after - now))
    }
}

/// A duration like `29d 23h`, `5h 12m` or `40s`.
pub(crate) fn human(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs / 3_600 % 24, secs / 60 % 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{secs}s"),
        (0, 0, m) => format!("{m}m"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

/// `30d`, `12h`, `15m`, `45s` or plain seconds.
pub(crate) fn parse_duration(text: &str) -> Result<u64, String> {
    let (number, unit) = match text.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&text[..i], Some(c)),
        _ => (text, None),
    };
    let n: u64 = number
        .parse()
        .map_err(|_| format!("not a duration: {text:?} (try 30d, 12h, 15m)"))?;
    let scale = match unit {
        None | Some('s') => 1,
        Some('m') => 60,
        Some('h') => 3_600,
        Some('d') => 86_400,
        Some(other) => return Err(format!("unknown unit {other:?} (use d, h, m or s)")),
    };
    n.checked_mul(scale)
        .filter(|&secs| secs > 0)
        .ok_or_else(|| format!("duration out of range: {text:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30d"), Ok(30 * 86_400));
        assert_eq!(parse_duration("12h"), Ok(12 * 3_600));
        assert_eq!(parse_duration("15m"), Ok(900));
        assert_eq!(parse_duration("45s"), Ok(45));
        assert_eq!(parse_duration("3600"), Ok(3600));
        for bad in [
            "",
            "d",
            "0",
            "0d",
            "1w",
            "-1d",
            "1.5h",
            "99999999999999999999d",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn human_durations() {
        assert_eq!(human(40), "40s");
        assert_eq!(human(15 * 60 + 5), "15m");
        assert_eq!(human(5 * 3_600 + 12 * 60), "5h 12m");
        assert_eq!(human(29 * 86_400 + 23 * 3_600 + 59), "29d 23h");
    }
}
