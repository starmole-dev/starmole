//! `knit net sign`, `knit net sign-issuer`, `knit invite`, `knit join`, `knit revoke`, `knit cert install` and `knit cert show`.

use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use ipnet::IpNet;
use meshknit_core::cert::{self, Cert, CertBody, Chain, Claims, IssuerLimits, Member, Revocations};
use meshknit_core::config::ConfigDir;
use meshknit_core::enroll::InviteSpec;
use meshknit_core::network::NetworkId;
use meshknit_core::sshcert::SshCert;
use meshknit_core::{EndpointId, SecretKey, keyfile};
use meshknit_daemon::ipc::{self, Request, Response};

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

/// An invite for a new node, redeemed with `knit join`.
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
    /// Verify a certificate for this node and install it: from `knit net sign`, an issuer
    /// certificate, or an OpenSSH certificate for the key `knit id --ssh` prints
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

/// The network key, which only the machine that ran `knit net init` has.
fn network_key(dir: &ConfigDir) -> Result<SecretKey> {
    let path = dir.network_key();
    if !path.exists() {
        bail!(
            "no network key at {}; sign on the machine that ran `knit net init`",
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
    eprintln!("install on the node with: knit cert install <text>");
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
            eprint!("  knit join ");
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
            eprintln!("let peers in with [[allow]] rules in config.toml, then `knit reload`");
            Ok(())
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

/// Signs an issuer cert: `node` may then invite and renew members within the limits.
pub fn sign_issuer(dir: &ConfigDir, args: SignIssuerArgs) -> Result<()> {
    let key = network_key(dir)?;
    let limits = IssuerLimits {
        max_ttl: args.max_ttl,
        tags: args.tags,
        groups: args.groups,
        users: args.users,
        nets: args.nets,
    };
    let body = CertBody::new(
        NetworkId::new(key.public()),
        key.public(),
        args.node,
        cert::now(),
        args.ttl,
        Claims::Issuer(limits),
    );
    let cert = Cert::sign(body, &key)?;
    eprint!("{}", describe_issuer(&cert));
    eprintln!("install on the issuer with: knit cert install <text>");
    println!("{}", cert.to_issuer_text());
    Ok(())
}

pub fn run(dir: &ConfigDir, command: CertCommand) -> Result<()> {
    match command {
        CertCommand::Install { cert } => install(dir, &cert),
        CertCommand::Show { cert } => show(dir, cert.as_deref()),
    }
}

fn install(dir: &ConfigDir, text: &str) -> Result<()> {
    let text = read_arg(text)?;
    let me = super::load_identity(dir)?.public();
    if SshCert::looks_like(&text) {
        return install_ssh(dir, &text, &me);
    }
    let network = dir
        .load_config()?
        .network
        .id
        .context("set [network] id in config.toml before installing a certificate")?;
    if text.trim_start().starts_with(cert::ISSUER_TEXT_PREFIX) {
        let cert = Cert::from_issuer_text(&text)?;
        cert.verify_issuer(&network, &me, cert::now())
            .context("the issuer certificate doesn't verify for this node and network")?;
        let path = dir.issuer_cert();
        std::fs::write(&path, format!("{}\n", cert.to_issuer_text()))
            .with_context(|| format!("writing {}", path.display()))?;
        print!("{}", describe_issuer(&cert));
        eprintln!(
            "installed {}; a running daemon picks it up within a few seconds",
            path.display()
        );
        return Ok(());
    }
    let chain = Chain::from_text(&text)?;
    chain
        .verify(&network, &me, cert::now(), &Revocations::new(network))
        .context("the certificate doesn't verify for this node and network")?;
    dir.save_cert(&chain)?;
    print!("{}", describe(&chain));
    eprintln!(
        "installed {}; a running daemon picks it up within a few seconds",
        dir.cert_file().display()
    );
    Ok(())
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
                    "no certificate at {}; see `knit cert install`",
                    path.display()
                )
            })?
        }
    };
    if SshCert::looks_like(&text) {
        return show_ssh(dir, &text);
    }
    if text.trim_start().starts_with(cert::ISSUER_TEXT_PREFIX) {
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

/// Installs an SSH certificate for this node's key as `ssh.cert`. Whether its CA is
/// trusted is up to each peer's `[network] ssh_ca`, so that isn't checked here.
fn install_ssh(dir: &ConfigDir, text: &str, me: &EndpointId) -> Result<()> {
    let cert = SshCert::from_openssh(text)?;
    if cert.subject() != Some(*me) {
        bail!("the SSH certificate is for another key; sign the one `knit id --ssh` prints");
    }
    if cert.valid_before() <= cert::now() {
        bail!("the SSH certificate has expired");
    }
    let path = dir.ssh_cert_file();
    std::fs::write(&path, format!("{}\n", cert.to_openssh()))
        .with_context(|| format!("writing {}", path.display()))?;
    print!("{}", describe_ssh(&cert));
    eprintln!(
        "installed {}; a running daemon picks it up within a few seconds",
        path.display()
    );
    if dir.cert_file().exists() {
        eprintln!(
            "note: {} is used instead while it's valid",
            dir.cert_file().display()
        );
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
