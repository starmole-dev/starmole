//! `x net sign`, `x cert install` and `x cert show`.

use std::io::Read;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use ipnet::IpNet;
use tailormesh_core::cert::{self, Cert, CertBody, Chain, Claims, Member, Revocations};
use tailormesh_core::config::ConfigDir;
use tailormesh_core::network::NetworkId;
use tailormesh_core::{EndpointId, keyfile};

/// Claims for a member certificate, signed with the network key.
#[derive(Args)]
pub struct SignArgs {
    /// Node id to certify
    node: EndpointId,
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
    /// Lifetime: 30d, 12h, 15m or seconds
    #[arg(long, default_value = "30d", value_parser = parse_duration)]
    ttl: u64,
}

#[derive(Subcommand)]
pub enum CertCommand {
    /// Verify a certificate for this node and install it
    Install {
        /// The certificate text from `x net sign`, or - for stdin
        cert: String,
    },
    /// Show the installed certificate, or the one given
    Show {
        /// Certificate text, or - for stdin
        cert: Option<String>,
    },
}

pub fn sign(dir: &ConfigDir, args: SignArgs) -> Result<()> {
    let path = dir.network_key();
    if !path.exists() {
        bail!(
            "no network key at {}; sign on the machine that ran `x net init`",
            path.display()
        );
    }
    let key = keyfile::read(&path)?;
    let network = NetworkId::new(key.public());
    let member = Member {
        name: args.name,
        tags: args.tags,
        user: args.user,
        groups: args.groups,
        ipv4: args.ipv4,
        routes: args.routes,
    };
    let body = CertBody::new(
        network,
        key.public(),
        args.node,
        cert::now(),
        args.ttl,
        Claims::Member(member),
    );
    let chain = Chain {
        member: Cert::sign(body, &key)?,
        issuer: None,
    };
    eprint!("{}", describe(&chain));
    eprintln!("install on the node with: x cert install <text>");
    println!("{}", chain.to_text());
    Ok(())
}

pub fn run(dir: &ConfigDir, command: CertCommand) -> Result<()> {
    match command {
        CertCommand::Install { cert } => install(dir, &cert),
        CertCommand::Show { cert } => show(dir, cert.as_deref()),
    }
}

fn install(dir: &ConfigDir, text: &str) -> Result<()> {
    let chain = Chain::from_text(&read_arg(text)?)?;
    let me = super::load_identity(dir)?.public();
    let network = dir
        .load_config()?
        .network
        .id
        .context("set [network] id in config.toml before installing a certificate")?;
    chain
        .verify(&network, &me, cert::now(), &Revocations::new(network))
        .context("the certificate doesn't verify for this node and network")?;
    let path = dir.cert_file();
    std::fs::write(&path, format!("{}\n", chain.to_text()))
        .with_context(|| format!("writing {}", path.display()))?;
    print!("{}", describe(&chain));
    eprintln!(
        "installed {}; run `x reload` if the daemon is running",
        path.display()
    );
    Ok(())
}

fn show(dir: &ConfigDir, text: Option<&str>) -> Result<()> {
    let text = match text {
        Some(text) => read_arg(text)?,
        None => {
            let path = dir.cert_file();
            std::fs::read_to_string(&path).with_context(|| {
                format!("no certificate at {}; see `x cert install`", path.display())
            })?
        }
    };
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
    let now = cert::now();
    let expiry = if now >= body.not_after {
        format!("expired {} ago", human(now - body.not_after))
    } else {
        format!("in {}", human(body.not_after - now))
    };
    line("expires", expiry);
    out
}

/// A duration like `29d 23h`, `5h 12m` or `40s`.
fn human(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs / 3_600 % 24, secs / 60 % 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{secs}s"),
        (0, 0, m) => format!("{m}m"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

/// `30d`, `12h`, `15m`, `45s` or plain seconds.
fn parse_duration(text: &str) -> Result<u64, String> {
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
