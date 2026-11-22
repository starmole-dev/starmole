//! `starmole-verify-ssh`: an auth service verifier for SSH certificates. The machine
//! signing in shows an SSH certificate for its own key; if one of the CAs given signed it,
//! its principals become groups, the first one the user, and the starmole certificate
//! lasts no longer than the SSH one.
//!
//! ```toml
//! [exchange.verifiers]
//! ssh = "starmole-verify-ssh --ca /etc/starmole/user_ca.pub"
//! ```
//!
//! It also shows how small a verifier can be: see the protocol in `docs/extending.md`.

use std::io::{BufRead, Write};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::json;
use starmole_core::EndpointId;
use starmole_core::cert;
use starmole_core::sshcert::{SshCa, SshCert};

#[derive(Deserialize)]
struct First {
    proof: String,
}

fn main() -> Result<()> {
    let cas = cas(std::env::args().skip(1))?;
    let peer: EndpointId = std::env::var("STARMOLE_PEER")
        .context("STARMOLE_PEER isn't set; this runs on an auth service")?
        .parse()
        .context("STARMOLE_PEER isn't a node id")?;
    let mut first = String::new();
    std::io::stdin().lock().read_line(&mut first)?;
    let first: First = serde_json::from_str(&first).context("expected {\"proof\": \"...\"}")?;
    let answer = match check(&first.proof, &peer, &cas) {
        Ok(claims) => json!({ "claims": claims }),
        Err(why) => json!({ "refuse": why }),
    };
    writeln!(std::io::stdout(), "{answer}")?;
    Ok(())
}

/// What the SSH certificate in `proof` is worth, or why it's refused.
fn check(proof: &str, peer: &EndpointId, cas: &[SshCa]) -> Result<serde_json::Value, String> {
    let ssh = SshCert::from_openssh(proof).map_err(|_| "the proof isn't an SSH certificate")?;
    let now = cert::now();
    let claims = ssh
        .verify(peer, now, cas)
        .map_err(|e| format!("the SSH certificate doesn't check out: {e}"))?;
    let user = claims
        .principals
        .first()
        .ok_or("the SSH certificate names no principals")?;
    Ok(json!({
        "user": user,
        "groups": claims.principals,
        "ttl": claims.not_after.saturating_sub(now),
    }))
}

/// The CAs in the files after each `--ca`, one OpenSSH public key per line.
fn cas(mut args: impl Iterator<Item = String>) -> Result<Vec<SshCa>> {
    let mut cas = Vec::new();
    while let Some(arg) = args.next() {
        if arg != "--ca" {
            bail!("unknown argument {arg:?}; usage: starmole-verify-ssh --ca FILE [--ca FILE]");
        }
        let path = args.next().context("--ca needs a file")?;
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
        for line in text
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        {
            cas.push(
                line.parse()
                    .map_err(anyhow::Error::msg)
                    .with_context(|| format!("in {path}"))?,
            );
        }
    }
    if cas.is_empty() {
        bail!("no CAs; usage: starmole-verify-ssh --ca FILE [--ca FILE]");
    }
    Ok(cas)
}
