//! Installing a credential for this node from its text form: a certificate chain from the
//! network key, an issuer certificate, or an OpenSSH certificate.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use crate::EndpointId;
use crate::cert::{self, Cert, Chain, Revocations};
use crate::config::ConfigDir;
use crate::network::NetworkId;
use crate::sshcert::SshCert;

/// A credential, by kind.
#[derive(Debug)]
pub enum Installed {
    Chain(Chain),
    Issuer(Cert),
    Ssh(SshCert),
}

/// The credential in `text`, if it parses.
pub fn parse(text: &str) -> Result<Installed> {
    if SshCert::looks_like(text) {
        return Ok(Installed::Ssh(SshCert::from_openssh(text)?));
    }
    if text.trim_start().starts_with(cert::ISSUER_TEXT_PREFIX) {
        return Ok(Installed::Issuer(Cert::from_issuer_text(text)?));
    }
    Ok(Installed::Chain(Chain::from_text(text)?))
}

/// Checks the credential in `text` is for `me` in `network` and writes it to its file in
/// `dir`, where a running daemon picks it up. Whether an SSH certificate's CA is trusted is
/// up to each peer's `[network] ssh_ca`, so that isn't checked.
pub fn install(
    dir: &ConfigDir,
    text: &str,
    me: &EndpointId,
    network: Option<NetworkId>,
) -> Result<(Installed, PathBuf)> {
    let now = cert::now();
    let credential = parse(text)?;
    let (path, contents) = match &credential {
        Installed::Ssh(cert) => {
            if cert.subject() != Some(*me) {
                bail!(
                    "the SSH certificate is for another key; sign the one `knit id --ssh` prints"
                );
            }
            if cert.valid_before() <= now {
                bail!("the SSH certificate has expired");
            }
            (dir.ssh_cert_file(), cert.to_openssh())
        }
        Installed::Issuer(cert) => {
            cert.verify_issuer(&need(network)?, me, now)
                .context("the issuer certificate doesn't verify for this node and network")?;
            (dir.issuer_cert(), cert.to_issuer_text())
        }
        Installed::Chain(chain) => {
            let network = need(network)?;
            chain
                .verify(&network, me, now, &Revocations::new(network))
                .context("the certificate doesn't verify for this node and network")?;
            (dir.cert_file(), chain.to_text())
        }
    };
    std::fs::write(&path, format!("{contents}\n"))
        .with_context(|| format!("writing {}", path.display()))?;
    Ok((credential, path))
}

fn need(network: Option<NetworkId>) -> Result<NetworkId> {
    network.context("set [network] id in config.toml before installing a certificate")
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;
    use crate::cert::{CertBody, Claims, Member};

    fn chain(network_key: &SecretKey, node: &SecretKey) -> Chain {
        let body = CertBody::new(
            NetworkId::new(network_key.public()),
            network_key.public(),
            node.public(),
            cert::now() - 60,
            3_600,
            Claims::Member(Member {
                name: "laptop".into(),
                ..Member::default()
            }),
        );
        Chain {
            member: Cert::sign(body, network_key).unwrap(),
            issuer: None,
        }
    }

    #[test]
    fn installs_a_chain_for_this_node_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = ConfigDir::new(tmp.path().to_path_buf());
        let (net, me, other) = (
            SecretKey::generate(),
            SecretKey::generate(),
            SecretKey::generate(),
        );
        let network = Some(NetworkId::new(net.public()));
        let text = chain(&net, &me).to_text();

        assert!(install(&dir, &text, &other.public(), network).is_err());
        assert!(install(&dir, &text, &me.public(), None).is_err());
        assert!(
            install(
                &dir,
                &text,
                &me.public(),
                Some(NetworkId::new(other.public()))
            )
            .is_err()
        );
        assert!(!dir.cert_file().exists());

        let (installed, path) = install(&dir, &text, &me.public(), network).unwrap();
        assert!(matches!(installed, Installed::Chain(_)));
        assert_eq!(path, dir.cert_file());
        assert_eq!(std::fs::read_to_string(path).unwrap(), format!("{text}\n"));
    }

    #[test]
    fn rejects_text_that_isnt_a_credential() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = ConfigDir::new(tmp.path().to_path_buf());
        let me = SecretKey::generate().public();
        assert!(install(&dir, "hello\n", &me, None).is_err());
    }
}
