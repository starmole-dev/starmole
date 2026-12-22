//! Installing a credential for this node from its text form: a certificate chain from the
//! network key, or an issuer certificate.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use crate::cert::{self, Cert, Chain, Revocations};
use crate::config::ConfigDir;
use crate::network::NetworkId;
use crate::sshkey::is_certificate;
use crate::{EndpointId, keyfile};

/// A credential, by kind.
#[derive(Debug)]
#[expect(clippy::large_enum_variant, reason = "there's only ever one")]
pub enum Installed {
    Chain(Chain),
    Issuer(Cert),
}

/// The credential in `text`, if it parses.
pub fn parse(text: &str) -> Result<Installed> {
    if is_certificate(text) {
        bail!(
            "an SSH certificate only counts as proof at an auth service that takes `ssh`; this network has none, or none this machine knows of"
        );
    }
    if cert::is_issuer_text(text) {
        return Ok(Installed::Issuer(Cert::from_issuer_text(text)?));
    }
    Ok(Installed::Chain(Chain::from_text(text)?))
}

/// Checks the credential in `text` is for `me` in `network` and writes it to its file in
/// `dir`, where a running daemon picks it up.
pub fn install(
    dir: &ConfigDir,
    text: &str,
    me: &EndpointId,
    network: Option<NetworkId>,
) -> Result<(Installed, PathBuf)> {
    let now = cert::now();
    let credential = parse(text)?;
    let (path, contents) = match &credential {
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
    keyfile::replace(&path, format!("{contents}\n").as_bytes())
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

        let ssh = "ssh-ed25519-cert-v01@openssh.com AAAA alice\n";
        let err = install(&dir, ssh, &me, None).unwrap_err();
        assert!(err.to_string().contains("auth service"), "{err}");
    }
}
