//! OpenSSH user certificates as proof of who's behind a machine: its starmole key is an ed25519
//! key, so an SSH certificate authority can certify it like any SSH key.

use std::str::FromStr;

use ssh_key::certificate::CertType;
use ssh_key::public::{Ed25519PublicKey, KeyData};
use ssh_key::{Certificate, Fingerprint, HashAlg, PublicKey};
use starmole_core::EndpointId;

/// Why an SSH certificate doesn't count.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SshError {
    #[error("malformed: {0}")]
    Malformed(String),
    #[error("it's for another node")]
    WrongSubject,
    #[error("it's a host certificate")]
    HostCertificate,
    #[error("it isn't valid yet")]
    NotYetValid,
    #[error("it has expired")]
    Expired,
    #[error("it isn't signed by a trusted CA")]
    UntrustedCa,
    #[error("bad signature")]
    BadSignature,
    #[error("it has critical option {0:?}, which starmole can't enforce")]
    UnsupportedOption(String),
}

/// A certificate authority whose user certificates count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCa(Fingerprint);

impl FromStr for SshCa {
    type Err = String;

    /// An OpenSSH public key line, as in `TrustedUserCAKeys`: `ssh-ed25519 AAAA… comment`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let key = PublicKey::from_openssh(s.trim())
            .map_err(|e| format!("not an OpenSSH public key ({e}): {s:?}"))?;
        Ok(Self(key.fingerprint(HashAlg::Sha256)))
    }
}

/// An OpenSSH certificate for a node's endpoint key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCert(Certificate);

/// What a valid certificate says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshClaims {
    pub principals: Vec<String>,
    pub not_after: u64,
}

/// How every certificate for an ed25519 key starts: the type, and base64 of the same type with
/// its length.
const ED25519_CERT: &str =
    "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t";

impl SshCert {
    /// The one-line OpenSSH form, as in an `id_ed25519-cert.pub` file. Only for ed25519 keys,
    /// which all nodes have: ssh-key panics on some made-up types.
    pub fn from_openssh(text: &str) -> Result<Self, SshError> {
        let text = text.trim();
        if !text.starts_with(ED25519_CERT) {
            return Err(SshError::Malformed("not for an ed25519 key".into()));
        }
        Certificate::from_openssh(text)
            .map(Self)
            .map_err(|e| SshError::Malformed(e.to_string()))
    }

    pub fn to_openssh(&self) -> String {
        self.0
            .to_openssh()
            .expect("a parsed certificate encodes again")
    }

    /// The node the certificate is for, if it certifies an ed25519 key.
    pub fn subject(&self) -> Option<EndpointId> {
        match self.0.public_key() {
            KeyData::Ed25519(Ed25519PublicKey(bytes)) => EndpointId::from_bytes(bytes).ok(),
            _ => None,
        }
    }

    /// Checks the certificate for a sign-in by `peer` at `now`: a user certificate for
    /// `peer`'s key, signed by one of `cas`, valid at `now`, with no critical options, since
    /// starmole can't enforce `force-command` or `source-address` the way sshd does.
    pub fn verify(
        &self,
        peer: &EndpointId,
        now: u64,
        cas: &[SshCa],
    ) -> Result<SshClaims, SshError> {
        let cert = &self.0;
        if self.subject() != Some(*peer) {
            return Err(SshError::WrongSubject);
        }
        if cert.cert_type() != CertType::User {
            return Err(SshError::HostCertificate);
        }
        if now < cert.valid_after() {
            return Err(SshError::NotYetValid);
        }
        if now >= cert.valid_before() {
            return Err(SshError::Expired);
        }
        // Who signed comes before the signature, since anyone can sign with a key of their own
        // and checking that costs time.
        let signer = cert.signature_key().fingerprint(HashAlg::Sha256);
        if !cas.iter().any(|ca| ca.0 == signer) {
            return Err(SshError::UntrustedCa);
        }
        cert.validate_at(now, cas.iter().map(|ca| &ca.0))
            .map_err(|_| SshError::BadSignature)?;
        if let Some(option) = cert.critical_options().keys().next() {
            return Err(SshError::UnsupportedOption(option.clone()));
        }
        Ok(SshClaims {
            principals: cert.valid_principals().to_vec(),
            not_after: cert.valid_before(),
        })
    }
}

#[cfg(test)]
mod tests {
    use ssh_key::PrivateKey;
    use ssh_key::certificate::Builder;
    use ssh_key::private::Ed25519Keypair;

    use starmole_core::SecretKey;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn ca(seed: u8) -> (PrivateKey, SshCa) {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]));
        let line = key.public_key().to_openssh().unwrap();
        (key, line.parse().unwrap())
    }

    /// A user certificate from `ca` for `node`, valid an hour either side of [`NOW`].
    fn issue(ca: &PrivateKey, node: &EndpointId, tweak: impl FnOnce(&mut Builder)) -> SshCert {
        issue_as(CertType::User, ca, node, NOW, tweak)
    }

    /// A certificate valid an hour either side of `now`.
    fn issue_as(
        cert_type: CertType,
        ca: &PrivateKey,
        node: &EndpointId,
        now: u64,
        tweak: impl FnOnce(&mut Builder),
    ) -> SshCert {
        let public = KeyData::Ed25519(Ed25519PublicKey(*node.as_bytes()));
        let mut builder = Builder::new([7u8; 16], public, now - 3_600, now + 3_600).unwrap();
        builder.cert_type(cert_type).unwrap();
        builder.key_id("alice@example.com").unwrap();
        builder.valid_principal("dev").unwrap();
        builder.valid_principal("deploy").unwrap();
        tweak(&mut builder);
        SshCert(builder.sign(ca).unwrap())
    }

    fn node() -> EndpointId {
        SecretKey::generate().public()
    }

    #[test]
    fn a_user_certificate_from_a_trusted_ca_verifies() {
        let ((key, ca), node) = (ca(1), node());
        let claims = issue(&key, &node, |_| {})
            .verify(&node, NOW, &[ca])
            .unwrap();
        assert_eq!(claims.principals, ["dev", "deploy"]);
        assert_eq!(claims.not_after, NOW + 3_600);
    }

    /// Anyone may send one, and ssh-key panics on a type without a name.
    #[test]
    fn certificates_for_other_keys_dont_parse() {
        let ((key, _), node) = (ca(1), node());
        let good = issue(&key, &node, |_| {}).to_openssh();
        assert!(SshCert::from_openssh(&format!("{good}\n")).is_ok());
        let (kind, rest) = good.split_once(' ').unwrap();
        let data = rest.split(' ').next().unwrap();
        // The type is in there too, with its length: 36 bytes, 48 digits. This one says
        // "-cert-v01@a" instead.
        let nameless = "AAAACy1jZXJ0LXYwMUBh";
        for text in [
            format!("{kind} {nameless}{}", &data[48..]),
            format!("-cert-v01@a {nameless}{}", &data[48..]),
            format!("-cert-v01@openssh.com {data}"),
            "ssh-ed25519-cert-v01@openssh.com".into(),
            String::new(),
        ] {
            let parsed = SshCert::from_openssh(&text);
            assert!(matches!(parsed, Err(SshError::Malformed(_))), "{text}");
        }
    }

    /// `cert` with its signature changed.
    fn tampered(cert: &SshCert) -> SshCert {
        let line = cert.to_openssh();
        let (kind, data) = line.split_once(' ').unwrap();
        let data = data.split(' ').next().unwrap();
        // The signature is the last 64 bytes, so this is well inside it.
        let at = data.len() - 70;
        let other = if data.as_bytes()[at] == b'A' {
            "B"
        } else {
            "A"
        };
        let data = format!("{}{other}{}", &data[..at], &data[at + 1..]);
        SshCert::from_openssh(&format!("{kind} {data}")).unwrap()
    }

    #[test]
    fn refuses_what_it_should() {
        let ((key, ca), (_, other_ca), node) = (ca(1), ca(2), node());
        let cert = issue(&key, &node, |_| {});
        let trusted = std::slice::from_ref(&ca);
        assert_eq!(
            cert.verify(&self::node(), NOW, trusted),
            Err(SshError::WrongSubject)
        );
        assert_eq!(
            cert.verify(&node, NOW, &[other_ca]),
            Err(SshError::UntrustedCa)
        );
        assert_eq!(cert.verify(&node, NOW, &[]), Err(SshError::UntrustedCa));

        let made_up = tampered(&cert);
        assert_eq!(
            made_up.verify(&node, NOW, trusted),
            Err(SshError::BadSignature)
        );
        assert_eq!(made_up.verify(&node, NOW, &[]), Err(SshError::UntrustedCa));
        assert_eq!(
            cert.verify(&node, NOW + 3_600, trusted),
            Err(SshError::Expired)
        );
        assert_eq!(
            cert.verify(&node, NOW - 3_601, trusted),
            Err(SshError::NotYetValid)
        );

        let host = issue_as(CertType::Host, &key, &node, NOW, |_| {});
        assert!(matches!(
            host.verify(&node, NOW, trusted),
            Err(SshError::HostCertificate)
        ));

        let forced = issue(&key, &node, |b| {
            b.critical_option("force-command", "/bin/true").unwrap();
        });
        assert_eq!(
            forced.verify(&node, NOW, trusted),
            Err(SshError::UnsupportedOption("force-command".into()))
        );
    }

    #[test]
    fn round_trips_as_text() {
        let ((key, _), node) = (ca(1), node());
        let cert = issue(&key, &node, |_| {});
        assert_eq!(SshCert::from_openssh(&cert.to_openssh()).unwrap(), cert);
        assert_eq!(cert.subject(), Some(node));
    }

    #[test]
    fn ca_lines_must_be_public_keys() {
        assert!("ssh-ed25519 nope".parse::<SshCa>().is_err());
    }
}
