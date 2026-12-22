//! OpenSSH user certificates as credentials: a node's endpoint key is an ed25519 key, so an
//! SSH certificate authority can certify it like any SSH key, and nodes that trust that CA
//! accept the certificate.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ssh_key::certificate::CertType;
use ssh_key::public::{Ed25519PublicKey, KeyData};
use ssh_key::{Certificate, Fingerprint, HashAlg, PublicKey};

use crate::EndpointId;
use crate::cert::CertError;

/// A certificate authority whose user certificates this node accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCa {
    /// The key as written in config.toml, for showing it back.
    text: String,
    fingerprint: Fingerprint,
}

impl SshCa {
    pub fn fingerprint(&self) -> &Fingerprint {
        &self.fingerprint
    }
}

impl FromStr for SshCa {
    type Err = String;

    /// An OpenSSH public key line, as in `TrustedUserCAKeys`: `ssh-ed25519 AAAA… comment`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let key = PublicKey::from_openssh(s.trim())
            .map_err(|e| format!("not an OpenSSH public key ({e}): {s:?}"))?;
        Ok(Self {
            text: s.trim().to_string(),
            fingerprint: key.fingerprint(HashAlg::Sha256),
        })
    }
}

impl fmt::Display for SshCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl<'de> Deserialize<'de> for SshCa {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// An OpenSSH certificate for a node's endpoint key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCert(Certificate);

/// What a valid certificate says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshClaims {
    pub key_id: String,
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
    pub fn from_openssh(text: &str) -> Result<Self, CertError> {
        let text = text.trim();
        if !text.starts_with(ED25519_CERT) {
            return Err(CertError::Malformed(
                "SSH certificate: not for an ed25519 key".into(),
            ));
        }
        Certificate::from_openssh(text)
            .map(Self)
            .map_err(|e| CertError::Malformed(format!("SSH certificate: {e}")))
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

    /// Unix time it became valid.
    pub fn valid_after(&self) -> u64 {
        self.0.valid_after()
    }

    /// Unix time it stops being valid.
    pub fn valid_before(&self) -> u64 {
        self.0.valid_before()
    }

    pub fn key_id(&self) -> &str {
        self.0.key_id()
    }

    pub fn principals(&self) -> &[String] {
        self.0.valid_principals()
    }

    /// The signing CA's SHA-256 fingerprint, as `ssh-keygen -l` shows it.
    pub fn ca_fingerprint(&self) -> String {
        self.0
            .signature_key()
            .fingerprint(HashAlg::Sha256)
            .to_string()
    }

    /// Whether `text` looks like an OpenSSH certificate line rather than a starmole one.
    pub fn looks_like(text: &str) -> bool {
        text.split_whitespace()
            .next()
            .is_some_and(|kind| kind.ends_with("-cert-v01@openssh.com"))
    }

    /// Checks the certificate for a connection from `peer` at `now`: a user certificate for
    /// `peer`'s key, signed by one of `cas`, valid at `now`, with no critical options, since
    /// starmole can't enforce `force-command` or `source-address` the way sshd does.
    pub fn verify(
        &self,
        peer: &EndpointId,
        now: u64,
        cas: &[SshCa],
    ) -> Result<SshClaims, CertError> {
        let cert = &self.0;
        if self.subject() != Some(*peer) {
            return Err(CertError::WrongSubject);
        }
        if cert.cert_type() != CertType::User {
            return Err(CertError::Malformed("SSH host certificate".into()));
        }
        if now < cert.valid_after() {
            return Err(CertError::NotYetValid);
        }
        if now >= cert.valid_before() {
            return Err(CertError::Expired);
        }
        // Who signed comes before the signature, since anyone can sign with a key of their own
        // and checking that costs time.
        let signer = cert.signature_key().fingerprint(HashAlg::Sha256);
        if !cas.iter().any(|ca| *ca.fingerprint() == signer) {
            return Err(CertError::UntrustedSshCa);
        }
        cert.validate_at(now, cas.iter().map(SshCa::fingerprint))
            .map_err(|_| CertError::BadSignature)?;
        if let Some(option) = cert.critical_options().keys().next() {
            return Err(CertError::UnsupportedSshOption(option.clone()));
        }
        Ok(SshClaims {
            key_id: cert.key_id().to_string(),
            principals: cert.valid_principals().to_vec(),
            not_after: cert.valid_before(),
        })
    }
}

impl Serialize for SshCert {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_openssh())
    }
}

impl<'de> Deserialize<'de> for SshCert {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::from_openssh(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// `key` as an OpenSSH public key line, for an SSH CA to sign.
pub fn openssh_public_key(key: &EndpointId, comment: &str) -> String {
    let mut public = PublicKey::from(KeyData::Ed25519(Ed25519PublicKey(*key.as_bytes())));
    public.set_comment(comment);
    public.to_openssh().expect("an ed25519 public key encodes")
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;
    use ssh_key::PrivateKey;
    use ssh_key::certificate::Builder;
    use ssh_key::private::Ed25519Keypair;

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
        assert_eq!(claims.key_id, "alice@example.com");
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
            assert!(matches!(parsed, Err(CertError::Malformed(_))), "{text}");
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
            Err(CertError::WrongSubject)
        );
        assert_eq!(
            cert.verify(&node, NOW, &[other_ca]),
            Err(CertError::UntrustedSshCa)
        );
        assert_eq!(cert.verify(&node, NOW, &[]), Err(CertError::UntrustedSshCa));

        let made_up = tampered(&cert);
        assert_eq!(
            made_up.verify(&node, NOW, trusted),
            Err(CertError::BadSignature)
        );
        assert_eq!(
            made_up.verify(&node, NOW, &[]),
            Err(CertError::UntrustedSshCa)
        );
        assert_eq!(
            cert.verify(&node, NOW + 3_600, trusted),
            Err(CertError::Expired)
        );
        assert_eq!(
            cert.verify(&node, NOW - 3_601, trusted),
            Err(CertError::NotYetValid)
        );

        let host = issue_as(CertType::Host, &key, &node, NOW, |_| {});
        assert!(matches!(
            host.verify(&node, NOW, trusted),
            Err(CertError::Malformed(_))
        ));

        let forced = issue(&key, &node, |b| {
            b.critical_option("force-command", "/bin/true").unwrap();
        });
        assert_eq!(
            forced.verify(&node, NOW, trusted),
            Err(CertError::UnsupportedSshOption("force-command".into()))
        );
    }

    #[test]
    fn round_trips_as_text_and_on_the_wire() {
        let ((key, _), node) = (ca(1), node());
        let cert = issue(&key, &node, |_| {});
        assert_eq!(SshCert::from_openssh(&cert.to_openssh()).unwrap(), cert);
        let bytes = postcard::to_stdvec(&cert).unwrap();
        assert_eq!(postcard::from_bytes::<SshCert>(&bytes).unwrap(), cert);
        assert_eq!(cert.subject(), Some(node));
    }

    #[test]
    fn a_nodes_key_reads_as_an_ssh_public_key() {
        let node = node();
        let line = openssh_public_key(&node, "laptop");
        let parsed = PublicKey::from_openssh(&line).unwrap();
        assert_eq!(
            parsed.key_data(),
            &KeyData::Ed25519(Ed25519PublicKey(*node.as_bytes()))
        );
        assert!(line.ends_with(" laptop"), "{line}");
    }

    #[test]
    fn ca_lines_must_be_public_keys() {
        assert!("ssh-ed25519 nope".parse::<SshCa>().is_err());
        let (_, ca) = ca(3);
        assert_eq!(ca.to_string().parse::<SshCa>().unwrap(), ca);
    }

    #[test]
    fn rules_match_an_ssh_certificate_by_principal_and_revocation_ends_it() {
        use std::sync::Arc;

        use crate::cert::{RevocationBody, RevocationList, Revocations, Revoked};
        use crate::config::Config;
        use crate::identity::{Credential, Trust};
        use crate::network::NetworkId;
        use crate::policy::{Capability, CertCache, CertPolicy, Policy};

        let net_key = SecretKey::generate();
        let network = NetworkId::new(net_key.public());
        let ((key, ca), node) = (ca(1), node());
        let now = crate::cert::now();
        let cert = issue_as(CertType::User, &key, &node, now, |_| {});

        let certs = Arc::new(CertCache::default());
        let mut revocations = Revocations::new(network);
        let cas = [ca];
        let identity = certs
            .insert(
                Credential::Ssh(cert),
                crate::identity::Source::Subject,
                &Trust {
                    network: &network,
                    revocations: &revocations,
                    ssh_cas: &cas,
                },
                &node,
                now,
            )
            .unwrap();
        assert_eq!(identity.name, "alice@example.com");

        let config = Config::parse(&format!(
            r#"
            [network]
            id = "{network}"

            [[allow]]
            from = ["principal:deploy"]
            caps = ["exec"]

            [[allow]]
            from = ["principal:admin"]
            caps = ["shell"]
            "#
        ))
        .unwrap();
        let policy = CertPolicy::from_config(&config, certs.clone());
        assert!(policy.is_member(&node));
        assert!(policy.authorize(&node, &Capability::Exec));
        assert!(!policy.authorize(&node, &Capability::Shell));

        let body = RevocationBody {
            network,
            serial: 1,
            entries: vec![(Revoked::Key(node), now + 3_600)],
        };
        revocations
            .update(RevocationList::sign(body, &net_key).unwrap())
            .unwrap();
        let trust = Trust {
            network: &network,
            revocations: &revocations,
            ssh_cas: &cas,
        };
        certs.revalidate(&trust, now);
        assert!(!policy.is_member(&node));
    }
}
