//! The network policy: what the network key says about the network as a whole, beyond who
//! is a member. It spreads with the certificates, and a newer version replaces an older
//! one. For now it names the network's auth services.

use iroh::{EndpointId, SecretKey, Signature};
use serde::{Deserialize, Serialize};

use crate::cert::{Cert, CertError, signed_message};
use crate::network::NetworkId;

const POLICY_DOMAIN: &[u8] = b"starmole/policy/v1";

/// A node that signs certificates for machines that sign in to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthService {
    pub node: EndpointId,
    /// The kinds of proof it takes, like `ssh` or `oidc`.
    pub kinds: Vec<String>,
    /// Its issuer certificate from the network key, which limits what it may sign.
    pub cert: Cert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBody {
    pub network: NetworkId,
    /// Higher replaces lower.
    pub version: u64,
    pub auth: Vec<AuthService>,
}

/// A [`PolicyBody`] signed by the network key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub body: PolicyBody,
    signature: Signature,
}

impl NetworkPolicy {
    pub fn sign(body: PolicyBody, network_key: &SecretKey) -> Result<Self, CertError> {
        if NetworkId::new(network_key.public()) != body.network {
            return Err(CertError::WrongSigningKey);
        }
        let signature = network_key.sign(&signed_message(POLICY_DOMAIN, &body));
        Ok(Self { body, signature })
    }

    /// Whether this is a policy for `network` that should replace `held`: signed by the
    /// network key and a newer version.
    pub fn replaces(&self, network: &NetworkId, held: Option<&Self>) -> Result<bool, CertError> {
        if self.body.network != *network {
            return Err(CertError::WrongNetwork);
        }
        network
            .public_key()
            .verify(&signed_message(POLICY_DOMAIN, &self.body), &self.signature)
            .map_err(|_| CertError::BadSignature)?;
        Ok(held.is_none_or(|held| self.body.version > held.body.version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(key: &SecretKey, version: u64) -> NetworkPolicy {
        let body = PolicyBody {
            network: NetworkId::new(key.public()),
            version,
            auth: Vec::new(),
        };
        NetworkPolicy::sign(body, key).unwrap()
    }

    #[test]
    fn only_a_newer_policy_from_the_network_key_replaces_one() {
        let (key, other) = (SecretKey::generate(), SecretKey::generate());
        let network = NetworkId::new(key.public());
        let (v1, v2) = (policy(&key, 1), policy(&key, 2));
        assert_eq!(v1.replaces(&network, None), Ok(true));
        assert_eq!(v2.replaces(&network, Some(&v1)), Ok(true));
        assert_eq!(v1.replaces(&network, Some(&v2)), Ok(false));
        assert_eq!(v1.replaces(&network, Some(&v1)), Ok(false));
        assert_eq!(
            policy(&other, 3).replaces(&network, Some(&v1)),
            Err(CertError::WrongNetwork)
        );

        let mut forged = policy(&key, 3);
        forged.body.version = 9;
        assert_eq!(
            forged.replaces(&network, Some(&v1)),
            Err(CertError::BadSignature)
        );
    }

    #[test]
    fn only_the_network_key_signs() {
        let (key, other) = (SecretKey::generate(), SecretKey::generate());
        let body = PolicyBody {
            network: NetworkId::new(key.public()),
            version: 1,
            auth: Vec::new(),
        };
        assert_eq!(
            NetworkPolicy::sign(body, &other).unwrap_err(),
            CertError::WrongSigningKey
        );
    }
}
