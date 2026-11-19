//! Who may do what. Services ask a [`Policy`] before every request.

use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::net::SocketAddr;

use ipnet::IpNet;

use crate::EndpointId;
use crate::config::{CapName, Config};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capability {
    Shell,
    Forward(SocketAddr),
    Tun,
    Route(IpNet),
}

pub trait Policy: Send + Sync + Debug + 'static {
    /// Whether `peer` may connect at all.
    fn is_member(&self, peer: &EndpointId) -> bool;

    /// Whether `peer` may use `cap`. Implies [`Policy::is_member`].
    fn authorize(&self, peer: &EndpointId, cap: &Capability) -> bool;
}

/// Phase 1 policy: the `[[peer]]` entries in `config.toml`.
#[derive(Debug, Default, Clone)]
pub struct AllowlistPolicy {
    peers: HashMap<EndpointId, HashSet<CapName>>,
}

impl AllowlistPolicy {
    pub fn from_config(config: &Config) -> Self {
        Self {
            peers: config
                .peers
                .iter()
                .map(|p| (p.node, p.caps.iter().copied().collect()))
                .collect(),
        }
    }
}

impl Policy for AllowlistPolicy {
    fn is_member(&self, peer: &EndpointId) -> bool {
        self.peers.contains_key(peer)
    }

    fn authorize(&self, peer: &EndpointId, cap: &Capability) -> bool {
        let Some(caps) = self.peers.get(peer) else {
            return false;
        };
        match cap {
            Capability::Shell => caps.contains(&CapName::Shell),
            // The destination is checked against `expose.forward` by the forward service.
            Capability::Forward(_) => caps.contains(&CapName::Forward),
            Capability::Tun | Capability::Route(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    fn node() -> EndpointId {
        SecretKey::generate().public()
    }

    fn policy(entries: &[(EndpointId, &str)]) -> AllowlistPolicy {
        let toml: String = entries
            .iter()
            .enumerate()
            .map(|(i, (node, caps))| {
                format!("[[peer]]\nname = \"p{i}\"\nnode = \"{node}\"\ncaps = {caps}\n")
            })
            .collect();
        AllowlistPolicy::from_config(&Config::parse(&toml).unwrap())
    }

    fn fwd() -> Capability {
        Capability::Forward("127.0.0.1:22".parse().unwrap())
    }

    #[test]
    fn unknown_peer_is_denied_everything() {
        let p = policy(&[(node(), r#"["shell", "forward"]"#)]);
        let stranger = node();
        assert!(!p.is_member(&stranger));
        assert!(!p.authorize(&stranger, &Capability::Shell));
        assert!(!p.authorize(&stranger, &fwd()));
    }

    #[test]
    fn peer_without_caps_is_member_but_not_authorized() {
        let n = node();
        let p = policy(&[(n, "[]")]);
        assert!(p.is_member(&n));
        assert!(!p.authorize(&n, &Capability::Shell));
        assert!(!p.authorize(&n, &fwd()));
    }

    #[test]
    fn shell_only() {
        let n = node();
        let p = policy(&[(n, r#"["shell"]"#)]);
        assert!(p.authorize(&n, &Capability::Shell));
        assert!(!p.authorize(&n, &fwd()));
    }

    #[test]
    fn forward_only() {
        let n = node();
        let p = policy(&[(n, r#"["forward"]"#)]);
        assert!(!p.authorize(&n, &Capability::Shell));
        assert!(p.authorize(&n, &fwd()));
    }

    #[test]
    fn tun_and_routes_are_never_granted_yet() {
        let n = node();
        let p = policy(&[(n, r#"["shell", "forward"]"#)]);
        assert!(!p.authorize(&n, &Capability::Tun));
        assert!(!p.authorize(&n, &Capability::Route("10.0.0.0/8".parse().unwrap())));
    }

    #[test]
    fn caps_are_per_peer() {
        let (a, b) = (node(), node());
        let p = policy(&[(a, r#"["shell"]"#), (b, r#"["forward"]"#)]);
        assert!(p.authorize(&a, &Capability::Shell));
        assert!(!p.authorize(&b, &Capability::Shell));
    }
}
