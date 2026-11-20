//! Who may do what. Services ask a [`Policy`] before every request.

use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::net::SocketAddr;

use ipnet::IpNet;

use crate::EndpointId;
use crate::config::{CapName, Config};
use crate::forward::ExposeRule;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capability {
    Shell,
    /// Running commands without a terminal. Granted by `exec` or `shell`.
    Exec,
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

/// Phase 1 policy: the `[[peer]]` entries in `config.toml`, plus `[expose]` for forwards.
#[derive(Debug, Default, Clone)]
pub struct AllowlistPolicy {
    peers: HashMap<EndpointId, HashSet<CapName>>,
    expose: Vec<ExposeRule>,
    routes: Vec<IpNet>,
}

impl AllowlistPolicy {
    pub fn from_config(config: &Config) -> Self {
        Self {
            peers: config
                .peers
                .iter()
                .map(|p| (p.node, p.caps.iter().copied().collect()))
                .collect(),
            expose: config.expose.forward.clone(),
            routes: config.expose.routes.clone(),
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
            Capability::Exec => caps.contains(&CapName::Exec) || caps.contains(&CapName::Shell),
            Capability::Forward(addr) => {
                caps.contains(&CapName::Forward) && self.expose.iter().any(|rule| rule.allows(addr))
            }
            Capability::Tun => caps.contains(&CapName::Tun),
            Capability::Route(net) => {
                caps.contains(&CapName::Tun) && self.routes.iter().any(|r| r.contains(net))
            }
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
        policy_exposing(entries, r#"["127.0.0.1:22"]"#)
    }

    fn policy_exposing(entries: &[(EndpointId, &str)], expose: &str) -> AllowlistPolicy {
        let mut toml: String = entries
            .iter()
            .enumerate()
            .map(|(i, (node, caps))| {
                format!("[[peer]]\nname = \"p{i}\"\nnode = \"{node}\"\ncaps = {caps}\n")
            })
            .collect();
        toml.push_str(&format!("[expose]\nforward = {expose}\n"));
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
    fn exec_is_granted_by_exec_or_shell() {
        let (e, s, f) = (node(), node(), node());
        let p = policy(&[
            (e, r#"["exec"]"#),
            (s, r#"["shell"]"#),
            (f, r#"["forward"]"#),
        ]);
        assert!(p.authorize(&e, &Capability::Exec));
        assert!(!p.authorize(&e, &Capability::Shell));
        assert!(p.authorize(&s, &Capability::Exec));
        assert!(!p.authorize(&f, &Capability::Exec));
    }

    #[test]
    fn forward_only() {
        let n = node();
        let p = policy(&[(n, r#"["forward"]"#)]);
        assert!(!p.authorize(&n, &Capability::Shell));
        assert!(p.authorize(&n, &fwd()));
    }

    #[test]
    fn tun_and_routes_need_the_tun_cap() {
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

    #[test]
    fn forward_needs_cap_and_matching_expose_rule() {
        let (fwd_peer, shell_peer) = (node(), node());
        let p = policy_exposing(
            &[(fwd_peer, r#"["forward"]"#), (shell_peer, r#"["shell"]"#)],
            r#"["127.0.0.1:8250", "10.0.0.0/8"]"#,
        );
        let to = |s: &str| Capability::Forward(s.parse().unwrap());
        assert!(p.authorize(&fwd_peer, &to("127.0.0.1:8250")));
        assert!(p.authorize(&fwd_peer, &to("10.1.2.3:443")));
        assert!(!p.authorize(&fwd_peer, &to("127.0.0.1:8251")));
        assert!(!p.authorize(&fwd_peer, &to("192.168.1.1:80")));
        assert!(!p.authorize(&shell_peer, &to("127.0.0.1:8250")));
    }

    #[test]
    fn nothing_is_exposed_by_default() {
        let n = node();
        let p = policy_exposing(&[(n, r#"["forward"]"#)], "[]");
        assert!(!p.authorize(&n, &Capability::Forward("127.0.0.1:22".parse().unwrap())));
    }

    #[test]
    fn routes_need_tun_cap_and_an_exposed_route() {
        let (tun, shell) = (node(), node());
        let config = Config::parse(&format!(
            "[[peer]]\nname = \"t\"\nnode = \"{tun}\"\ncaps = [\"tun\"]\n\
             [[peer]]\nname = \"s\"\nnode = \"{shell}\"\ncaps = [\"shell\"]\n\
             [expose]\nroutes = [\"192.168.1.0/24\"]"
        ))
        .unwrap();
        let p = AllowlistPolicy::from_config(&config);
        let route = |s: &str| Capability::Route(s.parse().unwrap());
        assert!(p.authorize(&tun, &Capability::Tun));
        assert!(p.authorize(&tun, &route("192.168.1.10/32")));
        assert!(p.authorize(&tun, &route("192.168.1.0/25")));
        assert!(!p.authorize(&tun, &route("192.168.0.0/16")));
        assert!(!p.authorize(&tun, &route("10.0.0.1/32")));
        assert!(!p.authorize(&shell, &Capability::Tun));
        assert!(!p.authorize(&shell, &route("192.168.1.10/32")));
    }
}
