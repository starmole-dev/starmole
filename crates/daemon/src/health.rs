//! What `starmole status` and `starmole doctor` warn about, and who may do what here for
//! `starmole access`: the states that end in machines dropping off the network days later
//! when nobody looks.

use std::collections::BTreeMap;

use ipnet::IpNet;
use starmole_core::EndpointId;
use starmole_core::cert::{self, Cert, Chain, human};
use starmole_core::config::Config;
use starmole_core::enroll;
use starmole_core::identity::Credential;
use starmole_core::policy::{Capability, Policy};

use crate::Inner;
use crate::ipc::Access;

/// An issuer certificate with less than this left is warned about: only the network key can
/// sign the next one, and that takes a person.
const ISSUER_NOTICE: u64 = 30 * 24 * 60 * 60;

/// The first line of `error`, which says where a config is wrong. The rest quotes it, and
/// anyone on this machine may see the status.
fn first_line(error: &anyhow::Error) -> String {
    let text = format!("{error:#}");
    text.lines().next().unwrap_or_default().to_string()
}

impl Inner {
    /// Remembers why renewing this node's certificate last failed, or that it worked.
    pub(crate) fn renewal_failed(&self, error: Option<String>) {
        *self.renewal_error.lock().expect("renewal lock poisoned") = error;
    }

    /// Remembers why the config.toml on disk isn't in use, or that it is.
    pub(crate) fn config_unused(&self, error: Option<&anyhow::Error>) {
        *self
            .config_error
            .lock()
            .expect("config error lock poisoned") = error.map(first_line);
    }

    /// Remembers why the tun device isn't up though it should be, or that nothing's wrong.
    pub(crate) fn tun_failed(&self, error: Option<&anyhow::Error>) {
        *self.tun_error.lock().expect("tun error lock poisoned") = error.map(first_line);
    }

    fn config_warning(&self) -> Option<String> {
        let error = self
            .config_error
            .lock()
            .expect("config error lock poisoned");
        Some(format!(
            "config.toml changed but can't be used, so this machine goes by what it had before \
             and the daemon may not start again: {}. `starmole reload` shows the whole error",
            error.as_ref()?
        ))
    }

    fn tun_warning(&self) -> Option<String> {
        let error = self.tun_error.lock().expect("tun error lock poisoned");
        Some(format!("the tun device isn't up: {}", error.as_ref()?))
    }

    /// Everything about this node that will stop it working if left alone.
    pub(crate) fn warnings(&self, config: &Config) -> Vec<String> {
        let now = cert::now();
        let mut warnings = Vec::new();
        warnings.extend(self.config_warning());
        warnings.extend(self.tun_warning());
        if config.network.id.is_some() {
            warnings.extend(self.own_certificate_warning(now));
        }
        warnings.extend(self.issuer_warning(now));
        warnings.extend(self.lost_revocations());
        warnings.extend(self.exposed_route_warnings(config));
        warnings.extend(self.blocked_peers(config));

        let mut holders: BTreeMap<String, Vec<EndpointId>> = BTreeMap::new();
        for (node, identity) in self.policy.cache.members(now) {
            if !identity.name.is_empty() {
                holders.entry(identity.name).or_default().push(node);
            }
        }
        for (name, nodes) in holders.into_iter().filter(|(_, nodes)| nodes.len() > 1) {
            warnings.push(format!(
                "{} machines hold the name {name}: {}. Rules for name:{name} match none of \
                 them; where the network key is, run `starmole revoke {}` for the one that \
                 shouldn't have it",
                nodes.len(),
                self.holders(&nodes),
                self.stale(&nodes)
                    .map_or("<id>".into(), |node| node.fmt_short().to_string()),
            ));
        }
        warnings
    }

    /// Each of `nodes` by short id, with when it was last connected, oldest first.
    pub(crate) fn holders(&self, nodes: &[EndpointId]) -> String {
        let mut nodes = nodes.to_vec();
        nodes.sort_by_key(|node| self.seen_at(node));
        let described: Vec<_> = nodes
            .iter()
            .map(|node| format!("{} ({})", node.fmt_short(), self.seen(node)))
            .collect();
        described.join(", ")
    }

    /// The one of `nodes` that isn't connected when all the others are: the likely leftover
    /// of a reinstall.
    fn stale(&self, nodes: &[EndpointId]) -> Option<EndpointId> {
        let mut away = nodes.iter().filter(|node| !self.connected(node));
        let node = away.next()?;
        away.next().is_none().then_some(*node)
    }

    fn connected(&self, node: &EndpointId) -> bool {
        self.live_connections()
            .iter()
            .any(|c| c.remote_id() == *node)
    }

    /// Connected now, or when it last was since the daemon started.
    fn seen(&self, node: &EndpointId) -> String {
        if self.connected(node) {
            return "connected".into();
        }
        match self.seen_at(node) {
            Some(seen) => format!("last seen {} ago", human(cert::now().saturating_sub(seen))),
            None => "not seen since start".into(),
        }
    }

    pub(crate) fn seen_at(&self, node: &EndpointId) -> Option<u64> {
        self.last_seen
            .lock()
            .expect("last seen lock poisoned")
            .get(node)
            .copied()
    }

    /// Subnets in `[expose] routes` that peers won't reach through this machine.
    pub(crate) fn exposed_route_warnings(&self, config: &Config) -> Vec<String> {
        let exposed = &config.expose.routes;
        if exposed.is_empty() {
            return Vec::new();
        }
        self.own_member()
            .and_then(|member| uncovered_routes(exposed, &member.routes))
            .into_iter()
            .chain(forwarding_off(exposed, &ip_forwarding))
            .collect()
    }

    fn own_certificate_warning(&self, now: u64) -> Option<String> {
        let Some((_, Credential::Chain(chain))) = self.membership.own() else {
            let saved = std::fs::read_to_string(self.dir.cert_file())
                .ok()
                .and_then(|text| Chain::from_text(&text).ok());
            let behind =
                saved.and_then(|chain| cert::clock_behind(chain.member.body.not_before, now));
            return Some(match behind {
                Some(behind) => format!("this machine's certificate doesn't count yet: {behind}"),
                None => "this machine has no certificate that counts, so members turn it away; \
                         `starmole cert show` says why"
                    .into(),
            });
        };
        let failed = self.renewal_error.lock().expect("renewal lock poisoned");
        let error = failed.as_ref()?;
        Some(format!(
            "this machine's certificate runs out in {} and getting a new one failed: {error}",
            human(chain.ends().saturating_sub(now))
        ))
    }

    /// One for each machine revoked with the network key here that a newer list, signed on
    /// another machine, lets in again.
    fn lost_revocations(&self) -> Vec<String> {
        let (Some(ours), Some(newest)) = (
            enroll::last_signed(&self.dir.network_state()),
            self.membership.revocations(),
        ) else {
            return Vec::new();
        };
        if ours.body.network != newest.body.network {
            return Vec::new();
        }
        enroll::let_back_in(&ours, &newest)
            .into_iter()
            .map(enroll::let_back_in_warning)
            .collect()
    }

    /// One for each `[[peer]]` entry that doesn't let its machine in, as its key is revoked.
    fn blocked_peers(&self, config: &Config) -> Vec<String> {
        config
            .peers
            .iter()
            .filter(|peer| self.policy.cache.is_blocked(&peer.node))
            .map(|peer| {
                format!(
                    "[[peer]] {} is blocked: its key was revoked. Remove the entry or, to let \
                     it in again, run `starmole unrevoke {}` where the network key is",
                    peer.name, peer.node
                )
            })
            .collect()
    }

    fn issuer_warning(&self, now: u64) -> Option<String> {
        let path = self.dir.issuer_cert();
        if !path.exists() {
            return self.dir.network_key().exists().then(|| {
                "this machine has the network key but no issuer certificate, so it can't invite \
                 or renew; run: starmole net sign-issuer --any | starmole cert install -"
                    .into()
            });
        }
        if self.issuer.get().is_none() {
            return Some(format!(
                "{} is there but can't be used, so this machine isn't inviting or renewing; \
                 the daemon's log says why",
                path.display()
            ));
        }
        let cert = Cert::from_issuer_text(&std::fs::read_to_string(&path).ok()?).ok()?;
        let left = cert.body.not_after.saturating_sub(now);
        (left < ISSUER_NOTICE).then(|| {
            format!(
                "this machine's issuer certificate runs out in {}; after that it can't invite \
                 or renew. Sign a new one with `starmole net sign-issuer` where the network \
                 key is",
                human(left)
            )
        })
    }

    /// How many machines, this one included, hold a certificate `node` issued: what stops
    /// working when `node` is revoked.
    pub(crate) fn issued_by(&self, node: EndpointId) -> usize {
        let issued = |Credential::Chain(chain): &Credential| {
            chain
                .issuer
                .as_ref()
                .is_some_and(|issuer| issuer.body.subject == node)
        };
        let own = self.membership.own().is_some_and(|(_, own)| issued(&own));
        let others = self.policy.cache.credentials();
        let seen = others.iter().filter(|held| issued(held)).count() + usize::from(own);
        // This node's own issuer knows what it signed before any of it has come back here.
        let on_record = self
            .issuer
            .get()
            .filter(|_| node == self.endpoint.id())
            .map_or(0, |issuer| issuer.peers().len());
        seen.max(on_record)
    }

    /// What each machine this node knows may do here, by its own rules, the signed ones it
    /// takes and its `[[peer]]` entries. Machines that may do nothing are left out.
    pub(crate) fn access(&self) -> Vec<Access> {
        let config = self.config.read().expect("config lock poisoned");
        let me = self.endpoint.id();
        let members = self.policy.cache.members(cert::now());
        let peers = config
            .peers
            .iter()
            .filter(|peer| !members.iter().any(|(node, _)| *node == peer.node))
            .map(|peer| (peer.node, peer.name.clone(), Vec::new(), None));
        let mut access: Vec<Access> = members
            .iter()
            .map(|(node, identity)| {
                let (name, tags) = (identity.name.clone(), identity.tags.clone());
                (*node, name, tags, identity.user.clone())
            })
            .chain(peers)
            .filter(|(node, ..)| *node != me)
            .filter_map(|(node, name, tags, user)| {
                let may = |cap: &Capability| self.policy.authorize(&node, cap);
                let session = |label: &str, cap: Capability| {
                    may(&cap).then(|| match self.policy.users(&node, &cap) {
                        users if users.is_empty() => label.to_string(),
                        users => format!("{label} as {}", users.join(", ")),
                    })
                };
                let caps: Vec<String> = [
                    session("shell", Capability::Shell),
                    session("exec", Capability::Exec),
                    may(&Capability::AnyForward).then(|| "forward".to_string()),
                    may(&Capability::Tun).then(|| "tun".to_string()),
                ]
                .into_iter()
                .flatten()
                .chain(
                    config
                        .services
                        .keys()
                        .filter(|service| may(&Capability::Service((*service).clone())))
                        .map(|service| format!("service:{service}")),
                )
                .collect();
                (!caps.is_empty()).then_some(Access {
                    name,
                    node,
                    tags,
                    user,
                    caps,
                })
            })
            .collect();
        access.sort_by(|a, b| (&a.name, a.node).cmp(&(&b.name, b.node)));
        access
    }
}

/// A warning for exposed subnets that this machine's certificate doesn't let it advertise,
/// so peers refuse them.
fn uncovered_routes(exposed: &[IpNet], allowed: &[IpNet]) -> Option<String> {
    let uncovered: Vec<String> = exposed
        .iter()
        .filter(|net| !allowed.iter().any(|allowed| allowed.contains(*net)))
        .map(IpNet::to_string)
        .collect();
    (!uncovered.is_empty()).then(|| {
        format!(
            "[expose] routes has {}, which this machine's certificate doesn't cover, so peers \
             won't route there; sign it again with --route",
            uncovered.join(", ")
        )
    })
}

/// A warning for exposed subnets of an IP version the kernel doesn't forward. `forwarding`
/// says whether it forwards IPv4 (`true`) or IPv6 (`false`), if that can be found out.
fn forwarding_off(exposed: &[IpNet], forwarding: &dyn Fn(bool) -> Option<bool>) -> Option<String> {
    let off: Vec<String> = exposed
        .iter()
        .filter(|net| forwarding(net.addr().is_ipv4()) == Some(false))
        .map(IpNet::to_string)
        .collect();
    (!off.is_empty()).then(|| {
        format!(
            "[expose] routes has {}, but this machine doesn't forward packets, so peers can't \
             reach them: turn on net.ipv4.ip_forward or net.ipv6.conf.all.forwarding",
            off.join(", ")
        )
    })
}

/// Whether the kernel forwards IPv4 (`v4`) or IPv6 packets, where it can be read.
fn ip_forwarding(v4: bool) -> Option<bool> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let path = if v4 {
        "/proc/sys/net/ipv4/ip_forward"
    } else {
        "/proc/sys/net/ipv6/conf/all/forwarding"
    };
    let value = std::fs::read_to_string(path).ok()?;
    Some(value.trim() != "0")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(nets: &[&str]) -> Vec<IpNet> {
        nets.iter().map(|net| net.parse().unwrap()).collect()
    }

    #[test]
    fn exposed_routes_outside_the_certificate_are_named() {
        let exposed = nets(&["10.1.0.0/24", "10.2.0.5/32"]);
        assert_eq!(uncovered_routes(&exposed, &nets(&["10.0.0.0/8"])), None);
        let warning = uncovered_routes(&exposed, &nets(&["10.1.0.0/16"])).unwrap();
        assert!(warning.starts_with("[expose] routes has 10.2.0.5/32, which"));
        let warning = uncovered_routes(&exposed, &[]).unwrap();
        assert!(warning.contains("10.1.0.0/24, 10.2.0.5/32"));
    }

    #[test]
    fn exposed_routes_are_named_when_their_ip_version_isnt_forwarded() {
        let exposed = nets(&["10.1.0.0/24", "fd00:1::/64"]);
        assert_eq!(forwarding_off(&exposed, &|_| Some(true)), None);
        assert_eq!(forwarding_off(&exposed, &|_| None), None);
        let v4_off = forwarding_off(&exposed, &|v4| Some(!v4)).unwrap();
        assert!(v4_off.starts_with("[expose] routes has 10.1.0.0/24, but"));
        let v6_off = forwarding_off(&exposed, &|v4| Some(v4)).unwrap();
        assert!(v6_off.starts_with("[expose] routes has fd00:1::/64, but"));
    }
}
