//! Which peer each destination goes to, by longest prefix match. The same table checks
//! sources: a packet from a peer is accepted only if its source would route back to
//! that peer.

use std::collections::HashMap;
use std::net::IpAddr;

use ipnet::IpNet;
use iroh::EndpointId;

#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    /// Routes for single addresses, which every member has one or two of. Looked up for
    /// every packet, so the cost must not grow with the network.
    hosts: HashMap<IpAddr, EndpointId>,
    /// The rest, most specific first, so the first match is the longest prefix.
    subnets: Vec<(IpNet, EndpointId)>,
}

/// The address `net` consists of, if it's a single one.
fn host(net: &IpNet) -> Option<IpAddr> {
    (net.prefix_len() == net.max_prefix_len()).then(|| net.addr())
}

impl RouteTable {
    /// Routes `net` to `peer`, replacing any route for exactly `net`.
    pub fn insert(&mut self, net: IpNet, peer: EndpointId) {
        if let Some(ip) = host(&net) {
            self.hosts.insert(ip, peer);
            return;
        }
        let net = net.trunc();
        self.subnets.retain(|(n, _)| *n != net);
        let at = self
            .subnets
            .partition_point(|(n, _)| n.prefix_len() >= net.prefix_len());
        self.subnets.insert(at, (net, peer));
    }

    /// Removes the route for exactly `net` if it goes to `peer`, and says whether it did.
    pub fn remove(&mut self, net: IpNet, peer: EndpointId) -> bool {
        if self.owner(net) != Some(peer) {
            return false;
        }
        match host(&net) {
            Some(ip) => {
                self.hosts.remove(&ip);
            }
            None => {
                let net = net.trunc();
                self.subnets.retain(|(n, _)| *n != net);
            }
        }
        true
    }

    /// The peer routed for exactly `net`.
    pub fn owner(&self, net: IpNet) -> Option<EndpointId> {
        if let Some(ip) = host(&net) {
            return self.hosts.get(&ip).copied();
        }
        let net = net.trunc();
        self.subnets
            .iter()
            .find(|(n, _)| *n == net)
            .map(|(_, p)| *p)
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<EndpointId> {
        self.hosts.get(&ip).copied().or_else(|| {
            self.subnets
                .iter()
                .find(|(net, _)| net.contains(&ip))
                .map(|(_, peer)| *peer)
        })
    }

    /// Whether a packet from `peer` with source `src` is plausible.
    pub fn source_ok(&self, peer: EndpointId, src: IpAddr) -> bool {
        self.lookup(src) == Some(peer)
    }

    /// Every route, single addresses first.
    pub fn entries(&self) -> impl Iterator<Item = (IpNet, EndpointId)> + '_ {
        self.hosts
            .iter()
            .map(|(ip, peer)| (IpNet::from(*ip), *peer))
            .chain(self.subnets.iter().copied())
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    fn peer() -> EndpointId {
        SecretKey::generate().public()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn longest_prefix_wins_regardless_of_insert_order() {
        let (a, b, c) = (peer(), peer(), peer());
        let mut t = RouteTable::default();
        t.insert(net("10.0.0.0/8"), a);
        t.insert(net("10.1.2.3/32"), c);
        t.insert(net("10.1.0.0/16"), b);
        assert_eq!(t.lookup(ip("10.9.9.9")), Some(a));
        assert_eq!(t.lookup(ip("10.1.9.9")), Some(b));
        assert_eq!(t.lookup(ip("10.1.2.3")), Some(c));
        assert_eq!(t.lookup(ip("192.168.0.1")), None);
    }

    #[test]
    fn ipv6_overlay_host_routes() {
        let (a, b) = (peer(), peer());
        let mut t = RouteTable::default();
        t.insert(net("fd12:3456:789a::1/128"), a);
        t.insert(net("fd12:3456:789a::2/128"), b);
        assert_eq!(t.lookup(ip("fd12:3456:789a::2")), Some(b));
        assert_eq!(t.lookup(ip("fd12:3456:789a::3")), None);
        assert_eq!(t.lookup(ip("10.0.0.1")), None);
    }

    #[test]
    fn insert_replaces_same_prefix_and_normalizes() {
        let (a, b) = (peer(), peer());
        let mut t = RouteTable::default();
        t.insert(net("192.168.1.7/24"), a);
        t.insert(net("192.168.1.0/24"), b);
        assert_eq!(t.entries().count(), 1);
        assert_eq!(t.lookup(ip("192.168.1.50")), Some(b));
    }

    #[test]
    fn remove_only_matching_peer() {
        let (a, b) = (peer(), peer());
        let mut t = RouteTable::default();
        t.insert(net("192.168.1.0/24"), a);
        assert!(!t.remove(net("192.168.1.0/24"), b));
        assert_eq!(t.owner(net("192.168.1.9/24")), Some(a));
        assert!(t.remove(net("192.168.1.0/24"), a));
        assert_eq!(t.lookup(ip("192.168.1.1")), None);
        assert_eq!(t.owner(net("192.168.1.0/24")), None);
    }

    #[test]
    fn source_check_is_reverse_path() {
        let (a, b) = (peer(), peer());
        let mut t = RouteTable::default();
        t.insert(net("fd00::a/128"), a);
        t.insert(net("fd00::b/128"), b);
        t.insert(net("192.168.1.0/24"), a);
        assert!(t.source_ok(a, ip("fd00::a")));
        assert!(t.source_ok(a, ip("192.168.1.9")));
        assert!(!t.source_ok(b, ip("fd00::a")), "b spoofing a");
        assert!(!t.source_ok(b, ip("192.168.1.9")), "b using a's subnet");
        assert!(!t.source_ok(a, ip("8.8.8.8")), "unrouted source");
    }
}

/// The table against the linear scan it replaces, over random routes.
#[cfg(test)]
mod against_linear {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use iroh::SecretKey;

    use super::*;

    /// The table as it was: one list, most specific first.
    #[derive(Default)]
    struct Linear(Vec<(IpNet, EndpointId)>);

    impl Linear {
        fn insert(&mut self, net: IpNet, peer: EndpointId) {
            let net = net.trunc();
            self.0.retain(|(n, _)| *n != net);
            let at = self
                .0
                .partition_point(|(n, _)| n.prefix_len() >= net.prefix_len());
            self.0.insert(at, (net, peer));
        }

        fn remove(&mut self, net: IpNet, peer: EndpointId) -> bool {
            let net = net.trunc();
            let before = self.0.len();
            self.0.retain(|entry| *entry != (net, peer));
            self.0.len() != before
        }

        fn owner(&self, net: IpNet) -> Option<EndpointId> {
            let net = net.trunc();
            self.0.iter().find(|(n, _)| *n == net).map(|(_, p)| *p)
        }

        fn lookup(&self, ip: IpAddr) -> Option<EndpointId> {
            self.0
                .iter()
                .find(|(net, _)| net.contains(&ip))
                .map(|(_, p)| *p)
        }
    }

    /// xorshift, so a failure repeats.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }

        /// From a small space, so addresses and subnets collide often: 10.0.0.0/26, the
        /// same as IPv4-mapped IPv6, or fd00::/122.
        fn ip(&mut self) -> IpAddr {
            let low = self.below(64) as u8;
            let v4 = Ipv4Addr::new(10, 0, 0, low);
            match self.below(5) {
                0 | 1 => v4.into(),
                2 => v4.to_ipv6_mapped().into(),
                _ => Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, low.into()).into(),
            }
        }

        /// Host bits are left set, as callers may pass them.
        fn net(&mut self) -> IpNet {
            let ip = self.ip();
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = match self.below(10) {
                0..=3 => max,
                4 => 0,
                5 => self.below(u64::from(max) + 1) as u8,
                _ => max - self.below(7) as u8,
            };
            IpNet::new(ip, len).unwrap()
        }
    }

    #[test]
    fn routes_like_the_linear_scan() {
        let peers: Vec<EndpointId> = (0..5).map(|_| SecretKey::generate().public()).collect();
        let (mut hits, mut removed, mut taken_over) = (0, 0, 0);
        for seed in 1..=300 {
            let mut rng = Rng(0x9e37_79b9_7f4a_7c15u64.wrapping_mul(seed));
            let (mut table, mut linear) = (RouteTable::default(), Linear::default());
            for step in 0..120 {
                let net = rng.net();
                let peer = peers[rng.below(5) as usize];
                let owner = linear.owner(net);
                assert_eq!(
                    table.owner(net),
                    owner,
                    "owner, seed {seed} step {step} {net}"
                );
                if rng.below(3) == 0 {
                    // Half the time the holder, so removal does something.
                    let peer = owner.filter(|_| rng.below(2) == 0).unwrap_or(peer);
                    let did = linear.remove(net, peer);
                    removed += u32::from(did);
                    assert_eq!(
                        table.remove(net, peer),
                        did,
                        "remove, seed {seed} step {step}"
                    );
                } else {
                    taken_over += u32::from(owner.is_some_and(|p| p != peer));
                    table.insert(net, peer);
                    linear.insert(net, peer);
                }
                let mut entries: Vec<_> = table.entries().collect();
                let mut expected = linear.0.clone();
                entries.sort_unstable();
                expected.sort_unstable();
                assert_eq!(entries, expected, "entries, seed {seed} step {step}");
                for _ in 0..12 {
                    let ip = rng.ip();
                    let expected = linear.lookup(ip);
                    hits += u32::from(expected.is_some());
                    assert_eq!(table.lookup(ip), expected, "seed {seed} step {step} {ip}");
                    for p in &peers {
                        assert_eq!(table.source_ok(*p, ip), expected == Some(*p));
                    }
                }
            }
        }
        // The random tables reached what they're for.
        assert!(
            hits > 100_000 && removed > 1_000 && taken_over > 1_000,
            "{hits} {removed} {taken_over}"
        );
    }
}
