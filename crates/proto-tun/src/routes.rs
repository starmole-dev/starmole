//! Which peer each destination goes to, by longest prefix match. The same table checks
//! sources: a packet from a peer is accepted only if its source would route back to
//! that peer.

use std::net::IpAddr;

use ipnet::IpNet;
use iroh::EndpointId;

#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    /// Most specific first, so the first match is the longest prefix.
    entries: Vec<(IpNet, EndpointId)>,
}

impl RouteTable {
    /// Routes `net` to `peer`, replacing any route for exactly `net`.
    pub fn insert(&mut self, net: IpNet, peer: EndpointId) {
        let net = net.trunc();
        self.entries.retain(|(n, _)| *n != net);
        let at = self
            .entries
            .partition_point(|(n, _)| n.prefix_len() >= net.prefix_len());
        self.entries.insert(at, (net, peer));
    }

    /// Removes the route for exactly `net` if it goes to `peer`, and says whether it did.
    pub fn remove(&mut self, net: IpNet, peer: EndpointId) -> bool {
        let net = net.trunc();
        let before = self.entries.len();
        self.entries.retain(|entry| *entry != (net, peer));
        self.entries.len() != before
    }

    /// The peer routed for exactly `net`.
    pub fn owner(&self, net: IpNet) -> Option<EndpointId> {
        let net = net.trunc();
        self.entries
            .iter()
            .find(|(n, _)| *n == net)
            .map(|(_, p)| *p)
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<EndpointId> {
        self.entries
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, peer)| *peer)
    }

    /// Whether a packet from `peer` with source `src` is plausible.
    pub fn source_ok(&self, peer: EndpointId, src: IpAddr) -> bool {
        self.lookup(src) == Some(peer)
    }

    pub fn entries(&self) -> &[(IpNet, EndpointId)] {
        &self.entries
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
        assert_eq!(t.entries().len(), 1);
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
