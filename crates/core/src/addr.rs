//! Key-derived IPv6 overlay addresses.
//!
//! ```text
//! | fd (8) | network prefix (40) | node suffix (80) |
//! ```
//!
//! FROZEN: changing anything here renumbers every node in every network. The test
//! vectors below must never change.

use std::net::Ipv6Addr;

use ipnet::Ipv6Net;

use crate::{EndpointId, network::NetworkId};

const NET_PREFIX_DOMAIN: &[u8] = b"starmole/net-prefix/v1";
const NODE_ADDR_DOMAIN: &[u8] = b"starmole/node-addr/v1";

/// The network's `/48` in ULA space.
pub fn network_prefix(net: &NetworkId) -> Ipv6Net {
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1..6].copy_from_slice(&hash(NET_PREFIX_DOMAIN, net.as_bytes())[..5]);
    Ipv6Net::new(Ipv6Addr::from(octets), 48).expect("48 is a valid prefix length")
}

/// The overlay address of `node` within `net`.
pub fn overlay_addr(net: &NetworkId, node: &EndpointId) -> Ipv6Addr {
    let mut octets = network_prefix(net).addr().octets();
    octets[6..].copy_from_slice(&hash(NODE_ADDR_DOMAIN, node.as_bytes())[..10]);
    Ipv6Addr::from(octets)
}

fn hash(domain: &[u8], key: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(key);
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    fn key(seed: u8) -> iroh::PublicKey {
        SecretKey::from_bytes(&[seed; 32]).public()
    }

    #[test]
    fn frozen_vectors() {
        let net = NetworkId::new(key(1));
        assert_eq!(network_prefix(&net).to_string(), "fdfd:cb85:7eed::/48");
        assert_eq!(
            overlay_addr(&net, &key(2)).to_string(),
            "fdfd:cb85:7eed:cb91:4d66:da37:7ca9:ef5b"
        );
        assert_eq!(
            overlay_addr(&net, &key(3)).to_string(),
            "fdfd:cb85:7eed:ea1b:1887:d2d0:29a6:fb2a"
        );

        let other = NetworkId::new(key(4));
        assert_eq!(
            overlay_addr(&other, &key(2)).to_string(),
            "fdaf:2aa3:2571:cb91:4d66:da37:7ca9:ef5b"
        );
    }

    #[test]
    fn addr_is_ula_inside_network_prefix() {
        let net = NetworkId::new(key(1));
        let prefix = network_prefix(&net);
        assert_eq!(prefix.addr().octets()[0], 0xfd);
        assert_eq!(prefix.prefix_len(), 48);
        assert!(prefix.contains(&overlay_addr(&net, &key(2))));
    }

    #[test]
    fn node_suffix_is_independent_of_network() {
        let a = overlay_addr(&NetworkId::new(key(1)), &key(2)).octets();
        let b = overlay_addr(&NetworkId::new(key(4)), &key(2)).octets();
        assert_ne!(a[..6], b[..6]);
        assert_eq!(a[6..], b[6..]);
    }

    #[test]
    fn different_nodes_get_different_addrs() {
        let net = NetworkId::new(key(1));
        assert_ne!(overlay_addr(&net, &key(2)), overlay_addr(&net, &key(3)));
    }
}
