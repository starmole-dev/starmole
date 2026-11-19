//! Just enough IP header parsing to route packets and check their source.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addrs {
    pub src: IpAddr,
    pub dst: IpAddr,
}

/// Source and destination of an IPv4 or IPv6 packet, or `None` if it's neither or too
/// short to hold a header.
pub fn addrs(packet: &[u8]) -> Option<Addrs> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let src: [u8; 4] = packet[12..16].try_into().ok()?;
            let dst: [u8; 4] = packet[16..20].try_into().ok()?;
            Some(Addrs {
                src: Ipv4Addr::from(src).into(),
                dst: Ipv4Addr::from(dst).into(),
            })
        }
        6 if packet.len() >= 40 => {
            let src: [u8; 16] = packet[8..24].try_into().ok()?;
            let dst: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(Addrs {
                src: Ipv6Addr::from(src).into(),
                dst: Ipv6Addr::from(dst).into(),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal packet with the given addresses (header fields other than version and
    /// addresses are zero) followed by `payload`.
    pub(crate) fn packet(src: IpAddr, dst: IpAddr, payload: &[u8]) -> Vec<u8> {
        let mut p = match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let mut h = vec![0u8; 20];
                h[0] = 0x45;
                h[12..16].copy_from_slice(&s.octets());
                h[16..20].copy_from_slice(&d.octets());
                h
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                let mut h = vec![0u8; 40];
                h[0] = 0x60;
                h[8..24].copy_from_slice(&s.octets());
                h[24..40].copy_from_slice(&d.octets());
                h
            }
            _ => panic!("mixed address families"),
        };
        p.extend_from_slice(payload);
        p
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_ipv4() {
        let p = packet(ip("10.0.0.1"), ip("192.168.1.7"), b"x");
        assert_eq!(
            addrs(&p),
            Some(Addrs {
                src: ip("10.0.0.1"),
                dst: ip("192.168.1.7")
            })
        );
    }

    #[test]
    fn parses_ipv6() {
        let p = packet(ip("fd00::1"), ip("fd00::2"), b"");
        assert_eq!(
            addrs(&p),
            Some(Addrs {
                src: ip("fd00::1"),
                dst: ip("fd00::2")
            })
        );
    }

    #[test]
    fn rejects_short_or_unknown() {
        assert_eq!(addrs(&[]), None);
        assert_eq!(addrs(&[0x45; 19]), None);
        assert_eq!(addrs(&[0x60; 39]), None);
        assert_eq!(addrs(&[0x50; 60]), None);
    }
}
