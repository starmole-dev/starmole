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

/// The UDP source port, if this is an unfragmented UDP packet (or the first fragment of
/// one). IPv6 extension headers are not followed.
pub fn udp_src_port(packet: &[u8]) -> Option<u16> {
    let header_len = match packet.first()? >> 4 {
        4 => {
            let fragment_offset = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]) & 0x1fff;
            if *packet.get(9)? != UDP || fragment_offset != 0 {
                return None;
            }
            usize::from(packet[0] & 0x0f) * 4
        }
        6 if *packet.get(6)? == UDP => 40,
        _ => return None,
    };
    let port = packet.get(header_len..header_len + 2)?;
    Some(u16::from_be_bytes([port[0], port[1]]))
}

const UDP: u8 = 17;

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

    fn udp(src: &str, dst: &str, sport: u16) -> Vec<u8> {
        let mut payload = sport.to_be_bytes().to_vec();
        payload.extend_from_slice(&[0x11, 0x5c, 0, 8, 0, 0]);
        let mut p = packet(ip(src), ip(dst), &payload);
        match p[0] >> 4 {
            4 => p[9] = UDP,
            _ => p[6] = UDP,
        }
        p
    }

    #[test]
    fn udp_source_port_v4_and_v6() {
        assert_eq!(udp_src_port(&udp("10.0.0.1", "10.0.0.2", 4433)), Some(4433));
        assert_eq!(udp_src_port(&udp("fd00::1", "fd00::2", 51000)), Some(51000));
    }

    #[test]
    fn udp_source_port_ignores_other_protocols_and_later_fragments() {
        assert_eq!(
            udp_src_port(&packet(ip("10.0.0.1"), ip("10.0.0.2"), &[0; 8])),
            None
        );
        let mut later_fragment = udp("10.0.0.1", "10.0.0.2", 4433);
        later_fragment[7] = 0x10;
        assert_eq!(udp_src_port(&later_fragment), None);
        assert_eq!(udp_src_port(&udp("10.0.0.1", "10.0.0.2", 1)[..21]), None);
    }

    #[test]
    fn rejects_short_or_unknown() {
        assert_eq!(addrs(&[]), None);
        assert_eq!(addrs(&[0x45; 19]), None);
        assert_eq!(addrs(&[0x60; 39]), None);
        assert_eq!(addrs(&[0x50; 60]), None);
    }
}
