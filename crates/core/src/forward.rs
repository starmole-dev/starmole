//! Config types for TCP forwarding: what a client listens on, and what a server lets
//! peers reach.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::LazyLock;

use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer};

/// `[BIND:]LPORT:HOST:RPORT`, as in ssh's `-L`. Listens on `BIND:LPORT` (default
/// `127.0.0.1`) and connects each connection to `HOST:RPORT` as resolved by the peer.
/// IPv6 addresses go in brackets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LocalForward {
    pub listen: SocketAddr,
    pub host: String,
    pub port: u16,
}

impl FromStr for LocalForward {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let parts = split_colons(s);
        let (bind, lport, host, rport) = match parts.as_slice() {
            [lport, host, rport] => (None, lport, host, rport),
            [bind, lport, host, rport] => (Some(bind), lport, host, rport),
            _ => bail!("invalid forward {s:?}, expected [BIND:]LPORT:HOST:RPORT"),
        };
        let bind = match bind {
            Some(bind) => unbracket(bind)
                .parse()
                .with_context(|| format!("invalid bind address in {s:?}"))?,
            None => IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let host = unbracket(host);
        if host.is_empty() {
            bail!("empty host in {s:?}");
        }
        Ok(Self {
            listen: SocketAddr::new(bind, parse_port(lport, s)?),
            host: host.to_string(),
            port: parse_port(rport, s)?,
        })
    }
}

impl fmt::Display for LocalForward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (listen, host, port) = (self.listen, &self.host, self.port);
        if host.contains(':') {
            write!(f, "{listen} -> [{host}]:{port}")
        } else {
            write!(f, "{listen} -> {host}:{port}")
        }
    }
}

/// Where to run a SOCKS5 proxy: a port (on `127.0.0.1`) or an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocksListen(pub SocketAddr);

impl FromStr for SocksListen {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        if let Ok(port) = s.parse::<u16>() {
            return Ok(Self(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)));
        }
        s.parse()
            .map(Self)
            .with_context(|| format!("invalid socks address {s:?}, expected PORT or ADDR:PORT"))
    }
}

/// A destination peers may reach: one `ADDR:PORT`, or a network (`CIDR` or bare
/// address) on any port. Matched against addresses after the server resolves names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposeRule {
    Socket(SocketAddr),
    Net(IpNet),
}

impl ExposeRule {
    /// Whether peers may reach `addr`. IPv4-mapped IPv6 addresses count as the IPv4 address.
    /// Loopback, link-local, cloud metadata, unspecified and multicast addresses are only
    /// reached by a rule inside their range, and an address of this machine only by a rule
    /// for that address alone, so `0.0.0.0/0` or a rule for the LAN doesn't open this
    /// machine's own services.
    pub fn allows(&self, addr: &SocketAddr) -> bool {
        let ip = addr.ip().to_canonical();
        match self {
            ExposeRule::Socket(socket) => {
                socket.ip().to_canonical() == ip && socket.port() == addr.port()
            }
            ExposeRule::Net(net) => {
                net.contains(&ip)
                    && match special_range(ip) {
                        Some(range) => range.contains(net),
                        None => net.prefix_len() == net.max_prefix_len() || !is_this_machine(ip),
                    }
            }
        }
    }
}

/// Whether a wide rule containing `net` may reach `ip`: not when `ip` is in a range of
/// addresses that aren't somewhere else on the network, unless `net` is inside that range
/// too.
pub fn wide_rule_reaches(net: &IpNet, ip: IpAddr) -> bool {
    special_range(ip.to_canonical()).is_none_or(|range| range.contains(net))
}

/// The range of addresses that aren't somewhere else on the network, if `ip` is in one:
/// this machine, the link, and where cloud providers serve instance metadata.
fn special_range(ip: IpAddr) -> Option<IpNet> {
    static RANGES: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
        [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255/32",
            "100.100.100.200/32",
            "168.63.129.16/32",
            "192.0.0.192/32",
            "::/128",
            "::1/128",
            "fe80::/10",
            "ff00::/8",
            "fd00:ec2::254/128",
            "fd20:ce::254/128",
        ]
        .iter()
        .map(|range| range.parse().expect("valid range"))
        .collect()
    });
    RANGES.iter().copied().find(|range| range.contains(&ip))
}

/// Whether `ip` is one of this machine's own addresses: only those can be bound.
fn is_this_machine(ip: IpAddr) -> bool {
    std::net::UdpSocket::bind((ip, 0)).is_ok()
}

impl FromStr for ExposeRule {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        if let Ok(socket) = s.parse() {
            return Ok(Self::Socket(socket));
        }
        if let Ok(net) = s.parse() {
            return Ok(Self::Net(net));
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Self::Net(IpNet::from(ip)));
        }
        Err(anyhow!(
            "invalid expose rule {s:?}: expected ADDR:PORT, CIDR or ADDR (names aren't \
             allowed; rules match resolved addresses, e.g. 127.0.0.1:8250)"
        ))
    }
}

/// Splits on `:` outside `[...]`.
fn split_colons(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut depth) = (0, 0u32);
    for (i, c) in s.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ':' if depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

fn unbracket(s: &str) -> &str {
    s.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(s)
}

fn parse_port(s: &str, whole: &str) -> Result<u16> {
    match s.parse() {
        Ok(0) | Err(_) => bail!("invalid port {s:?} in {whole:?}"),
        Ok(port) => Ok(port),
    }
}

macro_rules! deserialize_from_str {
    ($($ty:ty),*) => {$(
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                String::deserialize(d)?
                    .parse()
                    .map_err(|e: anyhow::Error| serde::de::Error::custom(format!("{e:#}")))
            }
        }
    )*};
}

deserialize_from_str!(LocalForward, SocksListen, ExposeRule);

#[cfg(test)]
mod tests {
    use super::*;

    fn fwd(s: &str) -> LocalForward {
        s.parse().unwrap()
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn forward_without_bind_listens_on_loopback() {
        let f = fwd("8250:localhost:8250");
        assert_eq!(f.listen, addr("127.0.0.1:8250"));
        assert_eq!((f.host.as_str(), f.port), ("localhost", 8250));
    }

    #[test]
    fn forward_with_bind() {
        let f = fwd("0.0.0.0:12222:100.72.0.226:22");
        assert_eq!(f.listen, addr("0.0.0.0:12222"));
        assert_eq!((f.host.as_str(), f.port), ("100.72.0.226", 22));
    }

    #[test]
    fn forward_with_ipv6() {
        let f = fwd("[::1]:8080:[fd00::5]:80");
        assert_eq!(f.listen, addr("[::1]:8080"));
        assert_eq!((f.host.as_str(), f.port), ("fd00::5", 80));
        assert_eq!(f.to_string(), "[::1]:8080 -> [fd00::5]:80");
    }

    #[test]
    fn forward_rejects_malformed() {
        for bad in [
            "",
            "8080",
            "8080:host",
            "a:b:c:d:e",
            "x:host:80",
            "8080:host:0",
            "8080::80",
            "nope:8080:host:80",
            "70000:host:80",
        ] {
            assert!(bad.parse::<LocalForward>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn socks_port_or_address() {
        assert_eq!(
            "1080".parse::<SocksListen>().unwrap().0,
            addr("127.0.0.1:1080")
        );
        assert_eq!(
            "[::1]:1080".parse::<SocksListen>().unwrap().0,
            addr("[::1]:1080")
        );
        assert!("localhost:1080".parse::<SocksListen>().is_err());
    }

    #[test]
    fn expose_socket_matches_exactly() {
        let rule: ExposeRule = "127.0.0.1:8250".parse().unwrap();
        assert!(rule.allows(&addr("127.0.0.1:8250")));
        assert!(!rule.allows(&addr("127.0.0.1:8251")));
        assert!(!rule.allows(&addr("127.0.0.2:8250")));
    }

    #[test]
    fn expose_network_matches_any_port() {
        let rule: ExposeRule = "192.168.1.0/24".parse().unwrap();
        assert!(rule.allows(&addr("192.168.1.10:80")));
        assert!(rule.allows(&addr("192.168.1.255:65535")));
        assert!(!rule.allows(&addr("192.168.2.1:80")));
    }

    #[test]
    fn expose_bare_address_is_a_host_network() {
        let rule: ExposeRule = "10.0.0.5".parse().unwrap();
        assert!(rule.allows(&addr("10.0.0.5:22")));
        assert!(!rule.allows(&addr("10.0.0.6:22")));
        let v6: ExposeRule = "fd00::/8".parse().unwrap();
        assert!(v6.allows(&addr("[fd12::1]:443")));
        assert!(!v6.allows(&addr("127.0.0.1:443")));
    }

    #[test]
    fn wide_rules_leave_out_this_machine_and_link_local() {
        let v4: ExposeRule = "0.0.0.0/0".parse().unwrap();
        let v6: ExposeRule = "::/0".parse().unwrap();
        assert!(v4.allows(&addr("93.184.215.14:443")));
        assert!(v4.allows(&addr("192.168.1.10:22")));
        for local in [
            "127.0.0.1:22",
            "169.254.169.254:80",
            "0.0.0.0:22",
            "224.0.0.1:80",
            "100.100.100.200:80",
            "168.63.129.16:80",
        ] {
            assert!(!v4.allows(&addr(local)), "{local}");
        }
        assert!(v6.allows(&addr("[2001:db8::1]:443")));
        for local in ["[::1]:22", "[fe80::1]:22", "[::]:22", "[fd00:ec2::254]:80"] {
            assert!(!v6.allows(&addr(local)), "{local}");
        }
    }

    #[test]
    fn a_network_rule_leaves_out_this_machines_own_addresses() {
        // The address this machine would send from, if it has a network at all.
        let Some(own) = std::net::UdpSocket::bind("0.0.0.0:0")
            .and_then(|socket| {
                socket.connect("192.0.2.1:9")?;
                socket.local_addr()
            })
            .ok()
            .filter(|own| !own.ip().is_loopback())
        else {
            return;
        };
        let own = SocketAddr::new(own.ip(), 22);
        let wide: ExposeRule = "0.0.0.0/0".parse().unwrap();
        assert!(!wide.allows(&own), "{own}");
        let only: ExposeRule = own.ip().to_string().parse().unwrap();
        assert!(only.allows(&own));
        let socket: ExposeRule = own.to_string().parse().unwrap();
        assert!(socket.allows(&own));
    }

    #[test]
    fn mapped_addresses_count_as_ipv4() {
        let wide: ExposeRule = "::/0".parse().unwrap();
        assert!(!wide.allows(&addr("[::ffff:127.0.0.1]:22")));
        assert!(!wide.allows(&addr("[::ffff:192.168.1.10]:22")));
        let lan: ExposeRule = "192.168.1.0/24".parse().unwrap();
        assert!(lan.allows(&addr("[::ffff:192.168.1.10]:22")));
        let socket: ExposeRule = "127.0.0.1:8250".parse().unwrap();
        assert!(socket.allows(&addr("[::ffff:127.0.0.1]:8250")));
    }

    #[test]
    fn rules_inside_a_local_range_reach_it() {
        let loopback: ExposeRule = "127.0.0.0/8".parse().unwrap();
        assert!(loopback.allows(&addr("127.0.0.1:22")));
        let metadata: ExposeRule = "169.254.169.254".parse().unwrap();
        assert!(metadata.allows(&addr("169.254.169.254:80")));
        let v6: ExposeRule = "::1".parse().unwrap();
        assert!(v6.allows(&addr("[::1]:22")));
    }

    #[test]
    fn expose_rejects_names() {
        let err = "localhost:8250"
            .parse::<ExposeRule>()
            .unwrap_err()
            .to_string();
        assert!(err.contains("resolved addresses"), "{err}");
    }
}
