//! Building an iroh [`Endpoint`] from our identity and config.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use anyhow::Result;
use iroh::address_lookup::{DnsAddressLookup, MemoryLookup, PkarrPublisher, PkarrResolver};
use iroh::endpoint::{
    AfterHandshakeOutcome, Builder, ConnectOptions, Connection, EndpointHooks, VarInt, presets,
};
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, SecretKey, TransportAddr};
use noq_proto::crypto::rustls::HandshakeData;
use rustls::NamedGroup;

use crate::config::{AddressLookup, Config, NetworkConfig, Relay};
use crate::congestion::Congestion;
use crate::limits;

/// Maps configured relays to an iroh [`RelayMode`]. `"default"` expands to n0's
/// production relays.
pub fn relay_mode(relays: &[Relay]) -> RelayMode {
    match relays {
        [] => RelayMode::Disabled,
        [Relay::Default] => RelayMode::Default,
        _ => {
            let map = RelayMap::empty();
            for relay in relays {
                match relay {
                    Relay::Default => map.extend(&iroh::defaults::prod::default_relay_map()),
                    Relay::Url(url) => map.extend(&RelayMap::from(url.clone())),
                }
            }
            RelayMode::Custom(map)
        }
    }
}

/// An endpoint builder with our identity, relays, address lookup and listen port, that
/// only keeps peer connections with a post-quantum key exchange
/// (see [`PostQuantumOnly`]). Callers add ALPNs (or use a `Router`) and bind.
pub fn builder(secret: SecretKey, network: &NetworkConfig) -> Result<Builder> {
    let mut builder = match &network.address_lookup {
        AddressLookup::N0 => Endpoint::builder(presets::N0),
        AddressLookup::Off => Endpoint::builder(presets::Minimal),
        AddressLookup::Custom { pkarr, dns } => {
            let builder = Endpoint::builder(presets::Minimal)
                .address_lookup(PkarrPublisher::builder(pkarr.clone()))
                .address_lookup(PkarrResolver::builder(pkarr.clone()));
            match dns {
                Some(origin) => builder.address_lookup(DnsAddressLookup::builder(origin.clone())),
                None => builder,
            }
        }
    };
    if let Some(port) = network.port {
        builder = builder
            .clear_ip_transports()
            .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))?
            .bind_addr(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))?;
    }
    Ok(builder
        .secret_key(secret)
        .transport_config(Congestion::Cubic.transport_config())
        .hooks(PostQuantumOnly)
        .relay_mode(relay_mode(&network.relays)))
}

/// Binds an endpoint like [`builder`]'s on the addresses in `file`, where the last one listened,
/// and saves where this one does. Peers that still have a connection to a daemon that was
/// killed send new ones to its old port, and reach this one there. Where config names a port,
/// or others took the old ones, it's as without the file.
pub async fn bind_again(
    secret: SecretKey,
    network: &NetworkConfig,
    file: &Path,
) -> Result<Endpoint> {
    if network.port.is_some() {
        return Ok(builder(secret, network)?.bind().await?);
    }
    let last: Vec<SocketAddr> = std::fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.parse().ok())
        .collect();
    let mut again = builder(secret.clone(), network)?;
    for addr in &last {
        again = again.bind_addr(*addr)?;
    }
    let endpoint = match again.bind().await {
        Ok(endpoint) => endpoint,
        Err(e) if !last.is_empty() => {
            tracing::info!("listening on new ports, the last ones aren't free: {e:#}");
            builder(secret, network)?.bind().await?
        }
        Err(e) => return Err(e.into()),
    };
    let now = endpoint.bound_sockets();
    if now != last {
        let text: String = now.iter().map(|addr| format!("{addr}\n")).collect();
        if let Err(e) = std::fs::write(file, text) {
            tracing::warn!("couldn't save the ports to {}: {e}", file.display());
        }
    }
    Ok(endpoint)
}

/// Connects to `peer` on `alpn` to ask one small thing. Whoever that is gets no more room here
/// than a stranger who connects does.
pub async fn ask(
    endpoint: &Endpoint,
    peer: impl Into<EndpointAddr>,
    alpn: &[u8],
) -> Result<Connection> {
    let config = Congestion::Cubic.build(limits::only_mine(limits::stranger()));
    let options = ConnectOptions::new().with_transport_config(config);
    let connecting = endpoint.connect_with_opts(peer, alpn, options).await?;
    Ok(connecting.await?)
}

/// Closes peer connections whose key exchange wasn't the post-quantum hybrid
/// X25519MLKEM768, so traffic recorded today can't be decrypted by a future quantum
/// computer. iroh prefers the hybrid but falls back to plain X25519 for peers that lack
/// it; older starmole versions are refused instead. Relay and DNS connections keep
/// iroh's default, since what they carry is already end-to-end encrypted.
#[derive(Debug)]
struct PostQuantumOnly;

impl EndpointHooks for PostQuantumOnly {
    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        let group = conn
            .handshake_data()
            .and_then(|data| data.downcast::<HandshakeData>().ok())
            .and_then(|data| data.negotiated_key_exchange_group);
        if group == Some(NamedGroup::X25519MLKEM768) {
            return AfterHandshakeOutcome::accept();
        }
        tracing::warn!(
            peer = %conn.remote_id().fmt_short(),
            ?group,
            "refused a connection without post-quantum key exchange; the peer needs a newer starmole"
        );
        AfterHandshakeOutcome::Reject {
            error_code: CLASSICAL_KEY_EXCHANGE,
            reason: b"post-quantum key exchange required".to_vec(),
        }
    }
}

/// Close code for [`PostQuantumOnly`].
const CLASSICAL_KEY_EXCHANGE: VarInt = VarInt::from_u32(0x5051);

/// Adds a lookup service to `ep` holding the `addrs` of peers in `config`. Keep the
/// returned handle to update it with [`update_static_addrs`].
pub fn add_static_addrs(ep: &Endpoint, config: &Config) -> Result<MemoryLookup> {
    let lookup = MemoryLookup::new();
    for addr in static_addrs(config) {
        lookup.add_endpoint_info(addr);
    }
    ep.address_lookup()?.add(lookup.clone());
    Ok(lookup)
}

/// Replaces the static addresses from `old` with those from `new`.
pub fn update_static_addrs(lookup: &MemoryLookup, old: &Config, new: &Config) {
    for peer in &old.peers {
        lookup.remove_endpoint_info(peer.node);
    }
    if let Some(service) = &old.credential.service {
        lookup.remove_endpoint_info(service.node);
    }
    for addr in static_addrs(new) {
        lookup.add_endpoint_info(addr);
    }
}

/// Addresses of peers with `addrs` in config, and of the auth service there, for dialing
/// them without lookup.
pub fn static_addrs(config: &Config) -> Vec<EndpointAddr> {
    let peers = config.peers.iter().map(|p| (p.node, &p.addrs));
    let service = config.credential.service.iter().map(|s| (s.node, &s.addrs));
    peers
        .chain(service)
        .filter(|(_, addrs)| !addrs.is_empty())
        .map(|(node, addrs)| {
            EndpointAddr::from_parts(node, addrs.iter().map(|a| TransportAddr::Ip(*a)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Relay {
        Relay::Url(s.parse().unwrap())
    }

    #[test]
    fn no_relays_disables_relaying() {
        assert!(matches!(relay_mode(&[]), RelayMode::Disabled));
    }

    #[test]
    fn default_alone_is_default_mode() {
        assert!(matches!(relay_mode(&[Relay::Default]), RelayMode::Default));
    }

    #[test]
    fn custom_urls_only() {
        let mode = relay_mode(&[url("https://a.example.com"), url("https://b.example.com")]);
        let RelayMode::Custom(map) = mode else {
            panic!("expected custom")
        };
        assert_eq!(map.len(), 2);
        assert!(map.contains(&"https://a.example.com".parse().unwrap()));
    }

    #[test]
    fn custom_plus_default_includes_n0_relays() {
        let n0 = iroh::defaults::prod::default_relay_map();
        let RelayMode::Custom(map) = relay_mode(&[url("https://a.example.com"), Relay::Default])
        else {
            panic!("expected custom")
        };
        assert_eq!(map.len(), n0.len() + 1);
        for u in n0.urls::<Vec<_>>() {
            assert!(map.contains(&u));
        }
    }

    #[tokio::test]
    async fn listens_on_the_same_ports_again() {
        let (dir, key) = (tempfile::tempdir().unwrap(), SecretKey::generate());
        let file = dir.path().join("listen");
        let network = crate::testing::local_only();
        let bind = async || bind_again(key.clone(), &network, &file).await.unwrap();

        // Resolves once whoever had `addr` has let go of it.
        let free = async |addr: SocketAddr| loop {
            match std::net::UdpSocket::bind(addr) {
                Ok(socket) => break socket,
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            }
        };

        // Other tests take free ports all the time, sometimes these in between.
        let mut tries = 0;
        let ports = loop {
            // On loopback, as the addresses come from the file.
            std::fs::write(&file, "127.0.0.1:0\n[::1]:0\n").unwrap();
            let first = bind().await;
            let ports = first.bound_sockets();
            assert!(ports.iter().all(|addr| addr.port() != 0), "{ports:?}");
            first.close().await;
            drop(first);
            for port in &ports {
                free(*port).await;
            }
            let second = bind().await;
            let again = second.bound_sockets();
            second.close().await;
            if again == ports {
                break ports;
            }
            tries += 1;
            assert!(tries < 5, "{again:?} after {ports:?}");
        };

        let taken = free(ports[0]).await;
        let third = bind().await;
        assert!(!third.bound_sockets().contains(&ports[0]));
        third.close().await;
        drop(taken);
    }

    #[tokio::test]
    async fn self_hosted_lookup_builds_an_endpoint() {
        let network = NetworkConfig {
            address_lookup: AddressLookup::Custom {
                pkarr: "http://127.0.0.1:1/pkarr".parse().unwrap(),
                dns: Some("dns.example.com".into()),
            },
            relays: vec![],
            ..NetworkConfig::default()
        };
        let ep = builder(SecretKey::generate(), &network)
            .unwrap()
            .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap()
            .bind()
            .await
            .unwrap();
        assert!(ep.address_lookup().is_ok());
        ep.close().await;
    }
}
