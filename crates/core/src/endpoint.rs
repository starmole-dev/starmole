//! Building an iroh [`Endpoint`] from our identity and config.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::Result;
use iroh::address_lookup::{DnsAddressLookup, MemoryLookup, PkarrPublisher, PkarrResolver};
use iroh::endpoint::{Builder, presets};
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, SecretKey, TransportAddr};

use crate::config::{AddressLookup, Config, NetworkConfig, Relay};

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

/// An endpoint builder with our identity, relays, address lookup and listen port
/// applied. Callers add ALPNs (or use a `Router`) and bind.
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
        .relay_mode(relay_mode(&network.relays)))
}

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
    for addr in static_addrs(new) {
        lookup.add_endpoint_info(addr);
    }
}

/// Addresses of peers with `addrs` in config, for dialing them without lookup.
pub fn static_addrs(config: &Config) -> Vec<EndpointAddr> {
    config
        .peers
        .iter()
        .filter(|p| !p.addrs.is_empty())
        .map(|p| EndpointAddr::from_parts(p.node, p.addrs.iter().map(|a| TransportAddr::Ip(*a))))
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
