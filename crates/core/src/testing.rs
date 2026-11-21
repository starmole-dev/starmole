//! Helpers for tests that need real endpoints on loopback. Enabled by the `test-support`
//! feature.

use std::net::{Ipv4Addr, SocketAddr};

use iroh::{Endpoint, EndpointAddr, SecretKey, TransportAddr};

use crate::config::{AddressLookup, NetworkConfig};
use crate::endpoint;

/// No relays, no address lookup.
pub fn local_only() -> NetworkConfig {
    NetworkConfig {
        id: None,
        relays: vec![],
        address_lookup: AddressLookup::Off,
        port: None,
        issuer: None,
        ssh_ca: vec![],
    }
}

/// Binds an endpoint on 127.0.0.1 with a fresh key.
pub async fn bind() -> Endpoint {
    bind_with(SecretKey::generate()).await
}

/// Binds an endpoint on 127.0.0.1 with the given key.
pub async fn bind_with(key: SecretKey) -> Endpoint {
    endpoint::builder(key, &local_only())
        .expect("valid network config")
        .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("valid bind address")
        .bind()
        .await
        .expect("bind loopback endpoint")
}

/// The endpoint's address with only its loopback socket, so dialing needs no lookup.
pub fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
    let port = ep
        .addr()
        .addrs
        .iter()
        .find_map(|a| match a {
            TransportAddr::Ip(addr) => Some(addr.port()),
            _ => None,
        })
        .expect("endpoint has an ip address");
    EndpointAddr::from_parts(
        ep.id(),
        [TransportAddr::Ip(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            port,
        )))],
    )
}
