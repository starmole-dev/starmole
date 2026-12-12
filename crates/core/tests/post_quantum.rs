use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use iroh::Endpoint;
use iroh::endpoint::presets;
use iroh::protocol::Router;
use rustls::crypto::{CryptoProvider, ring};
use starmole_core::echo::{self, Echo};
use starmole_core::testing::{bind, loopback_addr};

/// A plain iroh endpoint that only offers the classical X25519 key exchange, like a peer
/// on an older starmole.
async fn classical() -> Endpoint {
    let provider = CryptoProvider {
        kx_groups: vec![ring::kx_group::X25519],
        ..ring::default_provider()
    };
    Endpoint::builder(presets::Minimal)
        .crypto_provider(Arc::new(provider))
        .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .unwrap()
        .bind()
        .await
        .unwrap()
}

#[tokio::test]
async fn peers_agree_on_post_quantum_key_exchange() {
    let server = bind().await;
    let server_addr = loopback_addr(&server);
    let router = Router::builder(server).accept(echo::ALPN, Echo).spawn();

    let client = bind().await;
    let conn = client.connect(server_addr, echo::ALPN).await.unwrap();
    echo::ping(&conn, 0).await.unwrap();

    client.close().await;
    router.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_classical_peer_cant_connect() {
    let server = bind().await;
    let server_addr = loopback_addr(&server);
    let router = Router::builder(server).accept(echo::ALPN, Echo).spawn();

    let client = classical().await;
    let result = match client.connect(server_addr, echo::ALPN).await {
        Ok(conn) => echo::ping(&conn, 0).await.map(|_| ()),
        Err(e) => Err(e.into()),
    };
    assert!(result.is_err(), "a classical key exchange was accepted");

    client.close().await;
    router.shutdown().await.unwrap();
}

#[tokio::test]
async fn connecting_to_a_classical_peer_fails() {
    let server = classical().await;
    let server_addr = loopback_addr(&server);
    let router = Router::builder(server).accept(echo::ALPN, Echo).spawn();

    let client = bind().await;
    assert!(client.connect(server_addr, echo::ALPN).await.is_err());

    client.close().await;
    router.shutdown().await.unwrap();
}
