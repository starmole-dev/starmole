use std::net::{Ipv4Addr, SocketAddr};

use iroh::protocol::Router;
use iroh::{EndpointAddr, SecretKey, TransportAddr};
use tailormesh_core::config::NetworkConfig;
use tailormesh_core::echo::{self, Echo, PathKind};
use tailormesh_core::endpoint;

fn local_only() -> NetworkConfig {
    NetworkConfig {
        id: None,
        relays: vec![],
        address_lookup: false,
    }
}

async fn bind() -> iroh::Endpoint {
    endpoint::builder(SecretKey::generate(), &local_only())
        .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .unwrap()
        .bind()
        .await
        .unwrap()
}

fn loopback_addr(ep: &iroh::Endpoint) -> EndpointAddr {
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

#[tokio::test]
async fn ping_over_direct_path() {
    let server = bind().await;
    let server_addr = loopback_addr(&server);
    let router = Router::builder(server).accept(echo::ALPN, Echo).spawn();

    let client = bind().await;
    let conn = client
        .connect(server_addr.clone(), echo::ALPN)
        .await
        .unwrap();
    assert_eq!(conn.remote_id(), server_addr.id);

    for seq in 0..3 {
        echo::ping(&conn, seq).await.unwrap();
    }
    assert!(matches!(echo::selected_path(&conn), PathKind::Direct(_)));

    conn.close(0u32.into(), b"done");
    client.close().await;
    router.shutdown().await.unwrap();
}

#[tokio::test]
async fn connecting_with_unknown_alpn_fails() {
    let server = bind().await;
    let server_addr = loopback_addr(&server);
    let router = Router::builder(server).accept(echo::ALPN, Echo).spawn();

    let client = bind().await;
    assert!(client.connect(server_addr, b"x/nope/0").await.is_err());

    client.close().await;
    router.shutdown().await.unwrap();
}
