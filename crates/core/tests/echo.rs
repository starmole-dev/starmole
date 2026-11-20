use iroh::protocol::Router;
use meshknit_core::echo::{self, Echo, PathKind};
use meshknit_core::testing::{bind, loopback_addr};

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
    assert!(
        client
            .connect(server_addr, b"meshknit/nope/0")
            .await
            .is_err()
    );

    client.close().await;
    router.shutdown().await.unwrap();
}
