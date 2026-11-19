use std::sync::Arc;

use iroh::SecretKey;
use iroh::endpoint::ConnectionError;
use iroh::protocol::Router;
use tailormesh_core::config::Config;
use tailormesh_core::echo::{self, Echo};
use tailormesh_core::guard::{CLOSE_NOT_ALLOWED, Guarded};
use tailormesh_core::policy::AllowlistPolicy;
use tailormesh_core::testing::{bind, bind_with, loopback_addr};

#[tokio::test]
async fn members_get_through_and_strangers_are_closed() {
    let member_key = SecretKey::generate();
    let config = Config::parse(&format!(
        "[[peer]]\nname = \"m\"\nnode = \"{}\"",
        member_key.public()
    ))
    .unwrap();
    let policy = Arc::new(AllowlistPolicy::from_config(&config));

    let server = bind().await;
    let server_addr = loopback_addr(&server);
    let router = Router::builder(server)
        .accept(echo::ALPN, Guarded::new(Echo, policy))
        .spawn();

    let member = bind_with(member_key).await;
    let conn = member
        .connect(server_addr.clone(), echo::ALPN)
        .await
        .unwrap();
    echo::ping(&conn, 1).await.unwrap();

    let stranger = bind().await;
    // The handshake succeeds; the guard closes the connection right after.
    let conn = stranger.connect(server_addr, echo::ALPN).await.unwrap();
    assert!(echo::ping(&conn, 1).await.is_err());
    match conn.closed().await {
        ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, CLOSE_NOT_ALLOWED.into());
        }
        other => panic!("expected application close, got {other:?}"),
    }

    member.close().await;
    stranger.close().await;
    router.shutdown().await.unwrap();
}
