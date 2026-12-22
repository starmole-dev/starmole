use std::net::SocketAddr;
use std::sync::Arc;

use iroh::SecretKey;
use iroh::endpoint::Connection;
use iroh::protocol::Router;
use starmole_core::config::Config;
use starmole_core::policy::AllowlistPolicy;
use starmole_core::testing::{bind, bind_with, loopback_addr};
use starmole_proto_fwd::socks::{self, Reply};
use starmole_proto_fwd::{ALPN, ConnectError, ForwardServer, connect_through};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Join};
use tokio::net::{TcpListener, TcpStream};

/// Reads until EOF, then answers `got:<data>` and closes. Exercises half-close.
async fn reply_after_eof_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut data = Vec::new();
                tcp.read_to_end(&mut data).await.unwrap();
                tcp.write_all(b"got:").await.unwrap();
                tcp.write_all(&data).await.unwrap();
            });
        }
    });
    addr
}

struct Harness {
    router: Router,
    client: iroh::Endpoint,
    conn: Connection,
}

impl Harness {
    async fn new(caps: &str, expose: &str) -> Self {
        let key = SecretKey::generate();
        let config = Config::parse(&format!(
            "[[peer]]\nname = \"c\"\nnode = \"{}\"\ncaps = {caps}\n[expose]\nforward = {expose}",
            key.public()
        ))
        .unwrap();
        let server = bind().await;
        let addr = loopback_addr(&server);
        let router = Router::builder(server)
            .accept(
                ALPN,
                ForwardServer::new(Arc::new(AllowlistPolicy::from_config(&config))),
            )
            .spawn();
        let client = bind_with(key).await;
        let conn = client.connect(addr, ALPN).await.unwrap();
        Self {
            router,
            client,
            conn,
        }
    }

    async fn stream(&self) -> Join<iroh::endpoint::RecvStream, iroh::endpoint::SendStream> {
        let (send, recv) = self.conn.open_bi().await.unwrap();
        tokio::io::join(recv, send)
    }

    async fn shutdown(self) {
        self.conn.close(0u32.into(), b"done");
        self.client.close().await;
        self.router.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn forwards_with_half_close() {
    let target = reply_after_eof_server().await;
    let h = Harness::new(r#"["forward"]"#, &format!(r#"["{target}"]"#)).await;
    let mut stream = h.stream().await;
    connect_through(&mut stream, "127.0.0.1", target.port())
        .await
        .unwrap();
    stream.write_all(b"hello").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"got:hello");
    h.shutdown().await;
}

#[tokio::test]
async fn names_are_resolved_and_checked_on_the_server() {
    // `localhost` may resolve to ::1 first; only 127.0.0.1 is exposed.
    let target = reply_after_eof_server().await;
    let h = Harness::new(r#"["forward"]"#, &format!(r#"["{target}"]"#)).await;
    let mut stream = h.stream().await;
    connect_through(&mut stream, "localhost", target.port())
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"got:");
    h.shutdown().await;
}

#[tokio::test]
async fn unexposed_destination_is_denied() {
    let target = reply_after_eof_server().await;
    let h = Harness::new(r#"["forward"]"#, r#"["127.0.0.1:1"]"#).await;
    let err = connect_through(&mut h.stream().await, "127.0.0.1", target.port())
        .await
        .unwrap_err();
    assert!(matches!(err, ConnectError::Denied), "{err}");
    h.shutdown().await;
}

#[tokio::test]
async fn peer_without_forward_cap_is_denied() {
    let target = reply_after_eof_server().await;
    let h = Harness::new(r#"["shell"]"#, &format!(r#"["{target}"]"#)).await;
    let err = connect_through(&mut h.stream().await, "127.0.0.1", target.port())
        .await
        .unwrap_err();
    assert!(matches!(err, ConnectError::Denied), "{err}");
    h.shutdown().await;
}

#[tokio::test]
async fn peer_without_forward_cap_doesnt_learn_which_names_exist() {
    let h = Harness::new(r#"["shell"]"#, r#"["127.0.0.1:80"]"#).await;
    let err = connect_through(&mut h.stream().await, "nowhere.invalid", 80)
        .await
        .unwrap_err();
    assert!(matches!(err, ConnectError::Denied), "{err}");
    h.shutdown().await;
}

#[tokio::test]
async fn closed_port_reports_failure() {
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let h = Harness::new(r#"["forward"]"#, r#"["127.0.0.0/8"]"#).await;
    let err = connect_through(&mut h.stream().await, "127.0.0.1", closed.port())
        .await
        .unwrap_err();
    assert!(matches!(err, ConnectError::Failed(_)), "{err}");
    h.shutdown().await;
}

/// Runs a SOCKS server whose streams go over `h.conn`; returns its address.
async fn socks_server(conn: Connection) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let conn = conn.clone();
            tokio::spawn(socks::serve_client(client, move || async move {
                let (send, recv) = conn.open_bi().await?;
                anyhow::Ok(tokio::io::join(recv, send))
            }));
        }
    });
    addr
}

/// Does a SOCKS5 CONNECT to `target` and returns the reply code and the socket.
async fn socks_connect(proxy: SocketAddr, target: SocketAddr) -> (u8, TcpStream) {
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    tcp.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let SocketAddr::V4(v4) = target else {
        panic!("ipv4 only")
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    tcp.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    tcp.read_exact(&mut reply).await.unwrap();
    (reply[1], tcp)
}

#[tokio::test]
async fn socks_connect_end_to_end() {
    let target = reply_after_eof_server().await;
    let h = Harness::new(r#"["forward"]"#, &format!(r#"["{target}"]"#)).await;
    let proxy = socks_server(h.conn.clone()).await;

    let (code, mut tcp) = socks_connect(proxy, target).await;
    assert_eq!(code, Reply::Succeeded as u8);
    tcp.write_all(b"via socks").await.unwrap();
    tcp.shutdown().await.unwrap();
    let mut reply = Vec::new();
    tcp.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"got:via socks");
    h.shutdown().await;
}

#[tokio::test]
async fn socks_reports_denied_and_refused() {
    let target = reply_after_eof_server().await;
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let h = Harness::new(r#"["forward"]"#, &format!(r#"["{closed}"]"#)).await;
    let proxy = socks_server(h.conn.clone()).await;

    let (code, _) = socks_connect(proxy, target).await;
    assert_eq!(code, Reply::NotAllowed as u8);
    let (code, _) = socks_connect(proxy, closed).await;
    assert_eq!(code, Reply::ConnectionRefused as u8);
    h.shutdown().await;
}
