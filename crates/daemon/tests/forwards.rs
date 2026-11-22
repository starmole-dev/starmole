//! Forwards and SOCKS proxies configured in `config.toml`, run by the daemon.

use std::net::SocketAddr;
use std::time::Duration;

use iroh::SecretKey;
use iroh::address_lookup::MemoryLookup;
use starmole_core::config::{Config, ConfigDir};
use starmole_core::testing::{bind_with, loopback_addr};
use starmole_daemon::ipc::{self, ForwardStatus, Request, Response};
use starmole_daemon::{Daemon, bind_socket};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Node {
    daemon: Daemon,
    dir: TempDir,
}

impl Node {
    async fn start(key: SecretKey, toml: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), toml).unwrap();
        let listener = bind_socket(&dir.path().join("d.sock")).await.unwrap();
        let daemon = Daemon::new(
            bind_with(key).await,
            ConfigDir::new(dir.path()),
            Config::parse(toml).unwrap(),
        );
        tokio::spawn(daemon.serve(listener));
        Self { daemon, dir }
    }

    async fn request(&self, request: &Request) -> anyhow::Result<Response> {
        ipc::request(&self.dir.path().join("d.sock"), request).await
    }

    async fn reload(&self, toml: &str) {
        std::fs::write(self.dir.path().join("config.toml"), toml).unwrap();
        assert_eq!(
            self.request(&Request::Reload).await.unwrap(),
            Response::Reloaded
        );
    }

    async fn forwards(&self) -> Vec<ForwardStatus> {
        match self.request(&Request::Status).await.unwrap() {
            Response::Status(status) => status.forwards,
            other => panic!("{other:?}"),
        }
    }
}

/// Reads until EOF, then answers `got:<data>`.
async fn target_server() -> SocketAddr {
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

async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn exchange(mut tcp: TcpStream, msg: &[u8]) -> Vec<u8> {
    tcp.write_all(msg).await.unwrap();
    tcp.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = tcp.read_to_end(&mut reply).await;
    reply
}

struct Pair {
    a: Node,
    _b: Node,
    b_key: SecretKey,
}

impl Pair {
    /// B lets A forward to `expose`; A's peer entry for B has `extra` appended.
    async fn new(expose: &[SocketAddr], extra: &str) -> Self {
        let (a_key, b_key) = (SecretKey::generate(), SecretKey::generate());
        let expose: Vec<String> = expose.iter().map(|a| format!("\"{a}\"")).collect();
        let b = Node::start(
            b_key.clone(),
            &format!(
                "[[peer]]\nname = \"a\"\nnode = \"{}\"\ncaps = [\"forward\"]\n\
                 [expose]\nforward = [{}]\n",
                a_key.public(),
                expose.join(", ")
            ),
        )
        .await;
        let a = Node::start(a_key, &a_config(&b_key, extra)).await;
        let lookup = MemoryLookup::new();
        lookup.add_endpoint_info(loopback_addr(b.daemon.endpoint()));
        a.daemon.endpoint().address_lookup().unwrap().add(lookup);
        Self { a, _b: b, b_key }
    }
}

fn a_config(b_key: &SecretKey, extra: &str) -> String {
    format!(
        "[[peer]]\nname = \"b\"\nnode = \"{}\"\n{extra}\n",
        b_key.public()
    )
}

#[tokio::test]
async fn configured_forward_reaches_target_behind_peer() {
    let target = target_server().await;
    let port = free_port().await;
    let p = Pair::new(
        &[target],
        &format!("forward = [\"{port}:127.0.0.1:{}\"]", target.port()),
    )
    .await;

    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(exchange(tcp, b"hi").await, b"got:hi");

    let forwards = p.a.forwards().await;
    assert_eq!(forwards.len(), 1);
    assert_eq!(forwards[0].peer, "b");
    assert_eq!(forwards[0].target, format!("127.0.0.1:{}", target.port()));
    assert!(forwards[0].error.is_none());
}

#[tokio::test]
async fn configured_socks_proxy() {
    let target = target_server().await;
    let port = free_port().await;
    let _p = Pair::new(&[target], &format!("socks = \"{port}\"")).await;

    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    tcp.read_exact(&mut method).await.unwrap();
    let SocketAddr::V4(v4) = target else {
        unreachable!()
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    tcp.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0, "socks reply {reply:?}");
    assert_eq!(exchange(tcp, b"socks").await, b"got:socks");
}

#[tokio::test]
async fn denied_destination_closes_the_local_connection() {
    let target = target_server().await;
    let port = free_port().await;
    // B exposes nothing.
    let _p = Pair::new(
        &[],
        &format!("forward = [\"{port}:127.0.0.1:{}\"]", target.port()),
    )
    .await;
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(exchange(tcp, b"hi").await, b"");
}

#[tokio::test]
async fn busy_port_shows_in_status_and_is_retried() {
    let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = taken.local_addr().unwrap().port();
    let p = Pair::new(&[], &format!("forward = [\"{port}:127.0.0.1:1\"]")).await;
    let forwards = p.a.forwards().await;
    assert!(forwards[0].error.is_some(), "{forwards:?}");

    // Once the port is free, the daemon takes it without a reload.
    drop(taken);
    for _ in 0..50 {
        if p.a.forwards().await[0].error.is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(p.a.forwards().await[0].error.is_none());
    TcpStream::connect(("127.0.0.1", port)).await.unwrap();
}

#[tokio::test]
async fn reload_retargets_adds_and_removes_forwards() {
    let (first, second) = (target_server().await, target_server().await);
    let (port, other_port) = (free_port().await, free_port().await);
    let p = Pair::new(
        &[first, second],
        &format!("forward = [\"{port}:127.0.0.1:{}\"]", first.port()),
    )
    .await;
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(exchange(tcp, b"1").await, b"got:1");

    // Same local port, new target, plus a second forward.
    p.a.reload(&a_config(
        &p.b_key,
        &format!(
            "forward = [\"{port}:127.0.0.1:{}\", \"{other_port}:127.0.0.1:{}\"]",
            second.port(),
            first.port()
        ),
    ))
    .await;
    assert_eq!(p.a.forwards().await.len(), 2);
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(exchange(tcp, b"2").await, b"got:2");
    let tcp = TcpStream::connect(("127.0.0.1", other_port)).await.unwrap();
    assert_eq!(exchange(tcp, b"3").await, b"got:3");

    // Remove both.
    p.a.reload(&a_config(&p.b_key, "")).await;
    assert!(p.a.forwards().await.is_empty());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
}

#[tokio::test]
async fn edited_config_applies_without_a_reload() {
    let target = target_server().await;
    let port = free_port().await;
    let p = Pair::new(&[target], "").await;
    let config = p.a.dir.path().join("config.toml");

    // A file that doesn't parse, as an editor might leave mid-save, changes nothing.
    std::fs::write(&config, "[[peer]\n").unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(p.a.forwards().await.is_empty());

    let forward = format!("forward = [\"{port}:127.0.0.1:{}\"]", target.port());
    std::fs::write(&config, a_config(&p.b_key, &forward)).unwrap();
    for _ in 0..60 {
        if !p.a.forwards().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(exchange(tcp, b"hi").await, b"got:hi");
}
