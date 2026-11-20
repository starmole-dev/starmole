//! Membership by certificate: daemons with no `[[peer]]` entries admit each other by
//! certificates signed with the network key, and grant caps by `[[allow]]` rules.

use std::path::PathBuf;

use iroh::SecretKey;
use iroh::address_lookup::MemoryLookup;
use tailormesh_core::cert::{self, Cert, CertBody, Chain, Claims, Member};
use tailormesh_core::config::{Config, ConfigDir};
use tailormesh_core::network::NetworkId;
use tailormesh_core::testing::{bind_with, loopback_addr};
use tailormesh_daemon::ipc::{self, Request, Response};
use tailormesh_daemon::{Daemon, bind_socket};
use tailormesh_proto_shell::channels::ClientForwards;
use tailormesh_proto_shell::exec::{self, ExecRequest};
use tempfile::TempDir;

struct Net {
    key: SecretKey,
    id: NetworkId,
}

impl Net {
    fn new() -> Self {
        let key = SecretKey::generate();
        let id = NetworkId::new(key.public());
        Self { key, id }
    }

    fn sign(&self, node: &SecretKey, tags: &[&str]) -> Chain {
        let member = Member {
            name: "n".into(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            ..Member::default()
        };
        let body = CertBody::new(
            self.id,
            self.key.public(),
            node.public(),
            cert::now() - 60,
            3_600,
            Claims::Member(member),
        );
        Chain {
            member: Cert::sign(body, &self.key).unwrap(),
            issuer: None,
        }
    }
}

struct Node {
    key: SecretKey,
    daemon: Daemon,
    socket: PathBuf,
    _dir: TempDir,
}

/// A daemon in `net` with `cert` installed (if any) and `extra` appended to its config.
async fn start(net: &Net, cert: impl FnOnce(&SecretKey) -> Option<Chain>, extra: &str) -> Node {
    let key = SecretKey::generate();
    let dir = tempfile::tempdir().unwrap();
    if let Some(chain) = cert(&key) {
        std::fs::write(dir.path().join("cert"), chain.to_text()).unwrap();
    }
    let toml = format!("[network]\nid = \"{}\"\n{extra}", net.id);
    std::fs::write(dir.path().join("config.toml"), &toml).unwrap();
    let socket = dir.path().join("daemon.sock");
    let listener = bind_socket(&socket).await.unwrap();
    let daemon = Daemon::new(
        bind_with(key.clone()).await,
        ConfigDir::new(dir.path()),
        Config::parse(&toml).unwrap(),
    );
    tokio::spawn(daemon.serve(listener));
    Node {
        key,
        daemon,
        socket,
        _dir: dir,
    }
}

/// Lets `a` dial `b` over loopback without address lookup.
fn introduce(a: &Node, b: &Node) {
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(loopback_addr(b.daemon.endpoint()));
    a.daemon.endpoint().address_lookup().unwrap().add(lookup);
}

/// Runs `echo hi` on `to` through `from`'s daemon. Returns stdout or the error.
async fn exec_on(from: &Node, to: &Node) -> anyhow::Result<Vec<u8>> {
    let request = Request::OpenStream {
        peer: to.key.public().to_string(),
        alpn: exec::ALPN.to_vec(),
    };
    let (response, stream) = ipc::call(&from.socket, &request).await?;
    if response != Response::StreamOpened {
        anyhow::bail!("{response:?}");
    }
    let (recv, send) = stream.into_split();
    let request = ExecRequest {
        command: vec!["echo hi".into()],
        env: vec![],
        forwards: vec![],
    };
    let mut out = Vec::new();
    exec::run(
        recv,
        send,
        &request,
        &ClientForwards::none(),
        &b""[..],
        &mut out,
        &mut Vec::new(),
    )
    .await?;
    Ok(out)
}

const SERVER_ALLOWS_LAPTOPS: &str = "[[allow]]\nfrom = [\"tag:laptop\"]\ncaps = [\"exec\"]\n";

#[tokio::test]
async fn certified_peer_with_matching_tag_gets_exec() {
    let net = Net::new();
    let server = start(
        &net,
        |k| Some(net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let laptop = start(&net, |k| Some(net.sign(k, &["laptop"])), "").await;
    introduce(&laptop, &server);
    assert_eq!(exec_on(&laptop, &server).await.unwrap(), b"hi\n");
}

#[tokio::test]
async fn certified_peer_without_matching_tag_is_denied() {
    let net = Net::new();
    let server = start(
        &net,
        |k| Some(net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let printer = start(&net, |k| Some(net.sign(k, &["printer"])), "").await;
    introduce(&printer, &server);
    let err = exec_on(&printer, &server).await.unwrap_err();
    assert!(format!("{err:#}").contains("denied"), "{err:#}");
}

#[tokio::test]
async fn peer_without_cert_is_rejected() {
    let net = Net::new();
    let server = start(
        &net,
        |k| Some(net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let stranger = start(&net, |_| None, "").await;
    introduce(&stranger, &server);
    assert!(exec_on(&stranger, &server).await.is_err());
}

#[tokio::test]
async fn cert_from_another_network_is_rejected() {
    let (net, other) = (Net::new(), Net::new());
    let server = start(
        &net,
        |k| Some(net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    // Configured for `net` but holding a cert from `other`, so it is ignored at start.
    let intruder = start(&net, |k| Some(other.sign(k, &["laptop"])), "").await;
    introduce(&intruder, &server);
    assert!(exec_on(&intruder, &server).await.is_err());
}

#[tokio::test]
async fn guard_fetches_the_cert_of_a_peer_that_dialed_directly() {
    let net = Net::new();
    let server = start(
        &net,
        |k| Some(net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let laptop = start(&net, |k| Some(net.sign(k, &["laptop"])), "").await;
    // The server must reach the laptop to ask for its cert.
    introduce(&server, &laptop);

    // Straight from the laptop's endpoint, skipping the exchange its daemon does first.
    let server_addr = loopback_addr(server.daemon.endpoint());
    let conn = laptop
        .daemon
        .endpoint()
        .connect(server_addr, exec::ALPN)
        .await
        .unwrap();
    let (send, recv) = conn.open_bi().await.unwrap();
    let request = ExecRequest {
        command: vec!["echo hi".into()],
        env: vec![],
        forwards: vec![],
    };
    let mut out = Vec::new();
    exec::run(
        recv,
        send,
        &request,
        &ClientForwards::none(),
        &b""[..],
        &mut out,
        &mut Vec::new(),
    )
    .await
    .unwrap();
    assert_eq!(out, b"hi\n");
}

#[tokio::test]
async fn reload_installs_a_new_cert() {
    let net = Net::new();
    let server = start(
        &net,
        |k| Some(net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let laptop = start(&net, |_| None, "").await;
    introduce(&laptop, &server);
    assert!(exec_on(&laptop, &server).await.is_err());

    let chain = net.sign(&laptop.key, &["laptop"]);
    std::fs::write(laptop._dir.path().join("cert"), chain.to_text()).unwrap();
    let response = ipc::request(&laptop.socket, &Request::Reload)
        .await
        .unwrap();
    assert_eq!(response, Response::Reloaded);
    assert_eq!(exec_on(&laptop, &server).await.unwrap(), b"hi\n");
}
