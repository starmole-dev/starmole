//! The setup starmole runs in every day: home holds the network key, the workstation and the
//! Mac joined through it, and their configs are the real ones with names changed. Whatever
//! changes in starmole, these have to keep passing without touching the configs.
//!
//! The tun device needs root, so `tun` caps are covered by the netns script instead.

mod common;

use std::net::SocketAddr;

use common::{Net, Node, Setup, eventually_exec, exec_on, introduce, reload, spawn};
use starmole_daemon::ipc::{self, Request, Response};
use starmole_proto_fwd::connect_through;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const HOME: &str = r#"
[tun]
enable = false

# My own machines (tagged admin) may do everything here; servers may use tun.
[[allow]]
from = ["tag:admin"]
caps = ["shell", "exec", "forward", "tun"]

[[allow]]
from = ["tag:server"]
caps = ["tun"]

# The workstation may reach back here.
[[allow]]
from = ["name:workstation"]
caps = ["shell", "exec", "forward"]
"#;

const WORKSTATION: &str = r#"
[daemon]
operators = ["alice"]

[[allow]]
from = ["tag:admin"]
caps = ["shell", "exec", "forward", "tun"]
as = ["alice"]

# What forwards and SOCKS may reach from here: anything, like ssh -D.
[expose]
forward = ["0.0.0.0/0", "::/0"]
"#;

const MAC: &str = r#"
[daemon]
operators = ["alice"]

[[allow]]
from = ["tag:admin"]
caps = ["shell", "exec", "forward", "tun"]
as = ["alice"]
"#;

struct Mesh {
    net: Net,
    home: Node,
    workstation: Node,
    mac: Node,
}

impl Mesh {
    async fn start() -> Self {
        let net = Net::new();
        let home = spawn(Setup {
            config: format!("[network]\nid = \"{}\"\n{HOME}", net.id),
            cert: Some(&|k| net.sign_named(k, "home", &["admin"], 3_600)),
            network_key: Some(&net.key),
            ..Setup::default()
        })
        .await;
        let workstation = member(&net, "workstation", &["admin"], WORKSTATION).await;
        let mac = member(&net, "mac", &["admin"], MAC).await;
        let mesh = Self {
            net,
            home,
            workstation,
            mac,
        };
        mesh.introduce(&mesh.home);
        mesh.introduce(&mesh.workstation);
        mesh.introduce(&mesh.mac);
        mesh.use_issuer(&mesh.workstation).await;
        mesh.use_issuer(&mesh.mac).await;
        mesh
    }

    /// Points `node` at home as its issuer, as `starmole join` does. Done once the nodes
    /// can reach each other, so the first sync doesn't fail and wait for a retry.
    async fn use_issuer(&self, node: &Node) {
        let config = std::fs::read_to_string(node.path().join("config.toml")).unwrap();
        let issuer = format!("[network]\nissuer = \"{}\"\n", self.home.id());
        reload(node, &config.replacen("[network]\n", &issuer, 1)).await;
    }

    /// Lets every node and `node` dial each other, as address lookup would.
    fn introduce(&self, node: &Node) {
        for other in [&self.home, &self.workstation, &self.mac] {
            if other.id() != node.id() {
                introduce(node, other);
                introduce(other, node);
            }
        }
    }
}

/// A node with a cert from `net`.
async fn member(net: &Net, name: &str, tags: &[&str], config: &str) -> Node {
    spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n{config}", net.id),
        cert: Some(&|k| net.sign_named(k, name, tags, 3_600)),
        ..Setup::default()
    })
    .await
}

/// Sends `ping` to an echo server through `peer`'s forward and returns what comes back.
async fn forward(from: &Node, peer: &str, to: SocketAddr) -> anyhow::Result<Vec<u8>> {
    let request = Request::OpenStream {
        peer: peer.into(),
        alpn: starmole_proto_fwd::ALPN.to_vec(),
    };
    let (response, mut stream) = ipc::call(&from.socket, &request).await?;
    anyhow::ensure!(response == Response::StreamOpened, "{response:?}");
    connect_through(&mut stream, &to.ip().to_string(), to.port()).await?;
    stream.write_all(b"ping").await?;
    stream.shutdown().await?;
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await?;
    Ok(echoed)
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = tcp.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    addr
}

fn denied(result: anyhow::Result<Vec<u8>>) -> String {
    format!("{:#}", result.expect_err("should have been refused"))
}

#[tokio::test]
async fn my_machines_reach_each_other_by_name() {
    let m = Mesh::start().await;
    // The workstation and the Mac only know home to begin with; they learn each other
    // through it.
    for (from, to) in [
        (&m.workstation, "home"),
        (&m.mac, "home"),
        (&m.home, "workstation"),
        (&m.home, "mac"),
        (&m.mac, "workstation"),
        (&m.workstation, "mac"),
    ] {
        eventually_exec(from, to).await;
    }
}

#[tokio::test]
async fn the_workstation_forwards_anywhere_for_my_machines() {
    let m = Mesh::start().await;
    let target = echo_server().await;
    eventually_exec(&m.mac, "workstation").await;
    assert_eq!(
        forward(&m.mac, "workstation", target).await.unwrap(),
        b"ping"
    );
    assert_eq!(
        forward(&m.home, "workstation", target).await.unwrap(),
        b"ping"
    );
    // The Mac exposes nothing.
    let refused = denied(forward(&m.workstation, "mac", target).await);
    assert!(refused.contains("doesn't allow"), "{refused}");
}

#[tokio::test]
async fn a_server_gets_no_shell_or_forwards() {
    let m = Mesh::start().await;
    let nas = member(&m.net, "nas", &["server"], "").await;
    m.introduce(&nas);
    m.use_issuer(&nas).await;
    for peer in [&m.home, &m.workstation, &m.mac] {
        let refused = denied(exec_on(&nas, &peer.id()).await);
        assert!(refused.contains("denied"), "{refused}");
    }
    let refused = denied(forward(&nas, &m.workstation.id(), echo_server().await).await);
    assert!(refused.contains("doesn't allow"), "{refused}");
}

#[tokio::test]
async fn machines_without_a_cert_are_turned_away() {
    let m = Mesh::start().await;
    let stranger = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", m.net.id),
        ..Setup::default()
    })
    .await;
    m.introduce(&stranger);
    for peer in [&m.home, &m.workstation, &m.mac] {
        let refused = denied(exec_on(&stranger, &peer.id()).await);
        assert!(refused.contains("closed the stream before replying"), "{refused}");
    }
}
