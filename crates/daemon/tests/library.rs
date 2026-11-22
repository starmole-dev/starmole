//! Programs that are starmole nodes with protocols of their own.

mod common;

use common::{Net, Node, Setup, introduce, spawn, start};
use starmole::iroh::endpoint::Connection;
use starmole::iroh::protocol::{AcceptError, ProtocolHandler};
use starmole::{Access, Builder, Peers};
use starmole_core::testing::loopback_addr;

const HELLO: &[u8] = b"example/hello/1";

/// Greets each peer by the name in its certificate.
#[derive(Debug, Clone)]
struct Hello(Peers);

impl ProtocolHandler for Hello {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let name = self
            .0
            .identity(&conn.remote_id())
            .map_or_else(|| "stranger".to_string(), |identity| identity.name);
        let mut send = conn.open_uni().await.map_err(AcceptError::from_err)?;
        send.write_all(format!("hello {name}").as_bytes())
            .await
            .map_err(AcceptError::from_err)?;
        send.finish().map_err(AcceptError::from_err)?;
        conn.closed().await;
        Ok(())
    }
}

async fn service(net: &Net, access: Access) -> Node {
    spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "service", &[], 3_600)),
        protocols: Some(Box::new(move |builder: Builder| {
            let peers = builder.peers();
            builder.serve(HELLO, access, Hello(peers))
        })),
        ..Setup::default()
    })
    .await
}

async fn hello(from: &Node, to: &Node) -> anyhow::Result<String> {
    let addr = loopback_addr(to.daemon.endpoint());
    let conn = from.daemon.endpoint().connect(addr, HELLO).await?;
    let mut recv = conn.accept_uni().await?;
    Ok(String::from_utf8(recv.read_to_end(64).await?)?)
}

#[tokio::test]
async fn members_reach_an_added_protocol_and_it_knows_who_they_are() {
    let net = Net::new();
    let service = service(&net, Access::Members).await;
    let laptop = start(&net, Some(&|k| net.sign_named(k, "laptop", &[], 3_600)), "").await;
    introduce(&service, &laptop);
    assert_eq!(hello(&laptop, &service).await.unwrap(), "hello laptop");
}

#[tokio::test]
async fn strangers_are_kept_out_unless_the_protocol_is_open() {
    let net = Net::new();
    let stranger = start(&net, None, "").await;
    let members_only = service(&net, Access::Members).await;
    assert!(hello(&stranger, &members_only).await.is_err());
    let open = service(&net, Access::Open).await;
    assert_eq!(hello(&stranger, &open).await.unwrap(), "hello stranger");
}

#[tokio::test]
#[should_panic(expected = "starmole/shell/1 is served already")]
async fn a_protocol_starmole_serves_cant_be_replaced() {
    let net = Net::new();
    spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        protocols: Some(Box::new(move |builder: Builder| {
            let peers = builder.peers();
            builder.serve(b"starmole/shell/1", Access::Members, Hello(peers))
        })),
        ..Setup::default()
    })
    .await;
}

#[tokio::test]
async fn start_uses_the_key_in_the_config_directory() {
    let dir = tempfile::tempdir().unwrap();
    let key = starmole_core::SecretKey::generate();
    starmole_core::keyfile::write_new(&dir.path().join("identity.key"), &key).unwrap();
    let config = "[network]\nrelays = []\naddress_lookup = false\n";
    let node = Builder::new(
        starmole::ConfigDir::new(dir.path()),
        starmole::Config::parse(config).unwrap(),
    )
    .start()
    .await
    .unwrap();
    assert_eq!(node.endpoint().id(), key.public());
    node.shutdown().await.unwrap();
}
