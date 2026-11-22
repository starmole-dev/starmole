//! A starmole node with a protocol of its own: it greets each member by name.
//!
//! ```text
//! export STARMOLE_CONFIG_DIR=/tmp/hello STARMOLE_SOCKET=/tmp/hello/daemon.sock
//! starmole init
//! cargo run --example hello -- /tmp/hello
//! starmole join <invite>
//! ```
//!
//! The node does everything `starmole daemon` does too, socket included.

use anyhow::Context;
use starmole::iroh::endpoint::Connection;
use starmole::iroh::protocol::{AcceptError, ProtocolHandler};
use starmole::{Access, Builder, ConfigDir, Peers};

const ALPN: &[u8] = b"example/hello/1";

#[derive(Debug, Clone)]
struct Hello(Peers);

impl ProtocolHandler for Hello {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        // Only members get here, so they have a name unless they're a `[[peer]]`.
        let name = self
            .0
            .identity(&conn.remote_id())
            .map_or_else(|| conn.remote_id().fmt_short().to_string(), |id| id.name);
        let mut send = conn.open_uni().await.map_err(AcceptError::from_err)?;
        send.write_all(format!("hello {name}\n").as_bytes())
            .await
            .map_err(AcceptError::from_err)?;
        send.finish().map_err(AcceptError::from_err)?;
        conn.closed().await;
        Ok(())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let dir = std::env::args()
        .nth(1)
        .context("usage: hello <config dir>")?;
    let dir = ConfigDir::new(dir);
    // The daemon's socket, so `starmole status`, `join` and the rest work with this node.
    let socket = starmole::bind_socket(&dir.path().join("daemon.sock")).await?;
    let config = dir.load_config()?;
    let builder = Builder::new(dir, config);
    let peers = builder.peers();
    let node = builder
        .serve(ALPN, Access::Members, Hello(peers))
        .start()
        .await?;
    tokio::select! {
        served = node.serve(socket) => served?,
        _ = tokio::signal::ctrl_c() => {}
    }
    node.shutdown().await
}
