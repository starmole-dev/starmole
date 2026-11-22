//! `starmole/echo/0`: echoes every bi-stream back. Used by `starmole ping` to measure RTT and see
//! which path (direct or relayed) a connection is using.

use std::fmt;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use iroh::TransportAddr;
use iroh::endpoint::{Connection, Path, PathList};
use iroh::protocol::{AcceptError, ProtocolHandler};
use tokio::io::AsyncReadExt;

pub const ALPN: &[u8] = b"starmole/echo/0";

const MAX_PAYLOAD: usize = 1024;

#[derive(Debug, Clone, Default)]
pub struct Echo;

impl ProtocolHandler for Echo {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        tracing::info!(peer = %conn.remote_id().fmt_short(), "echo connection");
        // Runs until the peer closes the connection.
        while let Ok((mut send, recv)) = conn.accept_bi().await {
            let conn = conn.clone();
            tokio::spawn(async move {
                let mut recv = recv.take(MAX_PAYLOAD as u64);
                if tokio::io::copy(&mut recv, &mut send).await.is_ok() {
                    let _ = send.finish();
                    let _ = send.stopped().await;
                }
                drop(conn);
            });
        }
        Ok(())
    }
}

/// Sends one echo request on a new stream and returns the round-trip time.
pub async fn ping(conn: &Connection, seq: u64) -> Result<Duration> {
    let payload = seq.to_be_bytes();
    let start = Instant::now();
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&payload).await?;
    send.finish()?;
    let reply = recv.read_to_end(MAX_PAYLOAD).await?;
    let rtt = start.elapsed();
    if reply != payload {
        bail!("echo mismatch: sent {payload:?}, got {reply:?}");
    }
    Ok(rtt)
}

/// How a connection currently reaches the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathKind {
    Direct(std::net::SocketAddr),
    Relay(iroh::RelayUrl),
    Other(String),
    None,
}

impl fmt::Display for PathKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PathKind::Direct(addr) => write!(f, "direct {addr}"),
            PathKind::Relay(url) => write!(f, "relay {url}"),
            PathKind::Other(addr) => write!(f, "other {addr}"),
            PathKind::None => f.write_str("no path"),
        }
    }
}

/// The path the connection is sending on. iroh doesn't always mark one as selected (for
/// example between path changes), so this falls back to the open path with the lowest
/// RTT.
pub fn current_path<'a>(paths: &'a PathList<'_>) -> Option<Path<'a>> {
    paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().min_by_key(|p| p.rtt()))
}

/// What kind of path [`current_path`] picks.
pub fn selected_path(conn: &Connection) -> PathKind {
    let paths = conn.paths();
    let Some(path) = current_path(&paths) else {
        return PathKind::None;
    };
    match path.remote_addr() {
        TransportAddr::Ip(addr) => PathKind::Direct(*addr),
        TransportAddr::Relay(url) => PathKind::Relay(url.clone()),
        other => PathKind::Other(other.to_string()),
    }
}
