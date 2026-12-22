//! `starmole/fwd/1`: TCP connections to destinations behind a peer.
//!
//! One bi-stream per TCP connection. The client sends a [`ForwardRequest`]; the server
//! resolves the host on its side, checks every resolved address against its policy,
//! connects, and answers with a [`ForwardReply`]. After `Ok` the stream carries raw
//! bytes both ways, with half-close passed through.

pub mod socks;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use serde::{Deserialize, Serialize};
use starmole_core::audit;
use starmole_core::framing::{FrameError, read_frame, read_frame_within, write_frame};
use starmole_core::limits::STRANGER_FRAME;
use starmole_core::policy::{self, Capability, Policy};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

pub const ALPN: &[u8] = b"starmole/fwd/1";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardRequest {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForwardReply {
    Ok,
    Denied,
    Error(String),
}

#[derive(Debug, Clone)]
pub struct ForwardServer {
    policy: Arc<dyn Policy>,
}

impl ForwardServer {
    pub fn new(policy: Arc<dyn Policy>) -> Self {
        Self { policy }
    }
}

impl ProtocolHandler for ForwardServer {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let peer = conn.remote_id();
        while let Ok((send, recv)) = conn.accept_bi().await {
            let policy = self.policy.clone();
            tokio::spawn(async move {
                if let Err(e) = serve(peer, policy.as_ref(), send, recv).await {
                    tracing::debug!(peer = %peer.fmt_short(), "forward ended: {e:#}");
                }
            });
        }
        Ok(())
    }
}

/// Handles one forwarded connection. Requires [`Capability::Forward`] for the resolved
/// address it connects to.
pub async fn serve(
    peer: EndpointId,
    policy: &dyn Policy,
    mut send: SendStream,
    mut recv: RecvStream,
) -> Result<()> {
    let request: ForwardRequest = tokio::time::timeout(
        REQUEST_TIMEOUT,
        read_frame_within(&mut recv, STRANGER_FRAME),
    )
    .await
    .context("timed out waiting for forward request")??
    .context("stream closed before forward request")?;
    let target = format!("{}:{}", request.host, request.port);

    let (mut tcp, addr) = match connect_allowed(peer, policy, &request, &target).await {
        Ok(connected) => connected,
        Err(reply) => {
            write_frame(&mut send, &reply).await?;
            send.finish()?;
            return Ok(());
        }
    };
    write_frame(&mut send, &ForwardReply::Ok).await?;
    tracing::info!(target: audit::TARGET, event = "forward.open", %peer, %target, "forward opened");

    let mut stream = tokio::io::join(recv, send);
    let allowed = || policy.authorize(&peer, &Capability::Forward(addr));
    let (up, down) = tokio::select! {
        copied = tokio::io::copy_bidirectional(&mut stream, &mut tcp) => copied?,
        () = policy::refused(allowed) => bail!("{target} is no longer allowed"),
    };
    tracing::info!(
        target: audit::TARGET,
        event = "forward.close",
        %peer,
        %target,
        up,
        down,
        "forward closed"
    );
    Ok(())
}

/// Resolves the request and connects to the first address the policy allows.
async fn connect_allowed(
    peer: EndpointId,
    policy: &dyn Policy,
    request: &ForwardRequest,
    target: &str,
) -> Result<(TcpStream, SocketAddr), ForwardReply> {
    let denied = |addrs: &[SocketAddr]| {
        tracing::warn!(
            target: audit::TARGET,
            event = "forward.denied",
            %peer,
            target,
            ?addrs,
            "forward denied"
        );
        ForwardReply::Denied
    };
    // Before looking the name up, which would tell anyone whether it exists here.
    if !policy.authorize(&peer, &Capability::AnyForward) {
        return Err(denied(&[]));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((request.host.as_str(), request.port))
        .await
        .map_err(|e| ForwardReply::Error(format!("resolving {}: {e}", request.host)))?
        .collect();
    let allowed: Vec<SocketAddr> = addrs
        .iter()
        .copied()
        .filter(|addr| policy.authorize(&peer, &Capability::Forward(*addr)))
        .collect();
    if allowed.is_empty() {
        return Err(denied(&addrs));
    }

    let mut last_error = String::new();
    for addr in allowed {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => return Ok((tcp, addr)),
            Ok(Err(e)) => last_error = format!("connecting to {addr}: {e}"),
            Err(_) => last_error = format!("connecting to {addr}: timed out"),
        }
    }
    Err(ForwardReply::Error(last_error))
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("the peer doesn't allow forwarding to that destination")]
    Denied,
    #[error("the peer couldn't connect: {0}")]
    Failed(String),
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("the peer closed the stream without replying")]
    NoReply,
}

/// Asks the peer on `stream` to connect to `host:port`. On success the stream is a raw
/// pipe to the destination.
pub async fn connect_through<S>(stream: &mut S, host: &str, port: u16) -> Result<(), ConnectError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = ForwardRequest {
        host: host.to_string(),
        port,
    };
    write_frame(stream, &request).await?;
    match read_frame(stream).await? {
        Some(ForwardReply::Ok) => Ok(()),
        Some(ForwardReply::Denied) => Err(ConnectError::Denied),
        Some(ForwardReply::Error(e)) => Err(ConnectError::Failed(e)),
        None => Err(ConnectError::NoReply),
    }
}

/// Forwards one accepted local connection to `host:port` through `stream`.
pub async fn forward_connection<S>(
    mut tcp: TcpStream,
    mut stream: S,
    host: &str,
    port: u16,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_through(&mut stream, host, port).await?;
    tokio::io::copy_bidirectional(&mut tcp, &mut stream).await?;
    Ok(())
}
