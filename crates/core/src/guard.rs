//! Rejects connections from peers that aren't members, before any protocol code runs.

use std::sync::Arc;

use iroh::endpoint::{Accepting, Connection};
use iroh::protocol::{AcceptError, ProtocolHandler};

use crate::policy::Policy;

/// QUIC application close code sent to rejected peers.
pub const CLOSE_NOT_ALLOWED: u32 = 0x403;

/// Wraps a [`ProtocolHandler`] so only [`Policy::is_member`] peers reach it.
///
/// The handshake is completed here and the inner handler's `on_accepting` is not
/// called, so inner handlers can't do 0-RTT work for unauthenticated peers.
#[derive(Debug, Clone)]
pub struct Guarded<P> {
    inner: P,
    policy: Arc<dyn Policy>,
}

impl<P> Guarded<P> {
    pub fn new(inner: P, policy: Arc<dyn Policy>) -> Self {
        Self { inner, policy }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("peer {0} is not allowed")]
struct NotAllowed(String);

impl<P: ProtocolHandler> ProtocolHandler for Guarded<P> {
    async fn on_accepting(&self, accepting: Accepting) -> Result<Connection, AcceptError> {
        let conn = accepting.await?;
        let peer = conn.remote_id();
        if !self.policy.is_member(&peer) {
            tracing::warn!(peer = %peer.fmt_short(), "rejected connection from unknown peer");
            conn.close(CLOSE_NOT_ALLOWED.into(), b"not allowed");
            return Err(AcceptError::from_err(NotAllowed(
                peer.fmt_short().to_string(),
            )));
        }
        Ok(conn)
    }

    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        self.inner.accept(conn).await
    }

    async fn shutdown(&self) {
        self.inner.shutdown().await
    }
}
