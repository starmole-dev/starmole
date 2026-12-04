//! Rejects connections from peers that aren't members, before any protocol code runs.

use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use iroh::EndpointId;
use iroh::endpoint::{Accepting, Connection};
use iroh::protocol::{AcceptError, ProtocolHandler};

use crate::audit;
use crate::policy::Policy;

/// QUIC application close code sent to rejected peers.
pub const CLOSE_NOT_ALLOWED: u32 = 0x403;

static REJECTED: LazyLock<audit::Throttle> = LazyLock::new(audit::Throttle::default);

/// Finds out about a peer the policy doesn't know yet, for example by fetching its
/// certificate, so the guard can ask the policy again.
pub trait Admission: Send + Sync + Debug + 'static {
    fn learn(&self, peer: EndpointId) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// Wraps a [`ProtocolHandler`] so only [`Policy::is_member`] peers reach it.
///
/// The handshake is completed here and the inner handler's `on_accepting` is not
/// called, so inner handlers can't do 0-RTT work for unauthenticated peers.
#[derive(Debug, Clone)]
pub struct Guarded<P> {
    inner: P,
    policy: Arc<dyn Policy>,
    admission: Option<Arc<dyn Admission>>,
}

impl<P> Guarded<P> {
    pub fn new(inner: P, policy: Arc<dyn Policy>) -> Self {
        Self {
            inner,
            policy,
            admission: None,
        }
    }

    /// Asks `admission` about unknown peers before rejecting them.
    pub fn with_admission(mut self, admission: Arc<dyn Admission>) -> Self {
        self.admission = Some(admission);
        self
    }

    async fn is_member(&self, peer: EndpointId) -> bool {
        if self.policy.is_member(&peer) {
            return true;
        }
        let Some(admission) = &self.admission else {
            return false;
        };
        admission.learn(peer).await;
        self.policy.is_member(&peer)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("peer {0} is not allowed")]
struct NotAllowed(String);

impl<P: ProtocolHandler> ProtocolHandler for Guarded<P> {
    async fn on_accepting(&self, accepting: Accepting) -> Result<Connection, AcceptError> {
        let conn = accepting.await?;
        let peer = conn.remote_id();
        if !self.is_member(peer).await {
            if REJECTED.allow(&peer) {
                tracing::warn!(
                    target: audit::TARGET,
                    event = "rejected",
                    %peer,
                    "rejected connection from unknown peer"
                );
            }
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
