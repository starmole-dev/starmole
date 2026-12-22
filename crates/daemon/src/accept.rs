//! Accepts peer connections and hands them to protocol handlers by ALPN, like iroh's
//! `Router`, except that an ALPN can have its own congestion control. The controller is
//! picked once the handshake names the ALPN (see [`Deferred`]).
//!
//! Peers that aren't members get little room on a connection, and only so many connections.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::{Connection, Incoming, WeakConnectionHandle};
use iroh::protocol::DynProtocolHandler;
use iroh::{Endpoint, EndpointId};
use starmole_core::congestion::{Congestion, Deferred};
use starmole_core::{enroll, exchange, limits, membership};
use tokio::task::{JoinHandle, JoinSet};

pub(crate) type Handlers = Vec<(&'static [u8], Box<dyn DynProtocolHandler>)>;

/// What the owner decides and learns about accepted connections.
pub(crate) trait Hooks: Send + Sync + 'static {
    /// Congestion control for connections on `alpn`; `None` for the QUIC default.
    fn congestion_for(&self, alpn: &[u8]) -> Option<Congestion>;

    /// Whether nothing reads datagrams on `alpn`.
    fn no_datagrams(&self, alpn: &[u8]) -> bool;

    /// Whether `peer` is a member.
    fn is_member(&self, peer: &EndpointId) -> bool;

    /// Called with each connection a handler accepted, before the handler runs. Gives it the
    /// room it needs, or returns false to turn it away.
    fn accepted(&self, conn: &Connection) -> bool;
}

pub(crate) struct Acceptor {
    endpoint: Endpoint,
    handlers: Arc<Handlers>,
    task: JoinHandle<()>,
}

impl Acceptor {
    /// Serves `handlers` on `endpoint`, preferring ALPNs in the order given.
    pub(crate) fn spawn(endpoint: Endpoint, handlers: Handlers, hooks: Arc<dyn Hooks>) -> Self {
        endpoint.set_alpns(alpns(&handlers));
        let handlers = Arc::new(handlers);
        let task = tokio::spawn(accept_loop(endpoint.clone(), handlers.clone(), hooks));
        Self {
            endpoint,
            handlers,
            task,
        }
    }

    /// Stops accepting, lets the handlers shut down, then closes the endpoint.
    pub(crate) async fn shutdown(self) {
        self.task.abort();
        for (_, handler) in self.handlers.iter() {
            handler.shutdown().await;
        }
        self.endpoint.close().await;
    }
}

/// Starmole's own protocols that take anyone.
const OPEN: [&[u8]; 3] = [membership::ALPN, enroll::ALPN, exchange::ALPN];
/// Connections from strangers kept on each of [`OPEN`].
const MAX_STRANGERS: usize = 128;
/// How long a peer may take to finish its handshake, the same as dialing may.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Strangers' connections on each of [`OPEN`], oldest first.
#[derive(Default)]
struct Strangers(Mutex<HashMap<&'static [u8], VecDeque<WeakConnectionHandle>>>);

impl Strangers {
    /// Counts `conn`, closing the oldest when there are too many. Refusing the new one
    /// instead would let whoever came first keep everyone else out. Peers that became members
    /// since don't count: a machine that just joined still has to get its certificate.
    fn add(&self, alpn: &'static [u8], conn: &Connection, hooks: &dyn Hooks) {
        let mut open = self.0.lock().expect("strangers lock poisoned");
        let open = open.entry(alpn).or_default();
        open.retain(|weak| {
            weak.upgrade().is_some_and(|conn| {
                conn.close_reason().is_none() && !hooks.is_member(&conn.remote_id())
            })
        });
        open.push_back(conn.weak_handle());
        if open.len() > MAX_STRANGERS
            && let Some(oldest) = open.pop_front().and_then(|weak| weak.upgrade())
        {
            oldest.close(0u32.into(), b"too many connections");
        }
    }
}

/// Throws away the datagrams on `conn`, which QUIC otherwise holds until they're read.
async fn discard_datagrams(conn: Connection) -> Infallible {
    while conn.read_datagram().await.is_ok() {}
    std::future::pending().await
}

async fn accept_loop(endpoint: Endpoint, handlers: Arc<Handlers>, hooks: Arc<dyn Hooks>) {
    // Dropped with the task on shutdown, which aborts the connections' handlers.
    let mut connections = JoinSet::new();
    let strangers = Arc::new(Strangers::default());
    while let Some(incoming) = endpoint.accept().await {
        connections.spawn(handle(
            endpoint.clone(),
            incoming,
            handlers.clone(),
            hooks.clone(),
            strangers.clone(),
        ));
        while connections.try_join_next().is_some() {}
    }
}

async fn handle(
    endpoint: Endpoint,
    incoming: Incoming,
    handlers: Arc<Handlers>,
    hooks: Arc<dyn Hooks>,
    strangers: Arc<Strangers>,
) {
    let handshake = handshake(&endpoint, incoming, &handlers, hooks.as_ref());
    let Ok(connected) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await else {
        tracing::debug!("handshake timed out");
        return;
    };
    let Some((alpn, handler, conn)) = connected else {
        return;
    };
    let open = OPEN.contains(&alpn);
    if open {
        if !hooks.is_member(&conn.remote_id()) {
            strangers.add(alpn, &conn, hooks.as_ref());
        }
        // The others read one stream.
        if alpn == exchange::ALPN {
            limits::allow_streams(&conn);
        }
    } else {
        limits::allow_streams(&conn);
        limits::allow_one_way_streams(&conn);
    }
    if !hooks.accepted(&conn) {
        conn.close(0u32.into(), b"too many connections");
        return;
    }
    let served = if hooks.no_datagrams(alpn) {
        tokio::select! {
            served = handler.accept(conn.clone()) => served,
            never = discard_datagrams(conn) => match never {},
        }
    } else {
        handler.accept(conn).await
    };
    if let Err(e) = served {
        tracing::debug!("handler failed: {e:#}");
    }
}

/// Finishes the handshake of `incoming`. Returns the connection with its ALPN and handler.
async fn handshake<'a>(
    endpoint: &Endpoint,
    incoming: Incoming,
    handlers: &'a Handlers,
    hooks: &dyn Hooks,
) -> Option<(&'static [u8], &'a dyn DynProtocolHandler, Connection)> {
    let congestion = Deferred::default();
    let config = endpoint
        .create_server_config_builder(alpns(handlers))
        .set_transport_config(congestion.transport_config())
        .build();
    let mut accepting = incoming
        .accept_with(Arc::new(config))
        .inspect_err(|e| tracing::debug!("accepting failed: {e:#}"))
        .ok()?;
    let alpn = accepting
        .alpn()
        .await
        .inspect_err(|e| tracing::debug!("invalid handshake: {e:#}"))
        .ok()?;
    let Some((alpn, handler)) = handlers.iter().find(|(a, _)| *a == alpn.as_slice()) else {
        tracing::debug!(alpn = %String::from_utf8_lossy(&alpn), "unsupported ALPN");
        return None;
    };
    if let Some(choice) = hooks.congestion_for(alpn) {
        congestion.choose(choice);
    }
    let conn = handler
        .on_accepting(accepting)
        .await
        .inspect_err(|e| tracing::debug!("handshake failed: {e:#}"))
        .ok()?;
    Some((alpn, handler.as_ref(), conn))
}

fn alpns(handlers: &Handlers) -> Vec<Vec<u8>> {
    handlers.iter().map(|(alpn, _)| alpn.to_vec()).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use iroh::endpoint::Connection;
    use iroh::protocol::{AcceptError, ProtocolHandler};
    use starmole_core::congestion::{Congestion, FIXED_WINDOW};
    use starmole_core::echo::current_path;
    use starmole_core::testing::{bind, loopback_addr};
    use tokio::sync::mpsc;

    use super::*;

    const FIXED: &[u8] = b"test/fixed";
    const DEFAULT: &[u8] = b"test/default";

    /// Accepts and does nothing; [`TestHooks`] keeps the connections.
    #[derive(Debug)]
    struct Idle;

    impl ProtocolHandler for Idle {
        async fn accept(&self, _conn: Connection) -> Result<(), AcceptError> {
            Ok(())
        }
    }

    /// The fixed window for [`FIXED`]; hands accepted connections to the test.
    struct TestHooks(mpsc::UnboundedSender<Connection>);

    impl Hooks for TestHooks {
        fn congestion_for(&self, alpn: &[u8]) -> Option<Congestion> {
            (alpn == FIXED).then_some(Congestion::Fixed)
        }

        fn is_member(&self, _peer: &EndpointId) -> bool {
            true
        }

        fn no_datagrams(&self, _alpn: &[u8]) -> bool {
            false
        }

        fn accepted(&self, conn: &Connection) -> bool {
            let _ = self.0.send(conn.clone());
            true
        }
    }

    /// Nobody is a member but the peer joining, once it has.
    struct Joining(EndpointId, AtomicBool);

    impl Hooks for Joining {
        fn congestion_for(&self, _alpn: &[u8]) -> Option<Congestion> {
            None
        }

        fn is_member(&self, peer: &EndpointId) -> bool {
            *peer == self.0 && self.1.load(Ordering::Relaxed)
        }

        fn no_datagrams(&self, _alpn: &[u8]) -> bool {
            false
        }

        fn accepted(&self, _conn: &Connection) -> bool {
            true
        }
    }

    /// Keeps connections until the peer closes them.
    #[derive(Debug)]
    struct Hold;

    impl ProtocolHandler for Hold {
        async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
            conn.closed().await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_machine_that_just_joined_isnt_closed_to_make_room_for_strangers() {
        let (server, joining, stranger) = (bind().await, bind().await, bind().await);
        let hooks = Arc::new(Joining(joining.id(), AtomicBool::new(false)));
        let handlers: Handlers = vec![(enroll::ALPN, Box::new(Hold))];
        let acceptor = Acceptor::spawn(server.clone(), handlers, hooks.clone());
        let addr = loopback_addr(&server);

        let joined = joining.connect(addr.clone(), enroll::ALPN).await.unwrap();
        // The server only counts it once its side of the handshake is done too.
        tokio::time::sleep(Duration::from_millis(500)).await;
        hooks.1.store(true, Ordering::Relaxed);
        let mut held = Vec::new();
        for _ in 0..MAX_STRANGERS + 10 {
            held.push(stranger.connect(addr.clone(), enroll::ALPN).await.unwrap());
        }
        tokio::time::timeout(Duration::from_secs(5), held[0].closed())
            .await
            .expect("strangers are still limited");
        assert!(
            joined.close_reason().is_none(),
            "{:?}",
            joined.close_reason()
        );
        acceptor.shutdown().await;
    }

    /// The window after `conn` has sent and had acknowledged some data, so its controller
    /// has seen events since the handshake.
    async fn cwnd(conn: &Connection) -> u64 {
        let mut send = conn.open_uni().await.unwrap();
        send.write_all(b"x").await.unwrap();
        send.finish().unwrap();
        send.stopped().await.unwrap();
        let paths = conn.paths();
        current_path(&paths).expect("a path").stats().cwnd
    }

    #[tokio::test]
    async fn accepted_connections_use_the_congestion_control_for_their_alpn() {
        let server = bind().await;
        let (tx, mut accepted) = mpsc::unbounded_channel();
        let handlers: Handlers = vec![(FIXED, Box::new(Idle)), (DEFAULT, Box::new(Idle))];
        let acceptor = Acceptor::spawn(server.clone(), handlers, Arc::new(TestHooks(tx)));

        let client = bind().await;
        let addr = loopback_addr(&server);
        let _fixed = client.connect(addr.clone(), FIXED).await.unwrap();
        let conn = accepted.recv().await.unwrap();
        assert_eq!(conn.alpn(), FIXED);
        assert_eq!(conn.remote_id(), client.id());
        assert_eq!(cwnd(&conn).await, FIXED_WINDOW);

        let _default = client.connect(addr, DEFAULT).await.unwrap();
        let conn = accepted.recv().await.unwrap();
        assert_eq!(conn.alpn(), DEFAULT);
        assert!(cwnd(&conn).await < FIXED_WINDOW);

        acceptor.shutdown().await;
        client.close().await;
    }
}
