//! Accepts peer connections and hands them to protocol handlers by ALPN, like iroh's
//! `Router`, except that an ALPN can have its own transport config. The server config
//! (and with it the transport config) is fixed when a connection is accepted, before the
//! handshake, so the ALPN is read from the ClientHello to pick it.

use std::sync::Arc;

use iroh::Endpoint;
use iroh::endpoint::{Connection, Incoming, QuicTransportConfig};
use iroh::protocol::DynProtocolHandler;
use tokio::task::{JoinHandle, JoinSet};

pub(crate) type Handlers = Vec<(&'static [u8], Box<dyn DynProtocolHandler>)>;

/// What the owner decides and learns about accepted connections.
pub(crate) trait Hooks: Send + Sync + 'static {
    /// The transport config for connections on `alpn`; `None` for the endpoint's default.
    fn transport_for(&self, alpn: &[u8]) -> Option<QuicTransportConfig>;

    /// Called with each connection a handler accepted, before the handler runs.
    fn accepted(&self, conn: &Connection);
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

async fn accept_loop(endpoint: Endpoint, handlers: Arc<Handlers>, hooks: Arc<dyn Hooks>) {
    // Dropped with the task on shutdown, which aborts the connections' handlers.
    let mut connections = JoinSet::new();
    while let Some(incoming) = endpoint.accept().await {
        connections.spawn(handle(
            endpoint.clone(),
            incoming,
            handlers.clone(),
            hooks.clone(),
        ));
        while connections.try_join_next().is_some() {}
    }
}

async fn handle(
    endpoint: Endpoint,
    incoming: Incoming,
    handlers: Arc<Handlers>,
    hooks: Arc<dyn Hooks>,
) {
    let transport = offered_alpn(&incoming, &handlers).and_then(|alpn| hooks.transport_for(&alpn));
    let accepted = match transport {
        Some(transport) => {
            let config = endpoint
                .create_server_config_builder(alpns(&handlers))
                .set_transport_config(transport)
                .build();
            incoming.accept_with(Arc::new(config))
        }
        None => incoming.accept(),
    };
    let mut accepting = match accepted {
        Ok(accepting) => accepting,
        Err(e) => {
            tracing::debug!("accepting failed: {e:#}");
            return;
        }
    };
    let alpn = match accepting.alpn().await {
        Ok(alpn) => alpn,
        Err(e) => {
            tracing::debug!("invalid handshake: {e:#}");
            return;
        }
    };
    let Some((_, handler)) = handlers.iter().find(|(a, _)| *a == alpn.as_slice()) else {
        tracing::debug!(alpn = %String::from_utf8_lossy(&alpn), "unsupported ALPN");
        return;
    };
    let conn = match handler.on_accepting(accepting).await {
        Ok(conn) => conn,
        Err(e) => {
            tracing::debug!("handshake failed: {e:#}");
            return;
        }
    };
    hooks.accepted(&conn);
    if let Err(e) = handler.accept(conn).await {
        tracing::debug!("handler failed: {e:#}");
    }
}

fn alpns(handlers: &Handlers) -> Vec<Vec<u8>> {
    handlers.iter().map(|(alpn, _)| alpn.to_vec()).collect()
}

/// The first ALPN in the ClientHello that has a handler, if the ClientHello can be read.
fn offered_alpn(incoming: &Incoming, handlers: &Handlers) -> Option<Vec<u8>> {
    incoming
        .decrypt()?
        .alpns()?
        .filter_map(Result::ok)
        .find(|offered| handlers.iter().any(|(alpn, _)| *alpn == offered.as_ref()))
        .map(|alpn| alpn.to_vec())
}

#[cfg(test)]
mod tests {
    use iroh::endpoint::Connection;
    use iroh::protocol::{AcceptError, ProtocolHandler};
    use tailormesh_core::congestion::{Congestion, FIXED_WINDOW};
    use tailormesh_core::echo::current_path;
    use tailormesh_core::testing::{bind, loopback_addr};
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
        fn transport_for(&self, alpn: &[u8]) -> Option<QuicTransportConfig> {
            (alpn == FIXED).then(|| Congestion::Fixed.transport_config())
        }

        fn accepted(&self, conn: &Connection) {
            let _ = self.0.send(conn.clone());
        }
    }

    fn cwnd(conn: &Connection) -> u64 {
        let paths = conn.paths();
        current_path(&paths).expect("a path").stats().cwnd
    }

    #[tokio::test]
    async fn accepted_connections_use_the_transport_for_their_alpn() {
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
        assert_eq!(cwnd(&conn), FIXED_WINDOW);

        let _default = client.connect(addr, DEFAULT).await.unwrap();
        let conn = accepted.recv().await.unwrap();
        assert_eq!(conn.alpn(), DEFAULT);
        assert!(cwnd(&conn) < FIXED_WINDOW);

        acceptor.shutdown().await;
        client.close().await;
    }
}
