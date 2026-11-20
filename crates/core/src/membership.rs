//! `x/cert/1`: peers swap certificate chains so each can admit the other by its claims.
//!
//! The asker sends its network id and chain. The responder verifies the chain against
//! the connection's peer, remembers it, and answers with its own chain. A node without
//! a valid chain learns nothing about the responder.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointId};
use serde::{Deserialize, Serialize};

use crate::cert::{self, Chain, Revocations};
use crate::framing::{read_frame, write_frame};
use crate::guard::Admission;
use crate::network::NetworkId;
use crate::policy::CertCache;

pub const ALPN: &[u8] = b"x/cert/1";

/// Limit for a whole exchange, dial included.
const TIMEOUT: Duration = Duration::from_secs(3);
/// How long to leave a peer alone after an exchange with it failed.
const BACKOFF: Duration = Duration::from_secs(60);

#[derive(Debug, Serialize, Deserialize)]
struct Hello {
    network: NetworkId,
    chain: Chain,
}

#[derive(Debug, Serialize, Deserialize)]
enum Reply {
    Chain(Box<Chain>),
    Refused(String),
}

/// This node's side of membership: its own chain, and the chains it has learned.
#[derive(Debug, Clone)]
pub struct Membership(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    endpoint: Endpoint,
    certs: Arc<CertCache>,
    state: RwLock<Option<State>>,
    failed: Mutex<HashMap<EndpointId, Instant>>,
}

/// Set once the node has a network and a chain of its own.
#[derive(Debug)]
struct State {
    network: NetworkId,
    own: Chain,
    revocations: Revocations,
}

impl Membership {
    pub fn new(endpoint: Endpoint, certs: Arc<CertCache>) -> Self {
        Self(Arc::new(Inner {
            endpoint,
            certs,
            state: RwLock::default(),
            failed: Mutex::default(),
        }))
    }

    /// Sets this node's network and chain, on start and reload. Without both, it neither
    /// asks nor answers. Learned chains that no longer verify are dropped.
    pub fn configure(&self, network: Option<NetworkId>, own: Option<Chain>) {
        let mut state = self.0.state.write().expect("membership lock poisoned");
        let old = state.take();
        *state = match network {
            Some(network) => {
                let revocations = old
                    .filter(|old| old.network == network)
                    .map_or_else(|| Revocations::new(network), |old| old.revocations);
                self.0.certs.revalidate(&network, cert::now(), &revocations);
                own.map(|own| State {
                    network,
                    own,
                    revocations,
                })
            }
            None => {
                self.0.certs.clear();
                None
            }
        };
        self.0
            .failed
            .lock()
            .expect("membership lock poisoned")
            .clear();
    }

    /// This node's network and chain, if it has both.
    pub fn own(&self) -> Option<(NetworkId, Chain)> {
        let state = self.0.state.read().expect("membership lock poisoned");
        state.as_ref().map(|s| (s.network, s.own.clone()))
    }

    /// Swaps chains with `peer` unless that failed recently. Failures are logged; the
    /// caller asks its policy afterwards either way.
    pub async fn learn_peer(&self, peer: EndpointId) {
        {
            let mut failed = self.0.failed.lock().expect("membership lock poisoned");
            if failed.get(&peer).is_some_and(|at| at.elapsed() < BACKOFF) {
                return;
            }
            failed.remove(&peer);
        }
        let result = tokio::time::timeout(TIMEOUT, self.exchange(peer))
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("timed out")));
        match result {
            Ok(()) => tracing::debug!(peer = %peer.fmt_short(), "learned certificate"),
            Err(e) => {
                tracing::debug!(peer = %peer.fmt_short(), "no certificate exchange: {e:#}");
                self.0
                    .failed
                    .lock()
                    .expect("membership lock poisoned")
                    .insert(peer, Instant::now());
            }
        }
    }

    async fn exchange(&self, peer: EndpointId) -> Result<()> {
        let hello = {
            let state = self.0.state.read().expect("membership lock poisoned");
            let state = state.as_ref().context("this node has no certificate")?;
            Hello {
                network: state.network,
                chain: state.own.clone(),
            }
        };
        let network = hello.network;
        let conn = self.0.endpoint.connect(peer, ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        write_frame(&mut send, &hello).await?;
        send.finish()?;
        let reply: Reply = read_frame(&mut recv)
            .await?
            .context("peer closed without replying")?;
        conn.close(0u32.into(), b"done");
        let chain = match reply {
            Reply::Chain(chain) => *chain,
            Reply::Refused(why) => bail!("peer refused: {why}"),
        };
        let state = self.0.state.read().expect("membership lock poisoned");
        let revocations = &state
            .as_ref()
            .context("certificate removed meanwhile")?
            .revocations;
        self.0
            .certs
            .insert(chain, &network, &peer, cert::now(), revocations)?;
        Ok(())
    }

    async fn serve(&self, conn: &Connection) -> Result<()> {
        let peer = conn.remote_id();
        let (mut send, mut recv) = conn.accept_bi().await?;
        let hello: Hello = tokio::time::timeout(TIMEOUT, read_frame(&mut recv))
            .await
            .context("timed out waiting for hello")??
            .context("peer closed without hello")?;
        let reply = self.answer(peer, hello);
        if let Reply::Refused(why) = &reply {
            tracing::debug!(peer = %peer.fmt_short(), "refused certificate exchange: {why}");
        }
        write_frame(&mut send, &reply).await?;
        send.finish()?;
        send.stopped().await?;
        Ok(())
    }

    fn answer(&self, peer: EndpointId, hello: Hello) -> Reply {
        let state = self.0.state.read().expect("membership lock poisoned");
        let Some(state) = state.as_ref() else {
            return Reply::Refused("no certificate here".into());
        };
        if hello.network != state.network {
            return Reply::Refused("another network".into());
        }
        match self.0.certs.insert(
            hello.chain,
            &state.network,
            &peer,
            cert::now(),
            &state.revocations,
        ) {
            Ok(_) => Reply::Chain(Box::new(state.own.clone())),
            Err(e) => Reply::Refused(e.to_string()),
        }
    }
}

impl Admission for Membership {
    fn learn(&self, peer: EndpointId) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(self.learn_peer(peer))
    }
}

impl ProtocolHandler for Membership {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if let Err(e) = self.serve(&conn).await {
            tracing::debug!(peer = %conn.remote_id().fmt_short(), "certificate exchange: {e:#}");
        }
        Ok(())
    }
}
