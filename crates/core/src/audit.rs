//! Events about who connected and what they did, for the connection log.
//!
//! They're ordinary tracing events with [`TARGET`] as their target, an `event` field naming
//! what happened, and a `peer` field with the full node id where there is a peer. The daemon
//! writes them to `connections.log`; they also show in the daemon's own log.
//!
//! | `event` | Other fields |
//! |---|---|
//! | `rejected` | |
//! | `shell.denied`, `exec.denied` | `user`, `reason` when the user was refused |
//! | `shell.start`, `exec.start` | `user`, `command` |
//! | `shell.end`, `exec.end` | `code` |
//! | `session.limit` | `limit` |
//! | `forward.denied` | `target` |
//! | `forward.open` | `target` |
//! | `forward.close` | `target`, `up`, `down` |
//! | `tun.denied` | |
//! | `service.denied` | `service` |
//! | `service.open` | `service` |
//! | `service.close` | `service`, `up`, `down` |
//! | `enroll.issued` | `name` |
//! | `enroll.refused` | `reason` |
//! | `exchange.issued` | `kind`, `name` |
//! | `exchange.refused` | `kind`, `reason` |
//! | `policy.would_refuse` | `cap`, `from` |
//!
//! `rejected`, `session.limit` and `policy.would_refuse` are logged at most once a minute per
//! peer.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::EndpointId;

/// The tracing target of connection log events.
pub const TARGET: &str = "starmole::audit";

/// Lets an event through at most once a minute per peer, for events a stranger or a busy
/// peer could otherwise repeat fast enough to roll the connection log.
#[derive(Debug, Default)]
pub struct Throttle(Mutex<HashMap<EndpointId, Instant>>);

impl Throttle {
    const PERIOD: Duration = Duration::from_secs(60);
    /// Peers remembered at once. Past that, expired entries are dropped, or all of them if
    /// none have expired, so a flood from many keys can't grow memory either.
    const PEERS: usize = 4096;

    /// Whether to log the event for `peer` now.
    pub fn allow(&self, peer: &EndpointId) -> bool {
        let mut last = self.0.lock().expect("throttle lock poisoned");
        if last.get(peer).is_some_and(|at| at.elapsed() < Self::PERIOD) {
            return false;
        }
        if last.len() >= Self::PEERS {
            last.retain(|_, at| at.elapsed() < Self::PERIOD);
            if last.len() >= Self::PEERS {
                last.clear();
            }
        }
        last.insert(*peer, Instant::now());
        true
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    #[test]
    fn throttle_lets_each_peer_through_once_a_period() {
        let throttle = Throttle::default();
        let (a, b) = (
            SecretKey::generate().public(),
            SecretKey::generate().public(),
        );
        assert!(throttle.allow(&a));
        assert!(!throttle.allow(&a));
        assert!(throttle.allow(&b));
    }
}
