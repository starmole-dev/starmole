//! `starmole/reach/1`: what a machine's network does that matters for direct connections, for
//! telling the user why one goes through a relay. That takes both sides, so a member can ask.

use std::net::SocketAddrV4;

use anyhow::{Context, Result};
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, Watcher};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::framing::{read_frame_within, write_frame};
use crate::portmap::PortMap;

pub const ALPN: &[u8] = b"starmole/reach/1";

const MAX_REPLY: usize = 64;

/// What is known so far. `None` is for what hasn't been found out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reach {
    /// Whether relays answer over UDP.
    pub udp: Option<bool>,
    /// Whether the NAT picks a new public port for each destination.
    pub ports_change: Option<bool>,
    /// Whether the router mapped a port for starmole.
    pub mapped: bool,
}

/// Finds out this machine's [`Reach`], and tells members that ask.
#[derive(Debug, Clone)]
pub struct Own {
    endpoint: Endpoint,
    ports_change: watch::Receiver<Option<bool>>,
    mapped: Option<watch::Receiver<Option<SocketAddrV4>>>,
}

impl Own {
    /// `ports_change` is what [`crate::public_addrs::advertise`] finds out.
    pub fn new(
        endpoint: Endpoint,
        ports_change: watch::Receiver<Option<bool>>,
        portmap: Option<&PortMap>,
    ) -> Self {
        Self {
            endpoint,
            ports_change,
            mapped: portmap.map(PortMap::mapped),
        }
    }

    pub fn now(&self) -> Reach {
        // iroh maps ports over UPnP itself, and only counts them.
        let upnp = &self.endpoint.metrics().net_report;
        Reach {
            udp: self.endpoint.net_report().get().map(|r| r.has_udp()),
            ports_change: *self.ports_change.borrow(),
            mapped: upnp.portmap_external_address_updated.get() > 0
                || self.mapped.as_ref().is_some_and(|m| m.borrow().is_some()),
        }
    }
}

impl ProtocolHandler for Own {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        // One stream per question, until the peer closes the connection.
        while let Ok((mut send, _)) = conn.accept_bi().await {
            write_frame(&mut send, &self.now())
                .await
                .map_err(AcceptError::from_err)?;
            send.finish()?;
        }
        Ok(())
    }
}

/// Asks the peer on `conn` what its network is like.
pub async fn ask(conn: &Connection) -> Result<Reach> {
    let (mut send, mut recv) = conn.open_bi().await?;
    // The peer only learns of the stream once something is sent on it.
    send.finish()?;
    read_frame_within(&mut recv, MAX_REPLY)
        .await?
        .context("no answer")
}

/// Why this machine, with `mine`, has no direct connection to `peer`, with `theirs` unless it
/// couldn't say. One sentence each.
pub fn why_relayed(mine: Reach, peer: &str, theirs: Option<Reach>) -> Vec<String> {
    let sides = [Some(("this machine", mine)), theirs.map(|t| (peer, t))];
    let mut why: Vec<String> = sides
        .into_iter()
        .flatten()
        .filter(|(_, reach)| reach.udp == Some(false))
        .map(|(who, _)| {
            format!(
                "relays don't answer {who} over UDP, so its network probably blocks it. \
                 Direct connections need UDP"
            )
        })
        .collect();
    if why.is_empty() {
        let changes = |reach: Reach| reach.ports_change == Some(true);
        let hard = |who: &str, other: &str| {
            format!(
                "{who} is behind a NAT that uses a new port for every connection, and the router \
                 at {other} hasn't mapped a port for starmole. Turning on UPnP, PCP or NAT-PMP \
                 on that router usually helps"
            )
        };
        match theirs {
            Some(theirs) if changes(mine) && changes(theirs) => why.push(format!(
                "this machine and {peer} are both behind NATs that use a new port for every \
                 connection, so neither can tell where to reach the other"
            )),
            Some(theirs) if changes(mine) && !theirs.mapped => {
                why.push(hard("this machine", peer));
            }
            Some(theirs) if changes(theirs) && !mine.mapped => {
                why.push(hard(peer, "this machine"));
            }
            Some(_) => why.push(format!(
                "nothing found at this machine or {peer} that rules out a direct connection. A new \
                 connection needs a few seconds to find one; if it stays like this, a firewall \
                 on the way is the likely reason"
            )),
            None if changes(mine) => why.push(
                "this machine is behind a NAT that uses a new port for every connection".into(),
            ),
            None => {}
        }
    }
    if theirs.is_none() {
        why.push(format!(
            "{peer} didn't say what its network is like; it may run an older starmole"
        ));
    }
    why
}

#[cfg(test)]
mod tests {
    use super::*;

    const EASY: Reach = Reach {
        udp: Some(true),
        ports_change: Some(false),
        mapped: false,
    };
    const HARD: Reach = Reach {
        ports_change: Some(true),
        ..EASY
    };
    const NO_UDP: Reach = Reach {
        udp: Some(false),
        ports_change: None,
        mapped: false,
    };

    fn only(mine: Reach, theirs: Option<Reach>) -> String {
        let why = why_relayed(mine, "vega", theirs);
        assert_eq!(why.len(), 1, "{why:?}");
        why.into_iter().next().unwrap()
    }

    #[test]
    fn blocked_udp_is_the_reason_whatever_the_nat() {
        assert!(only(NO_UDP, Some(HARD)).contains("answer this machine over UDP"));
        assert!(only(HARD, Some(NO_UDP)).contains("answer vega over UDP"));
        assert_eq!(why_relayed(NO_UDP, "vega", Some(NO_UDP)).len(), 2);
    }

    #[test]
    fn a_nat_that_changes_ports_needs_a_mapping_on_the_other_side() {
        assert!(only(HARD, Some(HARD)).contains("both behind NATs"));
        assert!(only(HARD, Some(EASY)).contains("the router at vega"));
        assert!(only(EASY, Some(HARD)).contains("the router at this machine"));

        let mapped = Reach {
            mapped: true,
            ..EASY
        };
        assert!(only(HARD, Some(mapped)).contains("a firewall on the way"));
        assert!(only(mapped, Some(HARD)).contains("a firewall on the way"));
    }

    #[test]
    fn says_so_when_nothing_is_wrong_or_the_peer_cannot_tell() {
        assert!(only(EASY, Some(EASY)).contains("nothing found"));
        assert!(only(Reach::default(), Some(Reach::default())).contains("nothing found"));
        assert!(only(EASY, None).contains("older starmole"));

        let why = why_relayed(HARD, "vega", None);
        assert!(why[0].contains("new port"), "{why:?}");
        assert!(why[1].contains("older starmole"), "{why:?}");
    }
}
