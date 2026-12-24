//! Moves packets between the local tun device and peers.
//!
//! Outbound: a packet read from the device is routed by destination to a peer and sent
//! as datagrams on that peer's `starmole/tun/1` connection, dialing it on demand. Inbound: a
//! packet from a peer is written to the device only if the peer has the `tun` cap, its
//! source routes back to that peer, and its destination is this node or a subnet this
//! node exposes to it.
//!
//! When a connection comes up, each side sends the subnets it exposes on a
//! unidirectional stream. A side with `accept_routes` routes those subnets to the peer
//! while the connection lives, the peer's certificate lets it advertise them, this machine isn't
//! on an overlapping network and no other peer has the same subnet.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Bytes;
use ipnet::IpNet;
use iroh::EndpointId;
use iroh::endpoint::{Connection, ConnectionError, SendDatagramError, Side};
use serde::{Deserialize, Serialize};
use starmole_core::audit;
use starmole_core::config::AcceptRoutes;
use starmole_core::echo::current_path;
use starmole_core::framing::{read_frame, write_frame};
use starmole_core::policy::{Capability, Policy};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::frag::{Fragmenter, Packet, Reassembler};
use crate::packet;
use crate::routes::RouteTable;

/// QUIC close code for peers without the `tun` cap.
pub const CLOSE_NOT_ALLOWED: u32 = 0x403;
/// QUIC close code for the second of two connections between the same peers.
pub const CLOSE_DUPLICATE: u32 = 0x409;
/// How far apart the connections of two peers that dialed each other at once can come up.
const BOTH_DIALED: Duration = Duration::from_secs(10);
/// Packets held per peer while its connection is being dialed.
const MAX_QUEUED: usize = 32;
/// Most packets handled in one go, each way.
const BATCH: usize = 64;
/// How often to look for networks this machine joined or left, which decide on routes.
const NETWORKS_POLL: Duration = Duration::from_secs(5);
/// Most subnets taken from one peer's advert.
const MAX_ADVERTISED: usize = 64;

pub type DialFuture = Pin<Box<dyn Future<Output = Result<Connection>> + Send>>;
pub type Dialer = Arc<dyn Fn(EndpointId) -> DialFuture + Send + Sync>;

/// A subnet a peer started or stopped routing for us, for installing kernel routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteEvent {
    Added(IpNet),
    Removed(IpNet),
}

pub type RouteHook = Arc<dyn Fn(RouteEvent) + Send + Sync>;
/// Tells the engine which networks this machine is directly on.
pub type ConnectedHook = Arc<dyn Fn() -> Vec<IpNet> + Send + Sync>;
/// The overlay network's prefix length.
const OVERLAY_PREFIX: u8 = 48;

/// Sent on a unidirectional stream when a connection comes up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Advert {
    routes: Vec<IpNet>,
}

/// A peer to route to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub id: EndpointId,
    pub overlay: Ipv6Addr,
    pub ipv4: Option<Ipv4Addr>,
    /// Subnets it may advertise, from its certificate. Adverts outside them are ignored.
    pub routes: Vec<IpNet>,
}

pub struct EngineConfig {
    /// This node's id.
    pub me: EndpointId,
    /// This node's overlay address.
    pub overlay: Ipv6Addr,
    pub ipv4: Option<Ipv4Addr>,
    /// Peers to route to at start. See [`Engine::set_peers`].
    pub peers: Vec<Peer>,
    /// Subnets this node advertises.
    pub exposed: Vec<IpNet>,
    pub accept_routes: AcceptRoutes,
    /// The networks this machine is directly on right now, which a peer's route must not
    /// overlap unless `accept_routes` lists it.
    pub connected: ConnectedHook,
    pub policy: Arc<dyn Policy>,
    pub dialer: Dialer,
    pub on_route: RouteHook,
    /// UDP ports of this node's own QUIC sockets. Packets from them that reach the
    /// device are this node's peer traffic trying to go through its own tunnel (for
    /// example to a peer's tun address learned as a direct candidate), and are dropped.
    pub own_udp_ports: Vec<u16>,
    /// Use this instead of the connection's datagram size limit (tests).
    pub max_datagram: Option<usize>,
}

#[derive(Debug, Default)]
pub struct Counters {
    pub tx_packets: AtomicU64,
    /// Datagrams queued on connections; more than `tx_packets` when packets fragment.
    pub tx_datagrams: AtomicU64,
    /// Packets larger than the connection's datagram limit, sent as fragments.
    pub tx_fragmented: AtomicU64,
    pub rx_packets: AtomicU64,
    pub dropped_no_route: AtomicU64,
    pub dropped_source: AtomicU64,
    pub dropped_destination: AtomicU64,
    pub dropped_send: AtomicU64,
    pub dropped_loop: AtomicU64,
}

/// A peer's live tun connection, for status and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub peer: EndpointId,
    /// Largest datagram the connection accepts now. Packets bigger than this fragment.
    pub max_datagram: Option<usize>,
    /// DATAGRAM frames actually transmitted. Below [`Counters::tx_datagrams`] (summed
    /// over links) when the send buffer dropped some, or while some are still queued.
    pub quic_datagrams: u64,
    pub path: Option<LinkPath>,
}

/// The path a [`Link`] is sending on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkPath {
    pub relay: bool,
    pub rtt: Duration,
    /// Largest UDP payload the path supports, from path MTU discovery.
    pub mtu: u16,
    /// Congestion window in bytes.
    pub cwnd: u64,
    pub lost_packets: u64,
    pub congestion_events: u64,
}

impl Link {
    fn of(peer: EndpointId, conn: &Connection) -> Self {
        let paths = conn.paths();
        let path = current_path(&paths).map(|p| {
            let stats = p.stats();
            LinkPath {
                relay: p.is_relay(),
                rtt: stats.rtt,
                mtu: stats.current_mtu,
                cwnd: stats.cwnd,
                lost_packets: stats.lost_packets,
                congestion_events: stats.congestion_events,
            }
        });
        Link {
            peer,
            max_datagram: conn.max_datagram_size(),
            quic_datagrams: conn.stats().frame_tx.datagram,
            path,
        }
    }
}

/// The subnets a peer advertised, on the connection in use since then.
struct Advertised {
    peer: EndpointId,
    since: Instant,
    nets: Vec<IpNet>,
}

/// The connection in use with a peer.
struct Current {
    conn: Connection,
    since: Instant,
}

pub struct Engine {
    config: EngineConfig,
    table: RwLock<RouteTable>,
    peers: Mutex<Vec<Peer>>,
    /// Host routes to peers in `table`: overlay and IPv4 addresses.
    hosts: Mutex<Vec<(IpNet, EndpointId)>>,
    /// What connected peers advertise, routed or not, first come first.
    adverts: Mutex<Vec<Advertised>>,
    /// The networks this machine was on when `table` was last worked out.
    networks: Mutex<Vec<IpNet>>,
    conns: Mutex<HashMap<EndpointId, Current>>,
    queued: Mutex<HashMap<EndpointId, Vec<Packet>>>,
    fragmenter: Mutex<Fragmenter>,
    to_device: mpsc::Sender<Bytes>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    pub counters: Counters,
}

/// Whether `peer`'s certificate lets it advertise `net`.
fn may_advertise(peers: &[Peer], peer: EndpointId, net: IpNet) -> bool {
    peers
        .iter()
        .any(|p| p.id == peer && p.routes.iter().any(|allowed| allowed.contains(&net)))
}

/// Why `accept` leaves `net` out, if it does, on a machine with `overlay` and `ipv4` that is
/// on the `connected` networks.
fn unwanted(
    accept: &AcceptRoutes,
    overlay: Ipv6Addr,
    ipv4: Option<Ipv4Addr>,
    net: IpNet,
    connected: &[IpNet],
) -> Option<&'static str> {
    let overlaps = |other: &IpNet| other.contains(&net) || net.contains(other);
    let overlay = IpNet::new(IpAddr::V6(overlay), OVERLAY_PREFIX)
        .expect("a valid prefix length")
        .trunc();
    let own = ipv4.map(|ipv4| IpNet::from(IpAddr::V4(ipv4)));
    match accept {
        AcceptRoutes::None => Some("accept_routes is off"),
        AcceptRoutes::Only(listed) => (!listed.iter().any(|listed| listed.contains(&net)))
            .then_some("not inside the subnets accept_routes lists"),
        AcceptRoutes::Safe if net.prefix_len() == 0 => {
            Some("a default route, which accept_routes = true takes only when listed")
        }
        AcceptRoutes::Safe if overlaps(&overlay) => Some("in the network's own address range"),
        AcceptRoutes::Safe if own.as_ref().is_some_and(overlaps) => {
            Some("overlaps this machine's own address")
        }
        AcceptRoutes::Safe if connected.iter().any(overlaps) => Some(
            "overlaps a network this machine is on, which accept_routes = true takes only when \
             listed",
        ),
        AcceptRoutes::Safe => None,
    }
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

fn add(counter: &AtomicU64, n: usize) {
    counter.fetch_add(n as u64, Ordering::Relaxed);
}

impl Engine {
    /// Starts moving packets between `from_device`/`to_device` and peers.
    pub fn start(
        config: EngineConfig,
        mut from_device: mpsc::Receiver<Packet>,
        to_device: mpsc::Sender<Bytes>,
    ) -> Arc<Self> {
        let peers = config.peers.clone();
        let engine = Arc::new(Self {
            config,
            table: RwLock::default(),
            peers: Mutex::default(),
            hosts: Mutex::default(),
            adverts: Mutex::default(),
            networks: Mutex::default(),
            conns: Mutex::default(),
            queued: Mutex::default(),
            fragmenter: Mutex::default(),
            to_device,
            tasks: Mutex::default(),
            counters: Counters::default(),
        });
        let weak = Arc::downgrade(&engine);
        let outbound = tokio::spawn(async move {
            let mut batch = Vec::with_capacity(BATCH);
            while from_device.recv_many(&mut batch, BATCH).await > 0 {
                let Some(engine) = weak.upgrade() else { return };
                engine.outbound(batch.drain(..));
            }
        });
        engine.lock_tasks().push(outbound);
        engine.set_peers(peers);
        if engine.config.accept_routes == AcceptRoutes::Safe {
            let weak = Arc::downgrade(&engine);
            let networks = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(NETWORKS_POLL).await;
                    let Some(engine) = weak.upgrade() else { return };
                    let peers = engine.peers.lock().expect("peers lock");
                    if engine.connected() != *engine.networks.lock().expect("networks lock") {
                        engine.update_routes(&peers, None);
                    }
                }
            });
            engine.lock_tasks().push(networks);
        }
        engine
    }

    /// Routes packets read from the device. Consecutive packets for the same peer go out
    /// together.
    fn outbound(self: &Arc<Self>, packets: impl Iterator<Item = Packet>) {
        let mut run = Vec::new();
        let mut run_peer = None;
        let table = self.table.read().expect("table lock");
        for packet in packets {
            let Some(addrs) = packet::addrs(&packet) else {
                continue;
            };
            if packet::udp_src_port(&packet)
                .is_some_and(|port| self.config.own_udp_ports.contains(&port))
            {
                bump(&self.counters.dropped_loop);
                continue;
            }
            let Some(peer) = table.lookup(addrs.dst) else {
                bump(&self.counters.dropped_no_route);
                continue;
            };
            if run_peer != Some(peer) {
                if let Some(prev) = run_peer {
                    self.send_to(prev, &mut run);
                }
                run_peer = Some(peer);
            }
            run.push(packet);
        }
        drop(table);
        if let Some(peer) = run_peer {
            self.send_to(peer, &mut run);
        }
    }

    /// Sends `packets` to `peer`, or queues them and dials it.
    fn send_to(self: &Arc<Self>, peer: EndpointId, packets: &mut Vec<Packet>) {
        let conn = self.lock_conns().get(&peer).map(|c| c.conn.clone());
        match conn {
            Some(conn) => self.send(&conn, packets.drain(..)),
            None => {
                for packet in packets.drain(..) {
                    self.queue_and_dial(peer, Some(packet));
                }
            }
        }
    }

    /// Sends packets on `conn` with one call into the connection. If the connection has
    /// closed, the packets are dropped and the peer dialed again.
    fn send(self: &Arc<Self>, conn: &Connection, packets: impl ExactSizeIterator<Item = Packet>) {
        if packets.len() == 0 {
            return;
        }
        let Some(max) = self
            .config
            .max_datagram
            .or_else(|| conn.max_datagram_size())
        else {
            add(&self.counters.dropped_send, packets.len());
            return;
        };
        let mut datagrams = Vec::with_capacity(packets.len());
        let mut sent = 0;
        for packet in packets {
            match packet.into_whole(max) {
                Ok(datagram) => datagrams.push(datagram),
                Err(packet) => {
                    let fragments = self
                        .fragmenter
                        .lock()
                        .expect("fragmenter lock")
                        .split(&packet, max);
                    if fragments.is_empty() {
                        bump(&self.counters.dropped_send);
                        continue;
                    }
                    bump(&self.counters.tx_fragmented);
                    datagrams.extend(fragments);
                }
            }
            sent += 1;
        }
        match conn.send_many_datagrams(&datagrams) {
            Ok(queued) => {
                add(&self.counters.tx_packets, sent);
                add(&self.counters.tx_datagrams, queued);
            }
            Err(e) => {
                tracing::debug!("datagrams not sent: {e}");
                add(&self.counters.dropped_send, sent);
                if matches!(e, SendDatagramError::ConnectionLost(_)) {
                    self.queue_and_dial(conn.remote_id(), None);
                }
            }
        }
    }

    /// Replaces the peers to route to, and routes to those the policy lets use tun. Closes
    /// connections of peers that may no longer use it.
    pub fn set_peers(&self, peers: Vec<Peer>) {
        let policy = &self.config.policy;
        let allowed: Vec<&Peer> = peers
            .iter()
            .filter(|p| policy.authorize(&p.id, &Capability::Tun))
            .collect();
        // An IPv4 address two peers claim, or one this machine has, goes to nobody, whatever
        // the policy allows: routing it to either would let one take the other's traffic and
        // send as it. `None` marks an address with more than one claimant.
        let mut owners: HashMap<Ipv4Addr, Option<EndpointId>> = self
            .config
            .ipv4
            .map(|own| (own, None))
            .into_iter()
            .collect();
        for p in &peers {
            if let Some(ipv4) = p.ipv4 {
                owners
                    .entry(ipv4)
                    .and_modify(|owner| {
                        if *owner != Some(p.id) {
                            *owner = None;
                        }
                    })
                    .or_insert(Some(p.id));
            }
        }
        let hosts: Vec<(IpNet, EndpointId)> = allowed
            .iter()
            .flat_map(|p| {
                let ipv4 = p.ipv4.filter(|ipv4| {
                    let unique = owners[ipv4] == Some(p.id);
                    if !unique {
                        tracing::warn!(peer = %p.id.fmt_short(), %ipv4, "ipv4 claimed twice, not routed");
                    }
                    unique
                });
                std::iter::once(IpAddr::V6(p.overlay))
                    .chain(ipv4.map(IpAddr::V4))
                    .map(move |ip| (IpNet::from(ip), p.id))
            })
            .collect();
        {
            let mut held = self.peers.lock().expect("peers lock");
            self.update_routes(&peers, Some(hosts));
            *held = peers;
        }
        for (peer, Current { conn, .. }) in self.lock_conns().iter() {
            if !policy.authorize(peer, &Capability::Tun) {
                tracing::info!(peer = %peer.fmt_short(), "tun no longer allowed");
                conn.close(CLOSE_NOT_ALLOWED.into(), b"tun not allowed");
            }
        }
    }

    /// Routes what should be routed right now and nothing else: `hosts`, or the same ones as
    /// before, and of the subnets peers advertise those their certificate covers and
    /// `accept_routes` takes. Where several have one, whoever has it keeps it. The caller holds
    /// the lock on `peers`, so adverts aren't checked against ones being replaced.
    fn update_routes(&self, peers: &[Peer], hosts: Option<Vec<(IpNet, EndpointId)>>) {
        let connected = self.connected();
        self.networks
            .lock()
            .expect("networks lock")
            .clone_from(&connected);
        let mut table = self.table.write().expect("table lock");
        let mut held_hosts = self.hosts.lock().expect("hosts lock");
        let adverts = self.adverts.lock().expect("adverts lock");
        let before: HashMap<IpNet, EndpointId> = table.entries().collect();
        let old_hosts: HashSet<IpNet> = held_hosts.iter().map(|(net, _)| *net).collect();
        if let Some(hosts) = hosts {
            *held_hosts = hosts;
        }
        let hosts: HashSet<IpNet> = held_hosts.iter().map(|(net, _)| *net).collect();

        let mut after: HashMap<IpNet, EndpointId> = held_hosts.iter().copied().collect();
        for Advertised { peer, nets, .. } in adverts.iter() {
            for &net in nets {
                let taken = after.contains_key(&net) && before.get(&net) != Some(peer);
                if !taken
                    && !hosts.contains(&net)
                    && may_advertise(peers, *peer, net)
                    && self.unwanted(net, &connected).is_none()
                {
                    after.insert(net, *peer);
                }
            }
        }

        // The overlay /48 is routed to the device already; IPv4 hosts aren't.
        let reported =
            |net: &IpNet, hosts: &HashSet<IpNet>| net.addr().is_ipv4() || !hosts.contains(net);
        for (net, peer) in &before {
            if after.get(net) != Some(peer) {
                table.remove(*net, *peer);
            }
            if reported(net, &old_hosts) && !(after.contains_key(net) && reported(net, &hosts)) {
                (self.config.on_route)(RouteEvent::Removed(*net));
                tracing::info!(peer = %peer.fmt_short(), %net, "route removed");
            }
        }
        for (net, peer) in &after {
            if before.get(net) != Some(peer) {
                table.insert(*net, *peer);
            }
            if reported(net, &hosts) && !(before.contains_key(net) && reported(net, &old_hosts)) {
                (self.config.on_route)(RouteEvent::Added(*net));
                tracing::info!(peer = %peer.fmt_short(), %net, "route added");
            }
        }
    }

    /// Whether a peer that's routed to or connected may no longer use tun, as when time alone
    /// ended the rule allowing it. [`Engine::set_peers`] then takes its routes and connection.
    pub fn rights_ended(&self) -> bool {
        let ended = |peer: &EndpointId| !self.config.policy.authorize(peer, &Capability::Tun);
        let routed = self.hosts.lock().expect("hosts lock").clone();
        routed.iter().any(|(_, peer)| ended(peer)) || self.links().iter().any(|l| ended(&l.peer))
    }

    /// The networks this machine is on, if `accept_routes` asks.
    fn connected(&self) -> Vec<IpNet> {
        match self.config.accept_routes {
            AcceptRoutes::Safe => (self.config.connected)(),
            AcceptRoutes::None | AcceptRoutes::Only(_) => Vec::new(),
        }
    }

    /// Dials every peer the policy lets use tun and that isn't connected yet, so the
    /// first packet doesn't wait for a dial. A peer that comes up later dials this node.
    pub fn connect_peers(self: &Arc<Self>) {
        let connected = self.links();
        let peers: Vec<EndpointId> = self
            .peers
            .lock()
            .expect("peers lock")
            .iter()
            .map(|p| p.id)
            .collect();
        for peer in peers {
            if self.config.policy.authorize(&peer, &Capability::Tun)
                && !connected.iter().any(|link| link.peer == peer)
            {
                self.queue_and_dial(peer, None);
            }
        }
    }

    /// Queues `packet`, if any, for `peer` and dials it unless a dial is in flight.
    fn queue_and_dial(self: &Arc<Self>, peer: EndpointId, packet: Option<Packet>) {
        let first = {
            let mut queued = self.queued.lock().expect("queue lock");
            let first = !queued.contains_key(&peer);
            let queue = queued.entry(peer).or_default();
            if let Some(packet) = packet
                && queue.len() < MAX_QUEUED
            {
                queue.push(packet);
            }
            first
        };
        if !first {
            return;
        }
        let engine = self.clone();
        let dial = (self.config.dialer)(peer);
        tokio::spawn(async move {
            let result = dial.await;
            let queued = engine.queued.lock().expect("queue lock").remove(&peer);
            match result {
                Ok(conn) => {
                    engine.register(conn);
                    // The peer may have dialed too, and its connection won the tie.
                    let Some(conn) = engine.lock_conns().get(&peer).map(|c| c.conn.clone()) else {
                        return;
                    };
                    engine.send(&conn, queued.unwrap_or_default().into_iter());
                }
                Err(e) => tracing::debug!(peer = %peer.fmt_short(), "tun dial failed: {e:#}"),
            }
        });
    }

    /// Starts using a connection to a peer, dialed or accepted: reads its datagrams and
    /// exchanges route adverts. Closes it if the peer lacks the `tun` cap.
    ///
    /// When both peers dialed at once, both keep the connection dialed by the peer with the
    /// smaller id and close the other, so they agree without talking about it. Later than
    /// that, the new one replaces the old: a peer only dials when it has no connection, as
    /// after it was killed, which leaves one here that looks open.
    pub fn register(self: &Arc<Self>, conn: Connection) {
        let peer = conn.remote_id();
        if !self.config.policy.authorize(&peer, &Capability::Tun) {
            tracing::warn!(target: audit::TARGET, event = "tun.denied", %peer, "tun denied");
            conn.close(CLOSE_NOT_ALLOWED.into(), b"tun not allowed");
            return;
        }
        let since = {
            let mut conns = self.lock_conns();
            if let Some(Current {
                conn: existing,
                since,
            }) = conns.get(&peer).filter(|c| c.conn.close_reason().is_none())
            {
                let both_dialed = since.elapsed() < BOTH_DIALED;
                let duplicate = if both_dialed && self.preferred(existing) && !self.preferred(&conn)
                {
                    &conn
                } else {
                    existing
                };
                duplicate.close(CLOSE_DUPLICATE.into(), b"duplicate tun connection");
                if duplicate.stable_id() == conn.stable_id() {
                    return;
                }
            }
            let since = Instant::now();
            let conn = conn.clone();
            conns.insert(peer, Current { conn, since });
            since
        };

        let engine = self.clone();
        let task = tokio::spawn(async move {
            tokio::join!(
                engine.read_datagrams(&conn),
                engine.exchange_adverts(&conn, since)
            );
            {
                let mut conns = engine.lock_conns();
                // A replaced connection's routes now belong to its replacement.
                if conns
                    .get(&peer)
                    .is_none_or(|c| c.conn.stable_id() != conn.stable_id())
                {
                    return;
                }
                conns.remove(&peer);
            }
            // If the peer closed it as a duplicate, its replacement may still be on the way.
            let replaced_by_peer = matches!(
                conn.close_reason(),
                Some(ConnectionError::ApplicationClosed(close))
                    if close.error_code == CLOSE_DUPLICATE.into()
            );
            if replaced_by_peer {
                tokio::time::sleep(BOTH_DIALED).await;
                if engine.lock_conns().contains_key(&peer) {
                    return;
                }
            }
            engine.take_advert(peer, since, Vec::new());
        });
        self.lock_tasks().push(task);
    }

    /// Whether `conn` was dialed by whichever of the two peers has the smaller id.
    fn preferred(&self, conn: &Connection) -> bool {
        let peer = conn.remote_id();
        let dialer = match conn.side() {
            Side::Client => self.config.me,
            Side::Server => peer,
        };
        dialer == self.config.me.min(peer)
    }

    async fn read_datagrams(&self, conn: &Connection) {
        let peer = conn.remote_id();
        let mut reassembler = Reassembler::default();
        let mut datagrams = vec![Bytes::new(); BATCH];
        let mut packets = Vec::with_capacity(BATCH);
        while let Ok(n) = conn.read_many_datagrams(&mut datagrams).await {
            let now = Instant::now();
            for datagram in &mut datagrams[..n] {
                match reassembler.push(std::mem::take(datagram), now) {
                    Ok(Some(packet)) if self.inbound_ok(peer, &packet) => packets.push(packet),
                    Ok(_) => {}
                    Err(e) => tracing::debug!(peer = %peer.fmt_short(), "bad datagram: {e}"),
                }
            }
            if packets.is_empty() {
                continue;
            }
            add(&self.counters.rx_packets, packets.len());
            let Ok(permits) = self.to_device.reserve_many(packets.len()).await else {
                return;
            };
            for (permit, packet) in permits.zip(packets.drain(..)) {
                permit.send(packet);
            }
        }
    }

    /// Sends our advert and applies the peer's, then waits until the connection has closed.
    async fn exchange_adverts(&self, conn: &Connection, since: Instant) {
        let peer = conn.remote_id();
        let send = async {
            let mut stream = conn.open_uni().await?;
            write_frame(
                &mut stream,
                &Advert {
                    routes: self.config.exposed.clone(),
                },
            )
            .await?;
            stream.finish()?;
            stream.stopped().await?;
            anyhow::Ok(())
        };
        let receive = async {
            let mut stream = conn.accept_uni().await?;
            let advert: Option<Advert> = read_frame(&mut stream).await?;
            anyhow::Ok(advert.map(|a| a.routes).unwrap_or_default())
        };
        let (_, received) = tokio::join!(send, receive);
        if self.config.accept_routes != AcceptRoutes::None {
            let nets: Vec<IpNet> = received
                .unwrap_or_default()
                .iter()
                .map(IpNet::trunc)
                .take(MAX_ADVERTISED)
                .collect();
            self.take_advert(peer, since, nets.clone());
            let peers = self.peers.lock().expect("peers lock");
            let connected = self.networks.lock().expect("networks lock").clone();
            let table = self.table.read().expect("table lock");
            for net in nets.iter().filter(|net| table.owner(**net) != Some(peer)) {
                let reason = if may_advertise(&peers, peer, *net) {
                    self.unwanted(*net, &connected).unwrap_or(
                        "another peer has it already, or a peer's overlay address is in it",
                    )
                } else {
                    "outside the peer's certificate: sign it with --route for this subnet"
                };
                tracing::warn!(
                    target: audit::TARGET,
                    event = "tun.route_refused",
                    %peer,
                    %net,
                    reason,
                    "route refused for now: {reason}"
                );
            }
        }
        conn.closed().await;
    }

    /// Replaces the subnets `peer` advertises with `nets`, from the connection in use `since`
    /// then, unless a later one has been heard from already.
    fn take_advert(&self, peer: EndpointId, since: Instant, nets: Vec<IpNet>) {
        let peers = self.peers.lock().expect("peers lock");
        {
            let mut adverts = self.adverts.lock().expect("adverts lock");
            if adverts.iter().any(|a| a.peer == peer && a.since > since) {
                return;
            }
            adverts.retain(|a| a.peer != peer);
            if !nets.is_empty() {
                adverts.push(Advertised { peer, since, nets });
            }
        }
        self.update_routes(&peers, None);
    }

    /// Why `accept_routes` leaves `net` out, if it does, given the networks this machine is on.
    fn unwanted(&self, net: IpNet, connected: &[IpNet]) -> Option<&'static str> {
        unwanted(
            &self.config.accept_routes,
            self.config.overlay,
            self.config.ipv4,
            net,
            connected,
        )
    }

    /// Whether a packet from `peer` may be written to the device.
    fn inbound_ok(&self, peer: EndpointId, packet: &[u8]) -> bool {
        let Some(addrs) = packet::addrs(packet) else {
            return false;
        };
        if !self
            .table
            .read()
            .expect("table lock")
            .source_ok(peer, addrs.src)
        {
            tracing::debug!(peer = %peer.fmt_short(), src = %addrs.src, "dropped: source");
            bump(&self.counters.dropped_source);
            return false;
        }
        if !self.destination_ok(peer, addrs.dst) {
            tracing::debug!(peer = %peer.fmt_short(), dst = %addrs.dst, "dropped: destination");
            bump(&self.counters.dropped_destination);
            return false;
        }
        true
    }

    fn destination_ok(&self, peer: EndpointId, dst: IpAddr) -> bool {
        let is_me = match dst {
            IpAddr::V6(v6) => v6 == self.config.overlay,
            IpAddr::V4(v4) => Some(v4) == self.config.ipv4,
        };
        is_me
            || self
                .config
                .policy
                .authorize(&peer, &Capability::Route(IpNet::from(dst)))
    }

    /// Routes currently in the table, in order.
    pub fn routes(&self) -> Vec<(IpNet, EndpointId)> {
        let mut routes: Vec<_> = self.table.read().expect("table lock").entries().collect();
        routes.sort_unstable();
        routes
    }

    /// Peers with a live connection, with that connection's datagram limit and path.
    pub fn links(&self) -> Vec<Link> {
        self.lock_conns()
            .iter()
            .filter(|(_, c)| c.conn.close_reason().is_none())
            .map(|(peer, c)| Link::of(*peer, &c.conn))
            .collect()
    }

    /// Closes all connections and stops all tasks. Every route reported as added is
    /// reported as removed.
    pub fn shutdown(&self) {
        for conn in self.lock_conns().drain().map(|(_, c)| c.conn) {
            conn.close(0u32.into(), b"tun down");
        }
        for task in self.lock_tasks().drain(..) {
            task.abort();
        }
        let table = self.table.read().expect("table lock");
        let hosts = self.hosts.lock().expect("hosts lock");
        // Overlay host routes were never reported: the overlay /48 covers them.
        let reported =
            |route: &(IpNet, EndpointId)| route.0.addr().is_ipv4() || !hosts.contains(route);
        for (net, _) in table.entries().filter(reported) {
            (self.config.on_route)(RouteEvent::Removed(net));
        }
    }

    fn lock_conns(&self) -> std::sync::MutexGuard<'_, HashMap<EndpointId, Current>> {
        self.conns.lock().expect("conns lock")
    }

    fn lock_tasks(&self) -> std::sync::MutexGuard<'_, Vec<JoinHandle<()>>> {
        self.tasks.lock().expect("tasks lock")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn unwanted_says_which_rule_leaves_a_route_out() {
        let overlay: Ipv6Addr = "fdd8:acff:349f:1::1".parse().unwrap();
        let ipv4 = Some(Ipv4Addr::new(172, 16, 0, 1));
        let lan = [net("192.168.1.0/24")];
        let safe = |s| unwanted(&AcceptRoutes::Safe, overlay, ipv4, net(s), &lan);
        assert_eq!(safe("10.20.0.0/16"), None);
        assert!(safe("0.0.0.0/0").unwrap().starts_with("a default route"));
        assert_eq!(
            safe("fdd8:acff:349f::/48"),
            Some("in the network's own address range")
        );
        assert_eq!(
            safe("172.16.0.0/24"),
            Some("overlaps this machine's own address")
        );
        assert!(
            safe("192.168.0.0/16")
                .unwrap()
                .starts_with("overlaps a network")
        );

        let listed = AcceptRoutes::Only(vec![net("0.0.0.0/0")]);
        let only = |s| unwanted(&listed, overlay, ipv4, net(s), &lan);
        assert_eq!(only("0.0.0.0/0"), None);
        assert_eq!(only("192.168.1.0/24"), None);
        assert_eq!(
            only("::/0"),
            Some("not inside the subnets accept_routes lists")
        );

        assert_eq!(
            unwanted(&AcceptRoutes::None, overlay, ipv4, net("10.0.0.0/8"), &lan),
            Some("accept_routes is off")
        );
    }
}
