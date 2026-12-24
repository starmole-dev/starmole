use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ipnet::IpNet;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use starmole_core::addr::overlay_addr;
use starmole_core::config::{AcceptRoutes, Config};
use starmole_core::network::NetworkId;
use starmole_core::policy::{AllowlistPolicy, Capability, Policy};
use starmole_core::testing::{bind, bind_with, loopback_addr};
use starmole_proto_tun::engine::{Dialer, Engine, EngineConfig, Peer, RouteEvent, RouteHook};
use starmole_proto_tun::frag::Packet;
use starmole_proto_tun::{ALPN, TunServer};
use tokio::sync::mpsc;

const SUBNET: &str = "192.168.50.0/24";
/// A's own QUIC socket port, as far as its engine knows.
const OWN_PORT: u16 = 4433;

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

/// A minimal IP packet with the given addresses and payload.
fn packet(src: IpAddr, dst: IpAddr, payload: &[u8]) -> Bytes {
    let mut p = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut h = vec![0u8; 20];
            h[0] = 0x45;
            h[12..16].copy_from_slice(&s.octets());
            h[16..20].copy_from_slice(&d.octets());
            h
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut h = vec![0u8; 40];
            h[0] = 0x60;
            h[8..24].copy_from_slice(&s.octets());
            h[24..40].copy_from_slice(&d.octets());
            h
        }
        _ => panic!("mixed families"),
    };
    p.extend_from_slice(payload);
    p.into()
}

/// The sending half of an in-memory device.
struct FakeDevice(mpsc::Sender<Packet>);

impl FakeDevice {
    async fn send(&self, packet: Bytes) -> Result<(), mpsc::error::SendError<Packet>> {
        self.0.send(Packet::copy_from(&packet)).await
    }
}

struct Node {
    engine: Arc<Engine>,
    router: Router,
    overlay: Ipv6Addr,
    ipv4: Ipv4Addr,
    /// Packets the engine writes to the "device".
    received: mpsc::Receiver<Bytes>,
    /// Packets the "device" hands to the engine.
    send: FakeDevice,
    routes: Arc<Mutex<Vec<RouteEvent>>>,
}

impl Node {
    async fn expect(&mut self, expected: &Bytes) {
        let got = tokio::time::timeout(Duration::from_secs(5), self.received.recv())
            .await
            .expect("packet in time")
            .expect("device open");
        assert_eq!(&got, expected);
    }

    async fn expect_nothing(&mut self) {
        let got = tokio::time::timeout(Duration::from_millis(300), self.received.recv()).await;
        assert!(got.is_err(), "unexpected packet {got:?}");
    }
}

/// Rules that end without the engine being told, as signed ones with a time limit do.
#[derive(Debug)]
struct Ending {
    rules: AllowlistPolicy,
    ended: Arc<AtomicBool>,
}

impl Policy for Ending {
    fn is_member(&self, peer: &EndpointId) -> bool {
        self.rules.is_member(peer)
    }

    fn authorize(&self, peer: &EndpointId, cap: &Capability) -> bool {
        !self.ended.load(Ordering::Relaxed) && self.rules.authorize(peer, cap)
    }

    fn users(&self, peer: &EndpointId, cap: &Capability) -> Vec<String> {
        self.rules.users(peer, cap)
    }
}

struct Setup {
    a_caps: &'static str,
    b_caps: &'static str,
    /// Set once A's rules no longer allow anything, as when they were for a limited time.
    a_rules_ended: Arc<AtomicBool>,
    a_accepts_routes: AcceptRoutes,
    /// Networks A is directly on.
    a_connected: Arc<Mutex<Vec<IpNet>>>,
    a_max_datagram: Option<usize>,
    /// Extra IPv4 address A routes to B, which B doesn't own.
    a_extra_route_to_b: Option<Ipv4Addr>,
    /// Subnets B advertises.
    b_exposed: &'static [&'static str],
    /// Subnets B's certificate lets it advertise, as A knows it.
    b_may_route: &'static [&'static str],
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            a_caps: r#"["tun"]"#,
            b_caps: r#"["tun"]"#,
            a_rules_ended: Arc::default(),
            a_accepts_routes: AcceptRoutes::Safe,
            a_connected: Arc::default(),
            a_max_datagram: None,
            a_extra_route_to_b: None,
            b_exposed: &[SUBNET],
            b_may_route: &[SUBNET],
        }
    }
}

fn peer(id: EndpointId, overlay: Ipv6Addr, ipv4: Option<Ipv4Addr>, routes: &[&str]) -> Peer {
    Peer {
        id,
        overlay,
        ipv4,
        routes: routes.iter().map(|r| r.parse().unwrap()).collect(),
    }
}

/// Dials peers at `addr`, or fails if there is none.
fn dialer(ep: &Endpoint, addr: Option<EndpointAddr>) -> Dialer {
    let ep = ep.clone();
    Arc::new(move |_peer| {
        let ep = ep.clone();
        let addr = addr.clone();
        Box::pin(async move {
            let addr = addr.ok_or_else(|| anyhow::anyhow!("no address"))?;
            Ok(ep.connect(addr, ALPN).await?)
        })
    })
}

/// A route hook that records every event.
fn recorder() -> (Arc<Mutex<Vec<RouteEvent>>>, RouteHook) {
    let routes = Arc::new(Mutex::new(Vec::new()));
    let hook_routes = routes.clone();
    (
        routes,
        Arc::new(move |e| hook_routes.lock().unwrap().push(e)),
    )
}

/// Starts an engine on `ep` and accepts `starmole/tun/1` connections for it.
fn start_node(ep: Endpoint, config: EngineConfig, routes: Arc<Mutex<Vec<RouteEvent>>>) -> Node {
    let (send, from_device) = mpsc::channel(64);
    let (to_device, received) = mpsc::channel(64);
    let overlay = config.overlay;
    let ipv4 = config.ipv4.expect("test nodes have an ipv4 address");
    let engine = Engine::start(config, from_device, to_device);
    let server = TunServer::default();
    server.set(Some(engine.clone()));
    let router = Router::builder(ep).accept(ALPN, server).spawn();
    Node {
        engine,
        router,
        overlay,
        ipv4,
        received,
        send: FakeDevice(send),
        routes,
    }
}

/// Node A and node B; B exposes [`SUBNET`]. A dials B on demand.
async fn pair(setup: Setup) -> (Node, Node) {
    let net = NetworkId::new(SecretKey::generate().public());
    let (a_key, b_key) = (SecretKey::generate(), SecretKey::generate());
    let (a_id, b_id) = (a_key.public(), b_key.public());
    let (a_v4, b_v4) = (v4("100.64.0.1"), v4("100.64.0.2"));
    let (a_ep, b_ep) = (bind_with(a_key).await, bind_with(b_key).await);

    let peer_toml = |name: &str, id: EndpointId, caps: &str| {
        format!("[[peer]]\nname = \"{name}\"\nnode = \"{id}\"\ncaps = {caps}\n")
    };
    let a_policy =
        AllowlistPolicy::from_config(&Config::parse(&peer_toml("b", b_id, setup.b_caps)).unwrap());
    let b_policy = AllowlistPolicy::from_config(
        &Config::parse(&format!(
            "{}[expose]\nroutes = [\"{SUBNET}\"]\n",
            peer_toml("a", a_id, setup.a_caps)
        ))
        .unwrap(),
    );

    let (b_routes, b_hook) = recorder();
    let b = start_node(
        b_ep.clone(),
        EngineConfig {
            me: b_id,
            overlay: overlay_addr(&net, &b_id),
            ipv4: Some(b_v4),
            peers: vec![peer(a_id, overlay_addr(&net, &a_id), Some(a_v4), &[])],
            exposed: setup.b_exposed.iter().map(|r| r.parse().unwrap()).collect(),
            accept_routes: AcceptRoutes::None,
            connected: Arc::new(Vec::new),
            policy: Arc::new(b_policy),
            dialer: dialer(&b_ep, None),
            on_route: b_hook,
            max_datagram: None,
            own_udp_ports: vec![],
        },
        b_routes,
    );

    let mut a_peers = vec![peer(
        b_id,
        overlay_addr(&net, &b_id),
        Some(b_v4),
        setup.b_may_route,
    )];
    if let Some(extra) = setup.a_extra_route_to_b {
        a_peers.push(peer(b_id, overlay_addr(&net, &b_id), Some(extra), &[]));
    }
    let (a_routes, a_hook) = recorder();
    let a = start_node(
        a_ep.clone(),
        EngineConfig {
            me: a_id,
            overlay: overlay_addr(&net, &a_id),
            ipv4: Some(a_v4),
            peers: a_peers,
            exposed: vec![],
            accept_routes: setup.a_accepts_routes.clone(),
            connected: Arc::new({
                let connected = setup.a_connected.clone();
                move || connected.lock().unwrap().clone()
            }),
            policy: Arc::new(Ending {
                rules: a_policy,
                ended: setup.a_rules_ended.clone(),
            }),
            dialer: dialer(&a_ep, Some(loopback_addr(&b_ep))),
            on_route: a_hook,
            max_datagram: setup.a_max_datagram,
            own_udp_ports: vec![OWN_PORT],
        },
        a_routes,
    );
    (a, b)
}

async fn wait_for(cond: impl FnMut() -> bool) {
    wait_up_to(Duration::from_secs(5), cond).await;
}

async fn wait_up_to(limit: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + limit;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition not met in time"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn subnet_host() -> IpAddr {
    "192.168.50.7".parse().unwrap()
}

#[tokio::test]
async fn overlay_packets_both_ways_and_first_packet_survives_the_dial() {
    let (mut a, mut b) = pair(Setup::default()).await;
    let ping = packet(a.overlay.into(), b.overlay.into(), b"ping");
    a.send.send(ping.clone()).await.unwrap();
    b.expect(&ping).await;

    // B answers on the connection A dialed.
    let pong = packet(b.overlay.into(), a.overlay.into(), b"pong");
    b.send.send(pong.clone()).await.unwrap();
    a.expect(&pong).await;

    let v4_ping = packet(a.ipv4.into(), b.ipv4.into(), b"v4");
    a.send.send(v4_ping.clone()).await.unwrap();
    b.expect(&v4_ping).await;

    let counters = &a.engine.counters;
    assert_eq!(counters.tx_packets.load(Ordering::Relaxed), 2);
    assert_eq!(counters.tx_datagrams.load(Ordering::Relaxed), 2);
    assert_eq!(counters.tx_fragmented.load(Ordering::Relaxed), 0);

    let links = a.engine.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].peer, b.router.endpoint().id());
    assert!(links[0].max_datagram.is_some_and(|max| max >= 1000));
    let path = links[0].path.as_ref().expect("a selected path");
    assert!(!path.relay);
    assert!(path.mtu >= 1200);
    assert_eq!(links[0].quic_datagrams, 2);
    a.router.shutdown().await.unwrap();
    b.router.shutdown().await.unwrap();
}

#[tokio::test]
async fn large_packets_are_fragmented() {
    let (a, mut b) = pair(Setup {
        a_max_datagram: Some(300),
        ..Setup::default()
    })
    .await;
    let big = packet(a.overlay.into(), b.overlay.into(), &vec![0xab; 1240]);
    a.send.send(big.clone()).await.unwrap();
    b.expect(&big).await;
    // 1280 bytes in fragments of at most 300 - 7 header bytes.
    let counters = &a.engine.counters;
    assert_eq!(counters.tx_packets.load(Ordering::Relaxed), 1);
    assert_eq!(counters.tx_fragmented.load(Ordering::Relaxed), 1);
    assert_eq!(counters.tx_datagrams.load(Ordering::Relaxed), 5);
}

#[tokio::test]
async fn spoofed_source_is_dropped() {
    let (a, mut b) = pair(Setup::default()).await;
    let real = packet(a.overlay.into(), b.overlay.into(), b"ok");
    a.send.send(real.clone()).await.unwrap();
    b.expect(&real).await;

    let spoofed = packet("fd99::1".parse().unwrap(), b.overlay.into(), b"spoof");
    a.send.send(spoofed).await.unwrap();
    b.expect_nothing().await;
    assert_eq!(b.engine.counters.dropped_source.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn destination_not_owned_or_exposed_is_dropped() {
    let extra = v4("10.99.0.1");
    let (a, mut b) = pair(Setup {
        a_extra_route_to_b: Some(extra),
        ..Setup::default()
    })
    .await;
    let warmup = packet(a.overlay.into(), b.overlay.into(), b"warm");
    a.send.send(warmup.clone()).await.unwrap();
    b.expect(&warmup).await;

    a.send
        .send(packet(a.ipv4.into(), extra.into(), b"x"))
        .await
        .unwrap();
    b.expect_nothing().await;
    assert_eq!(
        b.engine
            .counters
            .dropped_destination
            .load(Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn unrouted_destination_is_dropped_locally() {
    let (a, _b) = pair(Setup::default()).await;
    a.send
        .send(packet(a.ipv4.into(), v4("8.8.8.8").into(), b"x"))
        .await
        .unwrap();
    wait_for(|| a.engine.counters.dropped_no_route.load(Ordering::Relaxed) == 1).await;
}

#[tokio::test]
async fn exposed_subnet_is_routed_and_removed_with_the_connection() {
    let (mut a, mut b) = pair(Setup::default()).await;
    let warmup = packet(a.overlay.into(), b.overlay.into(), b"warm");
    a.send.send(warmup.clone()).await.unwrap();
    b.expect(&warmup).await;

    let subnet: IpNet = SUBNET.parse().unwrap();
    wait_for(|| a.engine.routes().iter().any(|(n, _)| *n == subnet)).await;
    assert_eq!(
        *a.routes.lock().unwrap(),
        vec![
            RouteEvent::Added("100.64.0.2/32".parse().unwrap()),
            RouteEvent::Added(subnet)
        ]
    );

    let to_lan = packet(a.ipv4.into(), subnet_host(), b"lan");
    a.send.send(to_lan.clone()).await.unwrap();
    b.expect(&to_lan).await;

    // An answer from the LAN host comes back with the LAN source.
    let from_lan = packet(subnet_host(), a.ipv4.into(), b"back");
    b.send.send(from_lan.clone()).await.unwrap();
    a.expect(&from_lan).await;

    b.engine.shutdown();
    wait_for(|| !a.engine.routes().iter().any(|(n, _)| *n == subnet)).await;
    assert_eq!(
        a.routes.lock().unwrap().last(),
        Some(&RouteEvent::Removed(subnet))
    );
}

#[tokio::test]
async fn routes_are_ignored_without_accept_routes() {
    let (a, mut b) = pair(Setup {
        a_accepts_routes: AcceptRoutes::None,
        ..Setup::default()
    })
    .await;
    let warmup = packet(a.overlay.into(), b.overlay.into(), b"warm");
    a.send.send(warmup.clone()).await.unwrap();
    b.expect(&warmup).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let subnet: IpNet = SUBNET.parse().unwrap();
    assert!(!a.engine.routes().iter().any(|(n, _)| *n == subnet));
    assert!(
        !a.routes
            .lock()
            .unwrap()
            .contains(&RouteEvent::Added(subnet))
    );
}

/// Connects A to B and gives B's advert time to arrive.
async fn connect_and_settle(a: &Node, b: &mut Node) {
    let warmup = packet(a.overlay.into(), b.overlay.into(), b"warm");
    a.send.send(warmup.clone()).await.unwrap();
    b.expect(&warmup).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn routes_outside_the_certificate_are_refused() {
    for may_route in [&[][..], &["192.168.50.0/25"][..]] {
        let (a, mut b) = pair(Setup {
            b_may_route: may_route,
            ..Setup::default()
        })
        .await;
        connect_and_settle(&a, &mut b).await;
        let subnet: IpNet = SUBNET.parse().unwrap();
        assert!(!a.engine.routes().iter().any(|(n, _)| *n == subnet));
        assert!(
            !a.routes
                .lock()
                .unwrap()
                .contains(&RouteEvent::Added(subnet))
        );
        a.send
            .send(packet(a.ipv4.into(), subnet_host(), b"lan"))
            .await
            .unwrap();
        b.expect_nothing().await;
    }
}

#[tokio::test]
async fn an_advert_cannot_take_over_a_host_route() {
    // B's certificate covers its own address; advertising it must not make the host route
    // go away with the connection.
    let (a, mut b) = pair(Setup {
        b_exposed: &["100.64.0.2/32"],
        b_may_route: &["100.64.0.0/10"],
        ..Setup::default()
    })
    .await;
    connect_and_settle(&a, &mut b).await;
    let b_id = b.router.endpoint().id();
    let b_v4: IpNet = "100.64.0.2/32".parse().unwrap();
    b.engine.shutdown();
    wait_for(|| a.engine.links().is_empty()).await;
    assert!(a.engine.routes().contains(&(b_v4, b_id)));
    assert!(
        !a.routes
            .lock()
            .unwrap()
            .contains(&RouteEvent::Removed(b_v4))
    );
}

#[tokio::test]
async fn a_narrower_certificate_removes_the_route() {
    let (a, mut b) = pair(Setup::default()).await;
    connect_and_settle(&a, &mut b).await;
    let subnet: IpNet = SUBNET.parse().unwrap();
    assert!(a.engine.routes().iter().any(|(n, _)| *n == subnet));

    let b_id = b.router.endpoint().id();
    a.engine
        .set_peers(vec![peer(b_id, b.overlay, Some(b.ipv4), &[])]);
    assert!(!a.engine.routes().iter().any(|(n, _)| *n == subnet));
    assert_eq!(
        a.routes.lock().unwrap().last(),
        Some(&RouteEvent::Removed(subnet))
    );
    // The connection closing later doesn't report it removed twice.
    b.engine.shutdown();
    wait_for(|| a.engine.links().is_empty()).await;
    let removed = a
        .routes
        .lock()
        .unwrap()
        .iter()
        .filter(|e| **e == RouteEvent::Removed(subnet))
        .count();
    assert_eq!(removed, 1);
}

#[tokio::test]
async fn peer_without_tun_cap_is_refused() {
    // B doesn't give A the tun cap.
    let (a, mut b) = pair(Setup {
        a_caps: r#"["shell"]"#,
        ..Setup::default()
    })
    .await;
    a.send
        .send(packet(a.overlay.into(), b.overlay.into(), b"x"))
        .await
        .unwrap();
    b.expect_nothing().await;
    assert!(b.engine.links().is_empty());
}

#[tokio::test]
async fn no_route_to_peer_without_tun_cap() {
    // A doesn't give B the tun cap, so A has no route to B at all.
    let (a, _b) = pair(Setup {
        b_caps: r#"["shell"]"#,
        ..Setup::default()
    })
    .await;
    assert!(a.engine.routes().is_empty());
}

/// An IPv6 UDP packet from `sport`.
fn udp_packet(src: Ipv6Addr, dst: Ipv6Addr, sport: u16) -> Bytes {
    let mut payload = sport.to_be_bytes().to_vec();
    payload.extend_from_slice(&[0x11, 0x5c, 0, 8, 0, 0]);
    let mut p = packet(src.into(), dst.into(), &payload).to_vec();
    p[6] = 17;
    p.into()
}

#[tokio::test]
async fn own_quic_traffic_is_not_sent_through_the_tunnel() {
    let (a, mut b) = pair(Setup::default()).await;
    a.send
        .send(udp_packet(a.overlay, b.overlay, OWN_PORT))
        .await
        .unwrap();
    let other = udp_packet(a.overlay, b.overlay, OWN_PORT + 1);
    a.send.send(other.clone()).await.unwrap();
    b.expect(&other).await;
    assert_eq!(a.engine.counters.dropped_loop.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn connect_peers_dials_before_any_traffic() {
    let (a, b) = pair(Setup::default()).await;
    a.engine.connect_peers();
    wait_for(|| a.engine.links().len() == 1 && b.engine.links().len() == 1).await;
}

#[tokio::test]
async fn duplicate_connections_settle_on_one_and_keep_routes() {
    let (mut a, mut b) = pair(Setup::default()).await;
    a.engine.connect_peers();
    let subnet: IpNet = SUBNET.parse().unwrap();
    let has_route = |n: &Node| n.engine.routes().iter().any(|(net, _)| *net == subnet);
    wait_for(|| has_route(&a) && b.engine.links().len() == 1).await;

    // A second connection from each side in turn. Whichever peer has the smaller id,
    // one of these replaces the current connection and the other is refused.
    let (a_ep, b_ep) = (a.router.endpoint().clone(), b.router.endpoint().clone());
    let from_b = b_ep.connect(loopback_addr(&a_ep), ALPN).await.unwrap();
    b.engine.register(from_b);
    let from_a = a_ep.connect(loopback_addr(&b_ep), ALPN).await.unwrap();
    a.engine.register(from_a);
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(a.engine.links().len(), 1);
    assert_eq!(b.engine.links().len(), 1);
    assert!(has_route(&a), "the route went away with a duplicate");
    assert!(
        !a.routes
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, RouteEvent::Removed(net) if *net == subnet)),
        "the route was reported removed"
    );

    // Both sides kept the same connection: packets get through both ways.
    let to_lan = packet(a.ipv4.into(), subnet_host(), b"lan");
    a.send.send(to_lan.clone()).await.unwrap();
    b.expect(&to_lan).await;
    let back = packet(b.overlay.into(), a.overlay.into(), b"back");
    b.send.send(back.clone()).await.unwrap();
    a.expect(&back).await;
}

#[tokio::test]
async fn peers_can_change_while_running() {
    let (a, mut b) = pair(Setup::default()).await;
    let b_id = b.router.endpoint().id();
    let b_peer = peer(b_id, b.overlay, Some(b.ipv4), &[SUBNET]);
    let ping = packet(a.overlay.into(), b.overlay.into(), b"ping");
    a.send.send(ping.clone()).await.unwrap();
    b.expect(&ping).await;

    a.engine.set_peers(vec![]);
    assert!(!a.engine.routes().iter().any(|(_, peer)| *peer == b_id));
    assert_eq!(reported(&a), []);
    a.send.send(ping.clone()).await.unwrap();
    b.expect_nothing().await;

    a.engine.set_peers(vec![b_peer.clone()]);
    assert_eq!(reported(&a), nets(&["100.64.0.2/32", SUBNET]));
    a.send.send(ping.clone()).await.unwrap();
    b.expect(&ping).await;
    // Setting the same peers again changes nothing.
    let events = a.routes.lock().unwrap().len();
    a.engine.set_peers(vec![b_peer.clone()]);
    assert_eq!(a.routes.lock().unwrap().len(), events);
}

#[tokio::test]
async fn a_rule_that_ends_takes_the_tunnel_this_side_dialed() {
    let ended = Arc::new(AtomicBool::new(false));
    let (a, mut b) = pair(Setup {
        a_rules_ended: ended.clone(),
        ..Setup::default()
    })
    .await;
    connect_and_settle(&a, &mut b).await;
    assert!(!a.engine.rights_ended());

    ended.store(true, Ordering::Relaxed);
    assert!(a.engine.rights_ended());
    let b_peer = peer(b.router.endpoint().id(), b.overlay, Some(b.ipv4), &[SUBNET]);
    a.engine.set_peers(vec![b_peer]);
    wait_for(|| a.engine.links().is_empty() && b.engine.links().is_empty()).await;
    assert_eq!(a.engine.routes(), []);
    assert!(!a.engine.rights_ended(), "nothing is left to take");
    // Traffic doesn't bring it back.
    a.send
        .send(packet(a.overlay.into(), b.overlay.into(), b"x"))
        .await
        .unwrap();
    b.expect_nothing().await;
}

#[tokio::test]
async fn a_route_nobody_connected_to_ends_with_its_rule_too() {
    let ended = Arc::new(AtomicBool::new(false));
    let (a, _b) = pair(Setup {
        a_rules_ended: ended.clone(),
        ..Setup::default()
    })
    .await;
    assert!(a.engine.links().is_empty() && !a.engine.rights_ended());
    ended.store(true, Ordering::Relaxed);
    assert!(a.engine.rights_ended());
}

#[tokio::test]
async fn a_peer_claiming_this_machines_ipv4_isnt_routed_to() {
    let (a, b) = pair(Setup::default()).await;
    let b_id = b.router.endpoint().id();
    let a_v4 = IpNet::from(IpAddr::V4(a.ipv4));
    a.engine
        .set_peers(vec![peer(b_id, b.overlay, Some(a.ipv4), &[])]);
    let routes = a.engine.routes();
    assert!(!routes.contains(&(a_v4, b_id)), "{routes:?}");
    assert!(routes.contains(&(IpNet::from(IpAddr::V6(b.overlay)), b_id)));
}

#[tokio::test]
async fn an_ipv4_two_peers_claim_goes_to_neither() {
    let (a, b) = pair(Setup::default()).await;
    let b_id = b.router.endpoint().id();
    let other = SecretKey::generate().public();
    let shared: Ipv4Addr = "100.64.0.9".parse().unwrap();
    let other_overlay: Ipv6Addr = "fd00::9".parse().unwrap();
    a.engine.set_peers(vec![
        peer(b_id, b.overlay, Some(shared), &[]),
        peer(other, other_overlay, Some(shared), &[]),
    ]);
    let shared_net = IpNet::from(IpAddr::V4(shared));
    assert!(a.engine.routes().iter().all(|(net, _)| *net != shared_net));

    // Once one of them lets go of it, the other gets it.
    a.engine
        .set_peers(vec![peer(b_id, b.overlay, Some(shared), &[])]);
    assert!(a.engine.routes().contains(&(shared_net, b_id)));
}

/// The routes A installed for B after B advertised `exposed`, with a certificate that lets it
/// advertise anything.
async fn routes_taken(
    accepts: AcceptRoutes,
    connected: &[&str],
    exposed: &'static [&'static str],
) -> Vec<IpNet> {
    let (a, mut b) = pair(Setup {
        a_accepts_routes: accepts,
        a_connected: Arc::new(Mutex::new(nets(connected))),
        b_exposed: exposed,
        b_may_route: &["0.0.0.0/0", "::/0"],
        ..Setup::default()
    })
    .await;
    connect_and_settle(&a, &mut b).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let b_id = b.router.endpoint().id();
    a.engine
        .routes()
        .into_iter()
        .filter(|(net, peer)| *peer == b_id && net.prefix_len() < net.max_prefix_len())
        .map(|(net, _)| net)
        .collect()
}

#[tokio::test]
async fn accept_routes_leaves_out_what_would_take_over_other_traffic() {
    let exposed: &[&str] = &[
        "0.0.0.0/0",
        "192.168.1.0/24",
        "192.168.0.0/16",
        "10.9.0.0/16",
        "fd00::/8",
    ];
    let net = |s: &str| s.parse::<IpNet>().unwrap();
    // A is on 192.168.1.0/24: the default route, its own network, a wider one around it and
    // the overlay range stay where they are.
    let taken = routes_taken(AcceptRoutes::Safe, &["192.168.1.0/24"], exposed).await;
    assert_eq!(taken, [net("10.9.0.0/16")]);

    // Listed, the default route is taken, and nothing that isn't inside the list.
    let only = AcceptRoutes::Only(vec![net("0.0.0.0/0")]);
    let mut taken = routes_taken(only, &["192.168.1.0/24"], exposed).await;
    taken.sort();
    let mut all_v4 = vec![
        net("0.0.0.0/0"),
        net("192.168.1.0/24"),
        net("192.168.0.0/16"),
        net("10.9.0.0/16"),
    ];
    all_v4.sort();
    assert_eq!(taken, all_v4);
}

/// Two engines that only know each other. The first has the smaller id, and dials the second
/// where it is at first, which doesn't dial until it's back.
struct Two {
    net: NetworkId,
    keys: [SecretKey; 2],
}

impl Two {
    fn new() -> Self {
        let mut keys = [SecretKey::generate(), SecretKey::generate()];
        keys.sort_by_key(|key| key.public());
        let net = NetworkId::new(SecretKey::generate().public());
        Self { net, keys }
    }

    fn start(&self, n: usize, ep: Endpoint, other: Option<EndpointAddr>) -> Node {
        let (me, peer_id) = (self.keys[n].public(), self.keys[1 - n].public());
        let policy = format!("[[peer]]\nname = \"p\"\nnode = \"{peer_id}\"\ncaps = [\"tun\"]\n");
        let config = EngineConfig {
            me,
            overlay: overlay_addr(&self.net, &me),
            ipv4: Some(Ipv4Addr::new(100, 64, 0, n as u8 + 1)),
            peers: vec![peer(peer_id, overlay_addr(&self.net, &peer_id), None, &[])],
            exposed: vec![],
            accept_routes: AcceptRoutes::None,
            connected: Arc::new(Vec::new),
            policy: Arc::new(AllowlistPolicy::from_config(
                &Config::parse(&policy).unwrap(),
            )),
            dialer: dialer(&ep, other),
            on_route: Arc::new(|_| ()),
            max_datagram: None,
            own_udp_ports: vec![],
        };
        start_node(ep, config, Arc::default())
    }
}

/// The second dies without closing anything and dials the first when it's back.
#[test]
fn a_peer_back_from_a_crash_is_taken_at_once() {
    let (here, there) = (
        tokio::runtime::Runtime::new().unwrap(),
        tokio::runtime::Runtime::new().unwrap(),
    );
    let two = Two::new();
    let (b, b_addr) = there.block_on(async {
        let ep = bind_with(two.keys[1].clone()).await;
        let addr = loopback_addr(&ep);
        (two.start(1, ep, None), addr)
    });
    let a = here.block_on(async {
        let ep = bind_with(two.keys[0].clone()).await;
        let a = two.start(0, ep, Some(b_addr));
        a.engine.connect_peers();
        wait_for(|| a.engine.links().len() == 1 && b.engine.links().len() == 1).await;
        a
    });
    there.shutdown_background();
    std::mem::forget(b);

    here.block_on(async {
        // Past the time in which both may have dialed.
        tokio::time::sleep(Duration::from_secs(11)).await;
        let ep = bind_with(two.keys[1].clone()).await;
        let mut b = two.start(1, ep, Some(loopback_addr(a.router.endpoint())));
        b.engine.connect_peers();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(b.engine.links().len(), 1, "turned away");
        let packet = packet(a.overlay.into(), b.overlay.into(), b"hi");
        a.send.send(packet.clone()).await.unwrap();
        b.expect(&packet).await;
    });
}

/// The routes the events so far leave in the kernel.
fn reported(node: &Node) -> Vec<IpNet> {
    let mut up = Vec::new();
    for event in node.routes.lock().unwrap().iter() {
        match event {
            RouteEvent::Added(net) => {
                assert!(!up.contains(net), "{net} added twice");
                up.push(*net);
            }
            RouteEvent::Removed(net) => {
                let at = up.iter().position(|n| n == net).expect("added before");
                up.remove(at);
            }
        }
    }
    up.sort();
    up
}

fn nets(nets: &[&str]) -> Vec<IpNet> {
    nets.iter().map(|net| net.parse().unwrap()).collect()
}

/// A laptop takes a subnet from a router while elsewhere, joins a network that uses the same
/// one, and leaves again.
#[tokio::test]
async fn a_route_gives_way_to_a_network_this_machine_joins() {
    let here = Arc::new(Mutex::new(nets(&["10.1.0.0/24"])));
    let (a, mut b) = pair(Setup {
        a_connected: here.clone(),
        ..Setup::default()
    })
    .await;
    connect_and_settle(&a, &mut b).await;
    assert_eq!(reported(&a), nets(&["100.64.0.2/32", SUBNET]));
    *here.lock().unwrap() = nets(&[SUBNET]);
    wait_up_to(Duration::from_secs(10), || {
        reported(&a) == nets(&["100.64.0.2/32"])
    })
    .await;
    assert!(
        a.engine
            .routes()
            .iter()
            .all(|(net, _)| *net != nets(&[SUBNET])[0])
    );
    *here.lock().unwrap() = nets(&["10.1.0.0/24"]);
    wait_up_to(Duration::from_secs(10), || {
        reported(&a) == nets(&["100.64.0.2/32", SUBNET])
    })
    .await;
}

/// A network this machine was on when it refused the advert, and that's gone by the first time
/// it looks for changes.
#[tokio::test]
async fn a_route_is_taken_after_leaving_a_network_soon_after_starting() {
    let here = Arc::new(Mutex::new(nets(&[SUBNET])));
    let (a, mut b) = pair(Setup {
        a_connected: here.clone(),
        ..Setup::default()
    })
    .await;
    connect_and_settle(&a, &mut b).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(reported(&a), nets(&["100.64.0.2/32"]));
    here.lock().unwrap().clear();
    wait_up_to(Duration::from_secs(12), || {
        reported(&a) == nets(&["100.64.0.2/32", SUBNET])
    })
    .await;
}

/// The certificate that lets B advertise the subnet reaches A after the advert.
#[tokio::test]
async fn a_route_is_taken_when_the_certificate_comes_later() {
    let (a, mut b) = pair(Setup {
        b_may_route: &[],
        ..Setup::default()
    })
    .await;
    connect_and_settle(&a, &mut b).await;
    assert_eq!(reported(&a), nets(&["100.64.0.2/32"]));
    let b_id = b.router.endpoint().id();
    a.engine
        .set_peers(vec![peer(b_id, b.overlay, Some(b.ipv4), &[SUBNET])]);
    assert_eq!(reported(&a), nets(&["100.64.0.2/32", SUBNET]));
}

#[derive(serde::Serialize)]
struct RawAdvert {
    routes: Vec<IpNet>,
}

/// Dials `node` from `ep` as a peer's engine would and advertises [`SUBNET`].
async fn advertise(ep: &Endpoint, node: &Node) -> iroh::endpoint::Connection {
    let addr = loopback_addr(node.router.endpoint());
    let conn = ep.connect(addr, ALPN).await.unwrap();
    let mut stream = conn.open_uni().await.unwrap();
    let advert = RawAdvert {
        routes: nets(&[SUBNET]),
    };
    starmole_core::framing::write_frame(&mut stream, &advert)
        .await
        .unwrap();
    stream.finish().unwrap();
    conn
}

/// Two routers for one subnet: the second has it once the first is gone, and keeps it when
/// the first is back.
#[tokio::test]
async fn another_router_takes_over_a_subnet() {
    let [a_ep, b_ep, c_ep] = [bind().await, bind().await, bind().await];
    let net = NetworkId::new(SecretKey::generate().public());
    let routers = [&b_ep, &c_ep];
    let policy: String = routers
        .iter()
        .map(|ep| {
            format!(
                "[[peer]]\nname = \"r\"\nnode = \"{}\"\ncaps = [\"tun\"]\n",
                ep.id()
            )
        })
        .enumerate()
        .map(|(n, peer)| peer.replace("\"r\"", &format!("\"r{n}\"")))
        .collect();
    let (routes, on_route) = recorder();
    let a = start_node(
        a_ep.clone(),
        EngineConfig {
            me: a_ep.id(),
            overlay: overlay_addr(&net, &a_ep.id()),
            ipv4: Some(v4("100.64.0.1")),
            peers: routers
                .map(|ep| peer(ep.id(), overlay_addr(&net, &ep.id()), None, &[SUBNET]))
                .to_vec(),
            exposed: vec![],
            accept_routes: AcceptRoutes::Safe,
            connected: Arc::new(Vec::new),
            policy: Arc::new(AllowlistPolicy::from_config(
                &Config::parse(&policy).unwrap(),
            )),
            dialer: dialer(&a_ep, None),
            on_route,
            max_datagram: None,
            own_udp_ports: vec![],
        },
        routes,
    );
    let router = || {
        let routes = a.engine.routes();
        let subnet = nets(&[SUBNET])[0];
        routes.iter().find(|(n, _)| *n == subnet).map(|(_, p)| *p)
    };
    let b = advertise(&b_ep, &a).await;
    wait_for(|| router() == Some(b_ep.id())).await;
    let c = advertise(&c_ep, &a).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(router(), Some(b_ep.id()), "the first keeps it");
    b.close(0u32.into(), b"down");
    wait_for(|| router() == Some(c_ep.id())).await;
    let _b = advertise(&b_ep, &a).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(router(), Some(c_ep.id()));
    c.close(0u32.into(), b"down");
    wait_for(|| router() == Some(b_ep.id())).await;
    // The kernel's route goes to the device either way.
    assert_eq!(reported(&a), nets(&[SUBNET]));
}

/// B advertises an address that later becomes its own, which the advert then has no say in.
#[tokio::test]
async fn a_host_route_outlives_an_advert_for_it() {
    const ADDR: &str = "100.64.0.9/32";
    let (a, mut b) = pair(Setup {
        b_exposed: &[ADDR],
        b_may_route: &[ADDR],
        ..Setup::default()
    })
    .await;
    connect_and_settle(&a, &mut b).await;
    let b_id = b.router.endpoint().id();
    a.engine
        .set_peers(vec![peer(b_id, b.overlay, Some(v4("100.64.0.9")), &[ADDR])]);
    b.engine.shutdown();
    wait_for(|| a.engine.links().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(reported(&a), nets(&[ADDR]));
}

/// Random peers come, go and swap addresses, two sometimes claiming one: after each change
/// the table holds what the peers alone say it should, and the route events add up to it.
#[tokio::test]
async fn random_peer_changes_leave_the_routes_they_should() {
    use std::collections::BTreeSet;
    let (a, mut b) = pair(Setup {
        a_accepts_routes: AcceptRoutes::Only(vec!["0.0.0.0/0".parse().unwrap()]),
        b_exposed: &["10.9.0.0/16", "10.9.1.0/24", "100.64.0.7/32"],
        b_may_route: &["0.0.0.0/0"],
        ..Setup::default()
    })
    .await;
    connect_and_settle(&a, &mut b).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let b_id = b.router.endpoint().id();
    let others: Vec<EndpointId> = (1..=4u8)
        .map(|n| SecretKey::from_bytes(&[n; 32]).public())
        .collect();
    let advertised: Vec<IpNet> = ["10.9.0.0/16", "10.9.1.0/24", "100.64.0.7/32"]
        .map(|n| n.parse().unwrap())
        .to_vec();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let (mut contested, mut changed, mut own) = (0, 0, 0);
    let mut last: Vec<(IpNet, EndpointId)> = vec![];
    for round in 0..3000 {
        // Only B may use tun by A's policy; the others do no more than contest addresses.
        let covers: &[&str] = match round {
            0..1000 => &["0.0.0.0/0"],
            1000..2000 => &["10.9.0.0/16"],
            _ => &["10.9.1.0/24", "100.64.0.0/24"],
        };
        let b_ip = (below(6) > 0).then(|| Ipv4Addr::new(100, 64, 0, 1 + below(8) as u8));
        let mut peers = vec![peer(b_id, b.overlay, b_ip, covers)];
        for id in &others {
            if below(2) == 0 {
                let ip = Ipv4Addr::new(100, 64, 0, 1 + below(16) as u8);
                peers.push(peer(
                    *id,
                    overlay_addr(&NetworkId::new(*id), id),
                    Some(ip),
                    &[],
                ));
            }
        }
        let at = below(peers.len() as u64) as usize;
        peers.swap(0, at);
        a.engine.set_peers(peers.clone());

        let claims = peers
            .iter()
            .filter(|p| p.ipv4 == b_ip && b_ip.is_some())
            .count();
        contested += u32::from(claims > 1);
        own += u32::from(b_ip == Some(a.ipv4));
        let b_net = b_ip
            .filter(|ip| claims == 1 && *ip != a.ipv4)
            .map(|ip| IpNet::from(IpAddr::V4(ip)));
        let covers: Vec<IpNet> = covers.iter().map(|n| n.parse().unwrap()).collect();
        let mut expected: BTreeSet<_> = advertised
            .iter()
            .filter(|net| covers.iter().any(|c| c.contains(*net)))
            .map(|net| (*net, b_id))
            .collect();
        expected.insert((IpNet::from(IpAddr::V6(b.overlay)), b_id));
        expected.extend(b_net.map(|net| (net, b_id)));
        let routes = a.engine.routes();
        assert_eq!(routes, Vec::from_iter(expected), "round {round}");
        changed += u32::from(routes != last);
        last = routes;

        let mut reported = BTreeSet::new();
        for event in a.routes.lock().unwrap().iter() {
            match event {
                RouteEvent::Added(net) => reported.insert(*net),
                RouteEvent::Removed(net) => reported.remove(net),
            };
        }
        let in_table: BTreeSet<IpNet> = last
            .iter()
            .map(|(n, _)| *n)
            .filter(|n| n.addr().is_ipv4())
            .collect();
        assert_eq!(reported, in_table, "events, round {round}");
    }
    assert!(
        contested > 300 && changed > 1000 && own > 100,
        "{contested} {changed} {own}"
    );
}
