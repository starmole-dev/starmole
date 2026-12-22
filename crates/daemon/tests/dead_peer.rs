//! A peer that was killed or lost power is reached again soon after it's back, and one that's
//! only slow or quiet for a while keeps its sessions.

mod common;

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Net, run_on};
use iroh::address_lookup::MemoryLookup;
use iroh::{EndpointAddr, SecretKey, TransportAddr};
use starmole::{Daemon, bind_socket};
use starmole_core::config::ConfigDir;
use starmole_core::endpoint;
use starmole_core::testing::local_only;
use tempfile::TempDir;
use tokio::net::UdpSocket;

const V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const V6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);

/// A daemon on a runtime of its own, so it can go without closing anything.
struct Doomed {
    runtime: tokio::runtime::Runtime,
    daemon: Daemon,
    socket: PathBuf,
}

/// Starts the daemon of `dir` on `addr`.
async fn boot(dir: &TempDir, key: &SecretKey, addr: SocketAddr) -> Doomed {
    static BOOTS: AtomicU64 = AtomicU64::new(0);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let boot = BOOTS.fetch_add(1, Ordering::Relaxed);
    let socket = dir.path().join(format!("{boot}.sock"));
    let (key, dir, bound) = (key.clone(), ConfigDir::new(dir.path()), socket.clone());
    let started = runtime.spawn(async move {
        let endpoint = endpoint::builder(key, &local_only())
            .unwrap()
            .clear_ip_transports()
            .bind_addr(addr)
            .unwrap()
            .bind()
            .await
            .unwrap();
        let listener = bind_socket(&bound).await.unwrap();
        let config = dir.load_config().unwrap();
        let daemon = Daemon::new(endpoint, dir, config);
        tokio::spawn(daemon.serve(listener));
        daemon
    });
    Doomed {
        daemon: started.await.unwrap(),
        runtime,
        socket,
    }
}

impl Doomed {
    fn addr(&self) -> SocketAddr {
        self.daemon.endpoint().bound_sockets()[0]
    }

    fn id(&self) -> String {
        self.daemon.endpoint().id().to_string()
    }

    /// Lets it dial `peer` at `addr`.
    fn knows(&self, peer: &Doomed, addr: SocketAddr) {
        let lookup = MemoryLookup::new();
        let addrs = [TransportAddr::Ip(addr)];
        lookup.add_endpoint_info(EndpointAddr::from_parts(peer.daemon.endpoint().id(), addrs));
        self.daemon.endpoint().address_lookup().unwrap().add(lookup);
    }

    async fn exec(&self, peer: &Doomed, command: &str) -> anyhow::Result<Vec<u8>> {
        run(&self.socket, &peer.id(), command).await
    }

    /// Stops it where it is. Peers hear nothing.
    async fn kill(self) {
        let addr = self.addr();
        self.runtime.shutdown_background();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let _in = runtime.enter();
            drop(self.daemon);
        });
        while std::net::UdpSocket::bind(addr).is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

async fn run(socket: &Path, peer: &str, command: &str) -> anyhow::Result<Vec<u8>> {
    run_on(socket.into(), peer.into(), command.into()).await
}

/// A key and directory for a member of `net` that others may run commands on.
fn member(net: &Net, name: &str) -> (TempDir, SecretKey) {
    let (dir, key) = (tempfile::tempdir().unwrap(), SecretKey::generate());
    let cert = net.sign_named(&key, name, &[], 3_600);
    std::fs::write(dir.path().join("cert"), cert.to_text()).unwrap();
    let config = format!(
        "[network]\nid = \"{}\"\n[[allow]]\nfrom = [\"member\"]\ncaps = [\"exec\"]\n",
        net.id
    );
    std::fs::write(dir.path().join("config.toml"), config).unwrap();
    (dir, key)
}

/// Kills vega while home has a connection to it, and starts it again on the address `again`
/// picks. Returns what home's next command gave and how long it took.
async fn killed_and_back(
    again: impl Fn(SocketAddr) -> SocketAddr,
) -> (anyhow::Result<Vec<u8>>, Duration) {
    let net = Net::new();
    let ((dir, key), (home_dir, home_key)) = (member(&net, "vega"), member(&net, "home"));
    let vega = boot(&dir, &key, V4).await;
    let home = boot(&home_dir, &home_key, V4).await;
    home.knows(&vega, vega.addr());
    home.exec(&vega, "true").await.unwrap();

    let addr = vega.addr();
    vega.kill().await;
    let vega = boot(&dir, &key, again(addr)).await;
    home.knows(&vega, vega.addr());
    let back = Instant::now();
    let out = home.exec(&vega, "echo hi").await;
    let took = back.elapsed();
    println!("{out:?} after {took:?}");
    vega.kill().await;
    home.kill().await;
    (out, took)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_was_killed_is_reached_once_its_back() {
    let (out, took) = killed_and_back(|addr| addr).await;
    assert_eq!(out.unwrap(), b"hi\n");
    assert!(took < Duration::from_secs(5), "{took:?}");
}

/// iroh sends to the old port for as long as a connection there looks open, but the command
/// waits for that instead of failing.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_back_on_another_port_is_reached_by_the_first_command() {
    let (out, took) = killed_and_back(|_| V4).await;
    assert_eq!(out.unwrap(), b"hi\n");
    assert!(took < Duration::from_secs(40), "{took:?}");
}

/// Passes packets on to another address, badly if asked to.
struct Link {
    addr: SocketAddr,
    /// One way, in milliseconds.
    delay: Arc<AtomicU64>,
    /// Packets lost of every hundred.
    loss: Arc<AtomicU64>,
    down: Arc<AtomicBool>,
}

impl Link {
    async fn to(to: SocketAddr) -> Self {
        let front = Arc::new(UdpSocket::bind(V6).await.unwrap());
        let link = Self {
            addr: front.local_addr().unwrap(),
            delay: Arc::default(),
            loss: Arc::default(),
            down: Arc::default(),
        };
        let (delay, loss, down) = (link.delay.clone(), link.loss.clone(), link.down.clone());
        // xorshift
        let random = Arc::new(Mutex::new(0x9e37_79b9_7f4a_7c15_u64));
        let pass = move |from: Arc<UdpSocket>, data: Vec<u8>, to: SocketAddr| {
            let lost = {
                let mut n = random.lock().unwrap();
                *n ^= *n << 13;
                *n ^= *n >> 7;
                *n ^= *n << 17;
                (*n >> 16) % 100 < loss.load(Ordering::Relaxed)
            };
            if lost || down.load(Ordering::Relaxed) {
                return;
            }
            let wait = Duration::from_millis(delay.load(Ordering::Relaxed));
            tokio::spawn(async move {
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                let _ = from.send_to(&data, to).await;
            });
        };
        tokio::spawn(async move {
            let mut backs: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut data = vec![0; 65_536];
            while let Ok((n, from)) = front.recv_from(&mut data).await {
                if let Entry::Vacant(new) = backs.entry(from) {
                    let back = Arc::new(UdpSocket::bind(V4).await.unwrap());
                    new.insert(back.clone());
                    let (front, pass) = (front.clone(), pass.clone());
                    tokio::spawn(async move {
                        let mut data = vec![0; 65_536];
                        while let Ok((n, _)) = back.recv_from(&mut data).await {
                            pass(front.clone(), data[..n].to_vec(), from);
                        }
                    });
                }
                pass(backs[&from].clone(), data[..n].to_vec(), to);
            }
        });
        link
    }
}

struct Linked {
    home: Doomed,
    vega: Doomed,
    link: Link,
    _dirs: [TempDir; 2],
}

/// Two daemons that only reach each other through a [`Link`]: home has only IPv6 and vega only
/// IPv4, or iroh would find the direct path.
async fn linked() -> Linked {
    let net = Net::new();
    let ((dir, key), (home_dir, home_key)) = (member(&net, "vega"), member(&net, "home"));
    let vega = boot(&dir, &key, V4).await;
    let home = boot(&home_dir, &home_key, V6).await;
    let link = Link::to(vega.addr()).await;
    home.knows(&vega, link.addr);
    home.exec(&vega, "true").await.unwrap();
    Linked {
        home,
        vega,
        link,
        _dirs: [dir, home_dir],
    }
}

impl Linked {
    /// Runs `command` on vega while other commands start all the time, which have to find out
    /// whether vega is there.
    async fn session(&self, command: &str) -> Vec<u8> {
        let (socket, id) = (self.home.socket.clone(), self.vega.id());
        let others = tokio::spawn(async move {
            let mut running = tokio::task::JoinSet::new();
            loop {
                let (socket, id) = (socket.clone(), id.clone());
                running.spawn(async move { run(&socket, &id, "true").await });
                tokio::time::sleep(Duration::from_millis(700)).await;
            }
        });
        let out = self.home.exec(&self.vega, command).await;
        others.abort();
        out.expect("the session goes on")
    }

    async fn end(self) {
        self.vega.kill().await;
        self.home.kill().await;
    }
}

const COUNT: &str = "for i in 1 2 3 4 5 6 7 8; do echo $i; sleep 1; done";
const COUNTED: &[u8] = b"1\n2\n3\n4\n5\n6\n7\n8\n";

/// Finding out that a quiet connection still works takes one round trip. Without an answer it
/// would take a second and then a new connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_quiet_connection_is_used_again_at_once() {
    let linked = linked().await;
    let mut fastest = Duration::MAX;
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        let start = Instant::now();
        linked.home.exec(&linked.vega, "true").await.unwrap();
        fastest = fastest.min(start.elapsed());
    }
    assert!(fastest < Duration::from_millis(700), "{fastest:?}");
    linked.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_link_keeps_its_sessions() {
    let linked = linked().await;
    linked.link.delay.store(1_000, Ordering::Relaxed);
    let start = Instant::now();
    assert_eq!(linked.session(COUNT).await, COUNTED);
    assert!(start.elapsed() > Duration::from_secs(9), "went another way");
    linked.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lossy_link_keeps_its_sessions() {
    let linked = linked().await;
    linked.link.delay.store(50, Ordering::Relaxed);
    linked.link.loss.store(30, Ordering::Relaxed);
    assert_eq!(linked.session(COUNT).await, COUNTED);
    linked.end().await;
}

/// Asleep for 15 seconds, shorter than the 30 after which QUIC gives up.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_sleeps_keeps_its_sessions() {
    let linked = linked().await;
    let down = linked.link.down.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        down.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(15)).await;
        down.store(false, Ordering::Relaxed);
    });
    let start = Instant::now();
    assert_eq!(linked.session(COUNT).await, COUNTED);
    assert!(
        start.elapsed() > Duration::from_secs(15),
        "went another way"
    );
    linked.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_goes_on_over_a_bad_link() {
    let linked = linked().await;
    linked.link.delay.store(300, Ordering::Relaxed);
    linked.link.loss.store(5, Ordering::Relaxed);
    let out = linked.session("head -c 1000000 /dev/zero").await;
    assert_eq!(out.len(), 1_000_000);
    linked.end().await;
}

/// Prints what finding out whether a peer is there costs.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn time_per_command() {
    let linked = linked().await;
    for delay in [0, 50] {
        linked.link.delay.store(delay, Ordering::Relaxed);
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_secs(4)).await;
            let start = Instant::now();
            linked.home.exec(&linked.vega, "true").await.unwrap();
            let first = start.elapsed();
            let start = Instant::now();
            linked.home.exec(&linked.vega, "true").await.unwrap();
            let next = start.elapsed();
            println!("{delay} ms: after a pause {first:?}, right after {next:?}");
        }
    }
    linked.end().await;
}
