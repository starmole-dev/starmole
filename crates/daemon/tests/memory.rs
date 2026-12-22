//! What others can make a daemon use, measured from outside: it runs in a process of its
//! own, with a limit on its memory that ends it when passed.
#![cfg(target_os = "linux")]

mod common;

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use common::*;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, SecretKey, TransportAddr};
use starmole::services;
use starmole_core::testing::{bind, bind_with, loopback_addr};
use starmole_core::{echo, enroll, exchange, membership, reach};

const OPEN: [&[u8]; 3] = [membership::ALPN, enroll::ALPN, exchange::ALPN];
/// How much memory the daemon may use in all. It starts out at about 40 MB.
const LIMIT_MB: u64 = 512;
/// Every protocol a daemon has.
const ALL: [&[u8]; 11] = [
    membership::ALPN,
    enroll::ALPN,
    exchange::ALPN,
    membership::SYNC_ALPN,
    echo::ALPN,
    reach::ALPN,
    starmole_proto_shell::ALPN,
    starmole_proto_shell::exec::ALPN,
    starmole_proto_fwd::ALPN,
    starmole_proto_tun::ALPN,
    services::ALPN,
];
/// The secret key of a machine the daemon knows.
const MEMBER: [u8; 32] = [7; 32];
/// Connections to each protocol in one attack, more than the daemon keeps.
const CONNECTIONS: usize = 200;

/// Not a test of its own: the daemon [`Server::start`] runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_process() {
    if std::env::var_os("STARMOLE_TEST_DAEMON").is_none() {
        return;
    }
    let net = Net::new();
    let member = SecretKey::from_bytes(&MEMBER).public();
    let caps = std::env::var("STARMOLE_TEST_CAPS").unwrap();
    let node = spawn(Setup {
        config: format!(
            "[network]\nid = \"{}\"\n\
             [[peer]]\nname = \"vega\"\nnode = \"{member}\"\ncaps = {caps}\n",
            net.id
        ),
        cert: Some(&|k| net.sign(k, &[])),
        issuer_cert: Some(&|k| any_issuer(&net.key, k)),
        ..Setup::default()
    })
    .await;
    let addr = loopback_addr(node.daemon.endpoint());
    let Some(TransportAddr::Ip(ip)) = addr.addrs.first() else {
        panic!("no address")
    };
    println!("\nADDR {} {ip}", addr.id);
    std::future::pending::<()>().await;
}

struct Server {
    child: Child,
    addr: EndpointAddr,
}

impl Server {
    /// `caps` is what the member may do there.
    fn start(caps: &str) -> Self {
        let run = format!(
            "ulimit -c 0; ulimit -d {}; exec \"$0\" daemon_process --exact --nocapture",
            LIMIT_MB * 1024
        );
        let mut child = Command::new("sh")
            .args(["-c", &run])
            .arg(std::env::current_exe().unwrap())
            .env("STARMOLE_TEST_DAEMON", "1")
            .env("STARMOLE_TEST_CAPS", caps)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let addr = lines
            .find_map(|line| Some(line.unwrap().strip_prefix("ADDR ")?.to_owned()))
            .expect("the daemon says where it is");
        std::thread::spawn(move || lines.for_each(drop));
        let (id, ip) = addr.split_once(' ').unwrap();
        let ip = TransportAddr::Ip(ip.parse().unwrap());
        Self {
            child,
            addr: EndpointAddr::from_parts(id.parse().unwrap(), [ip]),
        }
    }

    /// Memory in use, or `None` when the daemon is gone.
    fn mb(&self) -> Option<u64> {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).ok()?;
        let kb = status.lines().find_map(|l| l.strip_prefix("VmRSS:"))?;
        Some(kb.trim().strip_suffix(" kB")?.parse::<u64>().ok()? / 1024)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Debug, Clone, Copy)]
enum Attack {
    /// Streams of a kind no protocol reads.
    OneWay,
    /// Messages of `.0` bytes that never finish.
    Messages(u32),
    Datagrams,
    /// Datagrams with nothing in them, which a limit in bytes doesn't count.
    EmptyDatagrams,
}

/// Keeps what an attack sent from being taken back.
type Held = (Connection, Vec<(SendStream, Option<RecvStream>)>);

async fn attack(ep: Endpoint, addr: EndpointAddr, alpn: &[u8], attack: Attack) -> Option<Held> {
    const QUIET: Duration = Duration::from_millis(300);
    let limit = Duration::from_secs(10);
    let conn = tokio::time::timeout(limit, ep.connect(addr, alpn))
        .await
        .ok()?
        .ok()?;
    let mut streams = Vec::new();
    if let Attack::Datagrams = attack {
        let size = conn.max_datagram_size()?;
        for _ in 0..2 << 20 >> 10 {
            conn.send_datagram_wait(vec![0; size].into()).await.ok()?;
        }
        return Some((conn, streams));
    }
    if let Attack::EmptyDatagrams = attack {
        for _ in 0..100_000 {
            conn.send_datagram_wait(vec![].into()).await.ok()?;
        }
        return Some((conn, streams));
    }
    let chunk = vec![0; 64 * 1024];
    while streams.len() < 100 {
        let opened = tokio::time::timeout(QUIET, async {
            match attack {
                Attack::OneWay => conn.open_uni().await.map(|send| (send, None)),
                _ => conn.open_bi().await.map(|(send, recv)| (send, Some(recv))),
            }
        });
        let Ok(Ok((mut send, recv))) = opened.await else {
            break;
        };
        let write = async {
            if let Attack::Messages(size) = attack {
                send.write_all(&size.to_be_bytes()).await?;
                send.write_all(&chunk[..(size as usize - 1).min(chunk.len())])
                    .await?;
            }
            loop {
                match attack {
                    Attack::Messages(size) if size as usize <= chunk.len() => break Ok(()),
                    _ => send.write_all(&chunk).await?,
                }
            }
        };
        let _: Result<Result<(), iroh::endpoint::WriteError>, _> =
            tokio::time::timeout(QUIET, write).await;
        streams.push((send, recv));
    }
    Some((conn, streams))
}

#[tokio::test(flavor = "multi_thread")]
async fn strangers_cant_run_a_daemon_out_of_memory() {
    for kind in [
        Attack::OneWay,
        Attack::Messages(64 << 10),
        Attack::Messages(1 << 20),
        Attack::Datagrams,
        Attack::EmptyDatagrams,
    ] {
        // On every protocol at once, without a break.
        let server = Server::start("[]");
        let start = server.mb().unwrap();
        let mut attacks = tokio::task::JoinSet::new();
        let mut stranger = bind().await;
        for n in 0..CONNECTIONS * OPEN.len() {
            if n % 100 == 0 {
                stranger = bind().await;
            }
            attacks.spawn(attack(
                stranger.clone(),
                server.addr.clone(),
                OPEN[n % OPEN.len()],
                kind,
            ));
        }
        let mut held = Vec::new();
        let mut most = start;
        while let Some(done) = attacks.join_next().await {
            held.extend(done.unwrap());
            most = most.max(server.mb().expect("the daemon ran out of memory"));
        }
        let newcomer = bind().await;
        let honest = newcomer.connect(server.addr.clone(), OPEN[0]);
        let honest = tokio::time::timeout(Duration::from_secs(10), honest).await;
        assert!(
            matches!(honest, Ok(Ok(_))),
            "{kind:?}: others can't connect"
        );
        let after = server.mb().expect("the daemon ran out of memory");
        println!("{kind:?}: {start} MB at first, {most} at most, {after} after");
        assert!(most < 300, "{kind:?}: {most} MB");
    }
}

/// Packets received together share a buffer, and one unread byte keeps all of it. So single
/// bytes between junk packets cost the daemon about as much as all the junk, if it lets them
/// wait.
#[tokio::test(flavor = "multi_thread")]
async fn single_bytes_dont_keep_whole_buffers() {
    const QUIET: Duration = Duration::from_millis(300);
    let server = Server::start("[]");
    let junk = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let Some(TransportAddr::Ip(ip)) = server.addr.addrs.first() else {
        panic!("no address")
    };
    junk.connect(ip).unwrap();
    for alpn in OPEN {
        let stranger = bind().await;
        let conn = stranger.connect(server.addr.clone(), alpn).await.unwrap();
        let start = server.mb().unwrap();
        let mut streams = Vec::new();
        while streams.len() < 8
            && let Ok(Ok(send)) = tokio::time::timeout(QUIET, conn.open_uni()).await
        {
            streams.push(send);
        }
        let mut replies = Vec::new();
        while streams.len() < 16
            && let Ok(Ok((send, recv))) = tokio::time::timeout(QUIET, conn.open_bi()).await
        {
            streams.push(send);
            replies.push(recv);
        }
        for send in &mut streams {
            // The start of a message of 50 KB, so its reader waits for more.
            send.write_all(&50_000u32.to_be_bytes()).await.unwrap();
        }
        for n in 0..1_500 {
            let next = n % streams.len();
            let _ = streams[next].write_all(&[0]).await;
            tokio::task::yield_now().await;
            for _ in 0..50 {
                let _ = junk.send(&[0x40; 1200]);
            }
            tokio::time::sleep(Duration::from_micros(100)).await;
        }
        let grew = server.mb().unwrap().saturating_sub(start);
        let what = String::from_utf8_lossy(alpn);
        println!("{what}: {} streams, {grew} MB more", streams.len());
        assert!(grew < 30, "{what}: {grew} MB for 1,500 bytes");
    }
}

/// With every right there is and with none, on every protocol.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_cant_run_a_daemon_out_of_memory() {
    const EVERYTHING: &str = "[\"shell\", \"exec\", \"forward\", \"tun\", \"service:*\"]";
    for caps in ["[]", EVERYTHING] {
        for kind in [
            Attack::OneWay,
            Attack::Messages(64 << 10),
            Attack::Messages(1 << 20),
            Attack::Datagrams,
            Attack::EmptyDatagrams,
        ] {
            let server = Server::start(caps);
            let start = server.mb().unwrap();
            let mut attacks = tokio::task::JoinSet::new();
            let member = bind_with(SecretKey::from_bytes(&MEMBER)).await;
            for n in 0..10 * ALL.len() {
                let alpn = ALL[n % ALL.len()];
                attacks.spawn(attack(member.clone(), server.addr.clone(), alpn, kind));
            }
            let held: Vec<_> = attacks.join_all().await;
            let now = server.mb();
            println!("{caps} {kind:?}: {start} MB, then {now:?}");
            assert!(now.is_some(), "{caps} {kind:?}: the daemon is gone");
            drop(held);
        }
    }
}
