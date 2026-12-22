//! What others can make a daemon use, measured from outside: it runs in a process of its
//! own, with a limit on its memory that ends it when passed.
#![cfg(target_os = "linux")]

mod common;

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, SecretKey, TransportAddr};
use starmole::services;
use starmole_core::cert::{Member, RevocationList};
use starmole_core::framing::{read_frame, write_frame};
use starmole_core::identity::Credential;
use starmole_core::network_policy::NetworkPolicy;
use starmole_core::testing::{bind, bind_with, loopback_addr};
use starmole_core::{echo, enroll, exchange, membership, reach};
use starmole_proto_fwd::ForwardRequest;
use starmole_proto_shell::channels::{ChannelMsg, Forward};
use starmole_proto_shell::exec::{self, ExecClientFrame, ExecRequest};
use starmole_proto_shell::{ClientFrame, ShellReply, ShellRequest};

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
    exec::ALPN,
    starmole_proto_fwd::ALPN,
    starmole_proto_tun::ALPN,
    services::ALPN,
];
/// The secret key of a machine the daemon knows.
const MEMBER: [u8; 32] = [7; 32];
/// The daemon's network key.
const NETWORK: [u8; 32] = [8; 32];
const EVERYTHING: &str = "[\"shell\", \"exec\", \"forward\", \"tun\", \"service:*\"]";
/// Connections to each protocol in one attack, more than the daemon keeps.
const CONNECTIONS: usize = 200;

/// Not a test of its own: the daemon [`Server::start`] runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_process() {
    if std::env::var_os("STARMOLE_TEST_DAEMON").is_none() {
        return;
    }
    let net = Net::of(SecretKey::from_bytes(&NETWORK));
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
    /// Where it panicked. Tokio keeps a daemon going when one of its tasks does.
    panics: Arc<Mutex<Vec<String>>>,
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
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let addr = lines
            .find_map(|line| Some(line.unwrap().strip_prefix("ADDR ")?.to_owned()))
            .expect("the daemon says where it is");
        std::thread::spawn(move || lines.for_each(drop));
        let panics = Arc::new(Mutex::new(Vec::new()));
        let errors = BufReader::new(child.stderr.take().unwrap()).lines();
        let seen = panics.clone();
        std::thread::spawn(move || {
            for line in errors.map_while(Result::ok) {
                if line.contains("panicked at") {
                    seen.lock().unwrap().push(line);
                }
            }
        });
        let (id, ip) = addr.split_once(' ').unwrap();
        let ip = TransportAddr::Ip(ip.parse().unwrap());
        Self {
            panics,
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

/// Commands that never read what they're sent, by a member that may run them.
#[tokio::test(flavor = "multi_thread")]
async fn input_nobody_reads_cant_run_a_daemon_out_of_memory() {
    let server = Server::start("[\"exec\"]");
    let start = server.mb().unwrap();
    let member = bind_with(SecretKey::from_bytes(&MEMBER)).await;
    let conn = member
        .connect(server.addr.clone(), exec::ALPN)
        .await
        .unwrap();
    // Close to the largest frame the daemon takes.
    let input = ExecClientFrame::Stdin(vec![1; 100 * 1024]);
    let mut commands = tokio::task::JoinSet::new();
    for _ in 0..32 {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let input = input.clone();
        commands.spawn(async move {
            let request = ExecRequest::new(vec!["sleep 60".into()], &[], None);
            write_frame(&mut send, &request).await.unwrap();
            let reply: ShellReply = read_frame(&mut recv).await.unwrap().unwrap();
            assert_eq!(reply, ShellReply::Ok);
            let mut sent = 0;
            while let Ok(written) =
                tokio::time::timeout(Duration::from_secs(1), write_frame(&mut send, &input)).await
            {
                written.unwrap();
                sent += 100;
            }
            (send, recv, sent)
        });
    }
    let held = commands.join_all().await;
    let sent: usize = held.iter().map(|(.., sent)| sent).sum();
    let now = server.mb().expect("the daemon ran out of memory");
    println!("{start} MB, then {now} after {} MB of input", sent / 1024);
    assert!(now < 300, "{now} MB");
}

/// xorshift
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % n
    }

    /// `message` with a few things wrong with it.
    fn spoil(&mut self, message: &mut Vec<u8>) {
        for _ in 0..self.below(4) {
            let at = self.below(message.len() + 1);
            match self.below(6) {
                0 => message.truncate(at),
                1 => message.insert(at, self.below(256) as u8),
                2 => {
                    let some = vec![self.below(256) as u8; self.below(300)];
                    message.splice(at..at, some);
                }
                // A length or number far too big.
                3 => drop(message.splice(at..at, [0xff, 0xff, 0xff, 0xff, 0x0f])),
                _ if at < message.len() => message[at] ^= 1 << self.below(8),
                _ => {}
            }
        }
    }
}

/// What a client says on each protocol, as the frames it sends.
fn conversations(
    net: &Net,
    me: &SecretKey,
    rng: &mut Random,
) -> Vec<(&'static [u8], Vec<Vec<u8>>)> {
    fn sent(message: &impl serde::Serialize) -> Vec<u8> {
        postcard::to_stdvec(message).unwrap()
    }
    // Certificates the network really signed, for whatever claims.
    let mut text = |max: usize| "a-*é\0 ".repeat(rng.below(max));
    let member = Member {
        name: text(20),
        tags: vec![text(3); 3],
        user: Some(text(3)),
        groups: vec![text(2); 20],
        ipv4: Some([0, 0, 0, 0].into()),
        routes: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
    };
    let ttl = [1, 3_600, u64::MAX][rng.below(3)];
    let signed = net.sign_member(me, member.clone(), ttl);
    let other = net.sign_member(&SecretKey::generate(), member, ttl);
    let good = net.sign(me, &[]);
    let credentials = [signed.clone(), other, good.clone()].map(Credential::Chain);
    let nothing: (Option<RevocationList>, Option<NetworkPolicy>) = (None, None);
    let end = sent(&Vec::<Credential>::new());
    let run = ExecRequest::new(vec!["cat >/dev/null".into()], &[Forward::Agent], None);
    let shell = ShellRequest {
        term: "xterm".into(),
        cols: 80,
        rows: 24,
        env: vec![("LANG".into(), "C".into())],
        command: Some(vec!["cat >/dev/null".into()]),
        forwards: vec![Forward::Agent],
        user: None,
    };
    let channel = |id| ChannelMsg::Data {
        id,
        data: vec![1; 9],
    };
    vec![
        (
            membership::ALPN,
            vec![sent(&(net.id, &credentials[rng.below(3)]))],
        ),
        (
            membership::SYNC_ALPN,
            vec![
                sent(&(net.id, [1u8; 32])),
                sent(&nothing),
                sent(&vec![[2u8; 16]; 5]),
                end.clone(),
                sent(&credentials[..2].to_vec()),
                end,
            ],
        ),
        (
            enroll::ALPN,
            vec![sent(&(0u8, net.id, [3u8; 32], Some("vega")))],
        ),
        (enroll::ALPN, vec![sent(&(1u8, net.id, &signed))]),
        (enroll::ALPN, vec![sent(&(1u8, net.id, &good))]),
        (
            exchange::ALPN,
            vec![
                sent(&exchange::Hello::new(net.id, "ssh".into(), "proof".into())),
                sent(&exchange::Answer("yes".into())),
            ],
        ),
        (echo::ALPN, vec![vec![0; 8]]),
        (reach::ALPN, vec![vec![0; 8]]),
        (services::ALPN, vec![sent(&(0u8, "web")), vec![1; 50]]),
        (services::ALPN, vec![vec![1]]),
        (
            starmole_proto_fwd::ALPN,
            vec![
                sent(&ForwardRequest {
                    host: "127.0.0.1".into(),
                    port: 1,
                }),
                vec![1; 50],
            ],
        ),
        (
            exec::ALPN,
            vec![
                sent(&run),
                sent(&ExecClientFrame::Stdin(vec![1; 50])),
                sent(&ExecClientFrame::Channel(channel(0))),
                sent(&ExecClientFrame::StdinEof),
            ],
        ),
        (
            starmole_proto_shell::ALPN,
            vec![
                sent(&shell),
                sent(&ClientFrame::Data(vec![1; 50])),
                sent(&ClientFrame::Resize {
                    cols: 0,
                    rows: u16::MAX,
                }),
                sent(&ClientFrame::Channel(channel(u32::MAX))),
                sent(&ClientFrame::Eof),
            ],
        ),
        (
            starmole_proto_tun::ALPN,
            vec![sent(&vec!["10.0.0.0/8".to_owned()])],
        ),
    ]
}

/// Says something almost right on one of the protocols.
async fn almost_right(
    ep: &Endpoint,
    addr: &EndpointAddr,
    me: &SecretKey,
    caps: &str,
    rng: &mut Random,
) {
    let net = Net::of(SecretKey::from_bytes(&NETWORK));
    let mut all = conversations(&net, me, rng);
    let (alpn, mut frames) = all.swap_remove(rng.below(all.len()));
    // Where commands do run, only the one that's meant to.
    let runs = caps != "[]" && (alpn == exec::ALPN || alpn == starmole_proto_shell::ALPN);
    for frame in frames.iter_mut().skip(runs.into()) {
        rng.spoil(frame);
    }
    if frames.len() > 2 && rng.below(4) == 0 {
        let (a, b) = (
            1 + rng.below(frames.len() - 1),
            1 + rng.below(frames.len() - 1),
        );
        frames.swap(a, b);
    }
    let wait = Duration::from_secs(5);
    let Ok(Ok(conn)) = tokio::time::timeout(wait, ep.connect(addr.clone(), alpn)).await else {
        return;
    };
    let _ = conn.send_datagram(vec![rng.below(3) as u8; rng.below(20)].into());
    let talk = async {
        let (mut send, mut recv) = conn.open_bi().await?;
        for frame in &frames {
            let len = match rng.below(50) {
                0 if !runs => rng.below(1 << 32),
                _ => frame.len(),
            };
            send.write_all(&(len as u32).to_be_bytes()).await?;
            send.write_all(frame).await?;
        }
        match rng.below(3) {
            0 => send.reset(1u32.into())?,
            1 => send.finish()?,
            _ => {}
        }
        recv.read_to_end(1 << 20).await?;
        anyhow::Ok(())
    };
    let _ = tokio::time::timeout(Duration::from_millis(300), talk).await;
    conn.close(0u32.into(), b"");
}

/// Messages that are almost right, on every protocol, from members and strangers. For as many
/// seconds as `STARMOLE_FUZZ_SECS` says.
#[tokio::test(flavor = "multi_thread")]
async fn messages_that_are_almost_right_dont_hurt_a_daemon() {
    let secs = std::env::var("STARMOLE_FUZZ_SECS").map_or(5, |secs| secs.parse().unwrap());
    let seed = random_seed();
    println!("seed {seed}");
    for (caps, key) in [
        ("[]", MEMBER),
        (EVERYTHING, MEMBER),
        ("[]", SecretKey::generate().to_bytes()),
    ] {
        let server = Server::start(caps);
        let key = SecretKey::from_bytes(&key);
        let ep = bind_with(key.clone()).await;
        let until = tokio::time::Instant::now() + Duration::from_secs(secs);
        let mut talking = tokio::task::JoinSet::new();
        for n in 0..24 {
            let (ep, addr, key) = (ep.clone(), server.addr.clone(), key.clone());
            talking.spawn(async move {
                let mut rng = Random(seed.wrapping_add(n) | 1);
                let mut said = 0;
                while tokio::time::Instant::now() < until {
                    almost_right(&ep, &addr, &key, caps, &mut rng).await;
                    said += 1;
                }
                said
            });
        }
        let said: usize = talking.join_all().await.into_iter().sum();
        let mb = server.mb().expect("the daemon is gone");
        println!("{caps}: {said} conversations, {mb} MB");
        assert_eq!(*server.panics.lock().unwrap(), Vec::<String>::new());
        assert!(mb < 300, "{mb} MB");
        let newcomer = bind().await;
        let honest = newcomer.connect(server.addr.clone(), OPEN[0]);
        let honest = tokio::time::timeout(Duration::from_secs(10), honest).await;
        assert!(matches!(honest, Ok(Ok(_))), "others can't connect");
    }
}

fn random_seed() -> u64 {
    let id = SecretKey::generate().to_bytes();
    u64::from_be_bytes(*id.first_chunk().unwrap())
}
