//! What a peer that isn't a member can make a daemon hold on to. It has the daemon's address
//! and node id and nothing else.

mod common;

use std::time::Duration;

use common::*;
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr};
use starmole_core::testing::{bind, loopback_addr};
use starmole_core::{enroll, exchange, membership};

/// The protocols that take anyone.
const OPEN: [&[u8]; 3] = [membership::ALPN, enroll::ALPN, exchange::ALPN];
/// How long a write waits before the daemon counts as taking no more.
const QUIET: Duration = Duration::from_millis(500);
/// More than the daemon keeps from strangers on one protocol.
const FLOOD: usize = 140;

async fn daemon() -> (Net, Node, EndpointAddr) {
    let net = Net::new();
    let node = start(&net, Some(&|k| net.sign(k, &[])), "").await;
    let addr = loopback_addr(node.daemon.endpoint());
    (net, node, addr)
}

/// Opens as many streams as `conn` allows, up to 100, and writes to each until it blocks.
/// Returns how many opened and how many bytes they took.
async fn fill(conn: &Connection, one_way: bool) -> (usize, usize) {
    let mut filling = Vec::new();
    for _ in 0..100 {
        let opened = tokio::time::timeout(QUIET, async {
            if one_way {
                conn.open_uni().await.map(|send| (send, None))
            } else {
                conn.open_bi().await.map(|(send, recv)| (send, Some(recv)))
            }
        });
        let Ok(Ok((mut send, recv))) = opened.await else {
            break;
        };
        filling.push(tokio::spawn(async move {
            // Announces the largest message there is and never finishes it.
            let mut sent = 0;
            let mut chunk = vec![0; 16 * 1024];
            chunk[..4].copy_from_slice(&(1u32 << 20).to_be_bytes());
            while let Ok(Ok(n)) = tokio::time::timeout(QUIET, send.write(&chunk)).await {
                sent += n;
            }
            (send, recv, sent)
        }));
    }
    let mut streams = Vec::new();
    for stream in filling {
        streams.push(stream.await.unwrap());
    }
    (streams.len(), streams.iter().map(|(.., sent)| sent).sum())
}

async fn closed_within(conn: &Connection, limit: Duration) -> bool {
    tokio::time::timeout(limit, conn.closed()).await.is_ok()
}

#[tokio::test]
async fn one_connection_cant_hold_much() {
    let (_net, _node, addr) = daemon().await;
    let stranger = bind().await;
    for alpn in OPEN {
        for one_way in [true, false] {
            let conn = stranger.connect(addr.clone(), alpn).await.unwrap();
            let (streams, taken) = fill(&conn, one_way).await;
            let what = String::from_utf8_lossy(alpn);
            assert!(
                streams <= 8 && taken <= 2 << 20,
                "{what}, one way {one_way}: {streams} streams took {taken} bytes"
            );
        }
    }
}

/// A flood of connections that all stay open: the oldest go, and a new machine still gets in.
#[tokio::test]
async fn many_connections_dont_pile_up_or_lock_others_out() {
    let (net, node, addr) = daemon().await;
    let stranger = bind().await;
    for alpn in OPEN {
        let mut held = Vec::new();
        for _ in 0..FLOOD {
            held.push(stranger.connect(addr.clone(), alpn).await.unwrap());
        }
        assert!(
            closed_within(&held[0], Duration::from_secs(2)).await,
            "{} keeps every connection",
            String::from_utf8_lossy(alpn)
        );
        let newest = held.last().unwrap();
        assert!(newest.close_reason().is_none());

        let joining = start(&net, Some(&|k| net.sign(k, &[])), "").await;
        introduce(&joining, &node);
        let ping = starmole::ipc::Request::Ping {
            peer: node.id(),
            seq: 1,
        };
        assert!(matches!(
            joining.request(&ping).await.unwrap(),
            starmole::ipc::Response::Pong { .. }
        ));
    }
}

#[tokio::test]
async fn a_stranger_that_says_nothing_is_let_go() {
    let (_net, _node, addr) = daemon().await;
    let stranger = bind().await;
    let mut waiting = tokio::task::JoinSet::new();
    for alpn in OPEN {
        for half_a_message in [false, true] {
            let conn = stranger.connect(addr.clone(), alpn).await.unwrap();
            waiting.spawn(async move {
                let mut stream = None;
                if half_a_message {
                    let (mut send, recv) = conn.open_bi().await.unwrap();
                    send.write_all(&[0, 0, 1, 0, 0]).await.unwrap();
                    stream = Some((send, recv));
                }
                let closed = closed_within(&conn, Duration::from_secs(25)).await;
                drop(stream);
                let what = String::from_utf8_lossy(alpn);
                assert!(closed, "{what}, half a message {half_a_message}: kept");
            });
        }
    }
    waiting.join_all().await;
}

/// Room for many streams goes to a member that may do something with it. One that may do
/// nothing gets about what a stranger does.
#[tokio::test]
async fn members_get_room_for_what_they_may_do() {
    let (allowed, taken) = room_for("[\"exec\"]").await;
    assert!(
        allowed == 100 && taken > 20 << 20,
        "{allowed} streams took {taken} bytes"
    );
    let (refused, taken) = room_for("[]").await;
    assert!(
        refused <= 8 && taken < 1 << 20,
        "{refused} streams took {taken} bytes"
    );
}

/// The streams and bytes a member with `caps` can leave with a daemon that doesn't read them.
async fn room_for(caps: &str) -> (usize, usize) {
    let net = Net::new();
    let key = iroh::SecretKey::generate();
    let peer = format!(
        "[[peer]]\nname = \"vega\"\nnode = \"{}\"\ncaps = {caps}\n",
        key.public()
    );
    let node = start(&net, Some(&|k| net.sign(k, &[])), &peer).await;
    let member: Endpoint = starmole_core::testing::bind_with(key).await;
    let conn = member
        .connect(
            loopback_addr(node.daemon.endpoint()),
            starmole_proto_shell::exec::ALPN,
        )
        .await
        .unwrap();
    fill(&conn, true).await
}

#[tokio::test]
async fn a_member_gets_a_limited_number_of_connections() {
    let net = Net::new();
    let key = iroh::SecretKey::generate();
    let peer = format!(
        "[[peer]]\nname = \"vega\"\nnode = \"{}\"\ncaps = []\n",
        key.public()
    );
    let node = start(&net, Some(&|k| net.sign(k, &[])), &peer).await;
    let member: Endpoint = starmole_core::testing::bind_with(key).await;
    let mut open = Vec::new();
    for _ in 0..=starmole_core::limits::MEMBER_CONNECTIONS {
        let addr = loopback_addr(node.daemon.endpoint());
        let conn = member.connect(addr, starmole_core::echo::ALPN).await;
        open.push(conn.unwrap());
    }
    let last = open.pop().unwrap();
    assert!(closed_within(&last, Duration::from_secs(5)).await);
    assert!(open.iter().all(|conn| conn.close_reason().is_none()));
    // A place that's given back can be used again.
    open.pop().unwrap().close(0u32.into(), b"done");
    tokio::time::sleep(QUIET).await;
    let addr = loopback_addr(node.daemon.endpoint());
    let again = member.connect(addr, starmole_core::echo::ALPN).await;
    assert!(!closed_within(&again.unwrap(), QUIET).await);
}
