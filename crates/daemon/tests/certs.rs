//! Membership by certificate: daemons with no `[[peer]]` entries admit each other by
//! certificates signed with the network key, and grant caps by `[[allow]]` rules.

mod common;

use common::{
    Net, Node, Setup, eventually_exec, exec_on, introduce, reload, spawn, start, why_refused,
};
use starmole::ipc::{Request, Response};
use starmole_core::reach;
use starmole_core::testing::{bind, loopback_addr};
use starmole_proto_shell::channels::ClientForwards;
use starmole_proto_shell::exec::{self, ExecRequest};

const SERVER_ALLOWS_LAPTOPS: &str = "[[allow]]\nfrom = [\"tag:laptop\"]\ncaps = [\"exec\"]\n";

#[tokio::test]
async fn certified_peer_with_matching_tag_gets_exec() {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let laptop = start(&net, Some(&|k| net.sign(k, &["laptop"])), "").await;
    introduce(&laptop, &server);
    assert_eq!(exec_on(&laptop, &server.id()).await.unwrap(), b"hi\n");
}

#[tokio::test]
async fn certified_peer_without_matching_tag_is_denied() {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let printer = start(&net, Some(&|k| net.sign(k, &["printer"])), "").await;
    introduce(&printer, &server);
    let err = exec_on(&printer, &server.id()).await.unwrap_err();
    assert!(format!("{err:#}").contains("denied"), "{err:#}");
}

#[tokio::test]
async fn peer_without_cert_is_rejected() {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let stranger = start(&net, None, "").await;
    introduce(&stranger, &server);
    assert!(exec_on(&stranger, &server.id()).await.is_err());
    let why = why_refused(&stranger, &server.id()).await;
    assert!(why.contains("no valid certificate"), "{why}");
}

#[tokio::test]
async fn cert_from_another_network_is_rejected() {
    let (net, other) = (Net::new(), Net::new());
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    // Configured for `net` but holding a cert from `other`, so it is ignored at start.
    let intruder = start(&net, Some(&|k| other.sign(k, &["laptop"])), "").await;
    introduce(&intruder, &server);
    assert!(exec_on(&intruder, &server.id()).await.is_err());
}

#[tokio::test]
async fn a_machine_in_another_network_is_told_so() {
    let (net, other) = (Net::new(), Net::new());
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let intruder = start(&other, Some(&|k| other.sign(k, &["laptop"])), "").await;
    introduce(&intruder, &server);
    introduce(&server, &intruder);
    assert!(exec_on(&intruder, &server.id()).await.is_err());
    let why = why_refused(&intruder, &server.id()).await;
    assert!(why.contains("another network"), "{why}");
}

#[tokio::test]
async fn a_machine_that_was_let_in_is_not_told_it_was_turned_away() {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let laptop = start(&net, Some(&|k| net.sign(k, &["laptop"])), "").await;
    introduce(&laptop, &server);
    exec_on(&laptop, &server.id()).await.unwrap();
    let request = Request::WhyRefused { peer: server.id() };
    assert_eq!(laptop.request(&request).await.unwrap(), Response::Done);
}

#[tokio::test]
async fn a_peer_that_dials_without_presenting_learns_nothing() {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let laptop = start(&net, Some(&|k| net.sign(k, &["laptop"])), "").await;
    // The server could reach the laptop, if it were to ask for its cert.
    introduce(&server, &laptop);

    // Straight from the laptop's endpoint, skipping the exchange its daemon does first.
    let server_addr = loopback_addr(server.daemon.endpoint());
    let conn = laptop
        .daemon
        .endpoint()
        .connect(server_addr, exec::ALPN)
        .await
        .unwrap();
    let (send, recv) = conn.open_bi().await.unwrap();
    let request = ExecRequest {
        command: vec!["echo hi".into()],
        env: vec![],
        forwards: vec![],
        user: None,
    };
    let refused = exec::run(
        recv,
        send,
        &request,
        &ClientForwards::none(),
        &b""[..],
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .await;
    assert!(refused.is_err());
    let server_id = server.daemon.endpoint().id();
    assert!(peers(&laptop).await.iter().all(|p| p.node != server_id));

    // Through its daemon, the laptop presents its certificate first and gets in.
    introduce(&laptop, &server);
    assert_eq!(exec_on(&laptop, &server.id()).await.unwrap(), b"hi\n");
    assert!(peers(&laptop).await.iter().any(|p| p.node == server_id));
}

#[tokio::test]
async fn reload_installs_a_new_cert() {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let laptop = start(&net, None, "").await;
    introduce(&laptop, &server);
    assert!(exec_on(&laptop, &server.id()).await.is_err());

    let chain = net.sign(&laptop.key, &["laptop"]);
    std::fs::write(laptop.path().join("cert"), chain.to_text()).unwrap();
    let response = laptop.request(&Request::Reload).await.unwrap();
    assert_eq!(response, Response::Reloaded);
    assert_eq!(exec_on(&laptop, &server.id()).await.unwrap(), b"hi\n");
}

const ADMINS_GET_EXEC: &str = "[[allow]]\nfrom = [\"tag:admin\"]\ncaps = [\"exec\"]\n";

#[tokio::test]
async fn members_with_nothing_saved_learn_each_other_from_the_issuer() {
    let net = Net::new();
    let issuer = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "home", &["admin"], 3_600)),
        network_key: Some(&net.key),
        ..Setup::default()
    })
    .await;
    let mac = start(
        &net,
        Some(&|k| net.sign_named(k, "mac", &["admin"], 3_600)),
        ADMINS_GET_EXEC,
    )
    .await;
    let ws = start(
        &net,
        Some(&|k| net.sign_named(k, "ws", &["admin"], 3_600)),
        "",
    )
    .await;
    introduce(&mac, &issuer);
    introduce(&ws, &issuer);
    introduce(&issuer, &mac);
    introduce(&ws, &mac);
    assert!(
        exec_on(&ws, "mac").await.is_err(),
        "ws shouldn't know mac yet"
    );

    // Told who their issuer is, each syncs with it: the issuer learns mac, then ws
    // learns mac from the issuer.
    let with_issuer = |extra: &str| {
        format!(
            "[network]\nid = \"{}\"\nissuer = \"{}\"\n{extra}",
            net.id,
            issuer.id()
        )
    };
    reload(&mac, &with_issuer(ADMINS_GET_EXEC)).await;
    eventually_exec(&issuer, "mac").await;
    reload(&ws, &with_issuer("")).await;
    eventually_exec(&ws, "mac").await;
}

async fn peers(node: &Node) -> Vec<starmole::ipc::PeerStatus> {
    match node.request(&Request::Status).await.unwrap() {
        Response::Status(status) => status.peers,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn status_lists_known_members_and_when_they_were_last_connected() {
    let net = Net::new();
    let issuer = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "home", &["admin"], 3_600)),
        network_key: Some(&net.key),
        ..Setup::default()
    })
    .await;
    let mac = start(
        &net,
        Some(&|k| net.sign_named(k, "mac", &["admin"], 3_600)),
        ADMINS_GET_EXEC,
    )
    .await;
    let ws = start(
        &net,
        Some(&|k| net.sign_named(k, "ws", &["admin"], 3_600)),
        "",
    )
    .await;
    introduce(&mac, &issuer);
    introduce(&ws, &issuer);
    introduce(&issuer, &mac);
    introduce(&ws, &mac);
    let with_issuer = |extra: &str| {
        format!(
            "[network]\nid = \"{}\"\nissuer = \"{}\"\n{extra}",
            net.id,
            issuer.id()
        )
    };
    reload(&mac, &with_issuer(ADMINS_GET_EXEC)).await;
    eventually_exec(&issuer, "mac").await;
    reload(&ws, &with_issuer("")).await;
    eventually_exec(&ws, "mac").await;

    // ws lists home, which it only synced with, and mac, which it just used.
    let listed = peers(&ws).await;
    let find = |list: &[starmole::ipc::PeerStatus], name: &str| {
        list.iter()
            .find(|p| p.name.as_deref() == Some(name))
            .cloned()
            .unwrap_or_else(|| panic!("{name} not in {list:?}"))
    };
    find(&listed, "home");
    assert!(find(&listed, "mac").last_seen.is_some());

    // Once mac goes away, ws still lists it, with when it was last connected.
    mac.daemon.shutdown().await.unwrap();
    for _ in 0..50 {
        if find(&peers(&ws).await, "mac").path.is_none() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let gone = find(&peers(&ws).await, "mac");
    assert!(gone.path.is_none() && gone.last_seen.is_some(), "{gone:?}");
}

#[tokio::test]
async fn members_tell_each_other_what_their_network_is_like() {
    let net = Net::new();
    let server = start(&net, Some(&|k| net.sign(k, &["server"])), "").await;
    let laptop = start(&net, Some(&|k| net.sign(k, &["laptop"])), "").await;
    introduce(&laptop, &server);
    let request = Request::WhyRelayed { peer: server.id() };
    let first = laptop.request(&request).await.unwrap();
    // Two at once share the first one's connection.
    let (second, third) = tokio::join!(laptop.request(&request), laptop.request(&request));
    for response in [first, second.unwrap(), third.unwrap()] {
        let Response::WhyRelayed(why) = response else {
            panic!("expected reasons");
        };
        assert_eq!(why.len(), 1, "{why:?}");
        assert!(why[0].contains("nothing found"), "{why:?}");
    }
}

#[tokio::test]
async fn strangers_are_not_told_what_the_network_is_like() {
    let net = Net::new();
    let server = start(&net, Some(&|k| net.sign(k, &["server"])), "").await;
    let stranger = bind().await;
    let addr = loopback_addr(server.daemon.endpoint());
    let conn = stranger.connect(addr, reach::ALPN).await.unwrap();
    assert!(reach::ask(&conn).await.is_err());
    stranger.close().await;
}
