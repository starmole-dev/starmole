//! Revoking with the network key from more than one place.

mod common;

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{
    Net, Node, Setup, admin, eventually_exec, exec_on, introduce, reload, restart, spawn,
};
use starmole::admin::Admin;
use starmole::ipc::{Hello, Request, Response};
use starmole_core::cert::{RevocationBody, RevocationList, Revoked};
use starmole_core::config::ConfigDir;
use starmole_core::framing::{read_frame, write_frame};
use starmole_core::membership::signed_digest;
use starmole_core::network_policy::{NetworkPolicy, SignedRule};
use starmole_core::{EndpointId, SecretKey};
use tokio::net::UnixListener;

fn key() -> EndpointId {
    SecretKey::generate().public()
}

fn rule(from: &str) -> SignedRule {
    SignedRule {
        on: vec!["member".into()],
        from: vec![format!("tag:{from}")],
        caps: vec!["exec".into()],
        users: vec![],
        until: None,
    }
}

async fn holder(net: &Net, name: &str) -> Node {
    spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, name, &[], 3_600)),
        network_key: Some(&net.key),
        ..Setup::default()
    })
    .await
}

async fn list(node: &Node) -> Option<RevocationList> {
    match node.request(&Request::Signed).await.unwrap() {
        Response::Signed { revocations, .. } => revocations,
        other => panic!("{other:?}"),
    }
}

async fn revoked(node: &Node, key: EndpointId) -> bool {
    list(node).await.is_some_and(|list| {
        list.body
            .entries
            .iter()
            .any(|(revoked, _)| *revoked == Revoked::Key(key))
    })
}

async fn warnings(node: &Node) -> Vec<String> {
    match node.request(&Request::Status).await.unwrap() {
        Response::Status(status) => status.warnings,
        other => panic!("{other:?}"),
    }
}

/// Lets two daemons reach each other, and has `a` sync with `b`.
async fn meet(net: &Net, a: &Node, b: &Node) {
    introduce(a, b);
    introduce(b, a);
    let ping = Request::Ping {
        peer: b.id(),
        seq: 1,
    };
    a.request(&ping).await.unwrap();
    // A new issuer is something to sync with now.
    let config = format!("[network]\nid = \"{}\"\nissuer = \"{}\"\n", net.id, b.id());
    reload(a, &config).await;
}

/// Waits until both daemons hold the same list.
async fn agree(a: &Node, b: &Node) {
    for _ in 0..100 {
        if list(a).await == list(b).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "they never agreed: {:?} and {:?}",
        list(a).await,
        list(b).await
    );
}

fn sign(net: &Net, serial: u64, key: EndpointId) -> RevocationList {
    let body = RevocationBody {
        network: net.id,
        serial,
        entries: vec![(Revoked::Key(key), u64::MAX)],
    };
    RevocationList::sign(body, &net.key).unwrap()
}

/// Publishes `list` as signed on top of `on`.
async fn publish(
    node: &Node,
    on: Option<&RevocationList>,
    list: RevocationList,
) -> anyhow::Result<Response> {
    let request = Request::Publish {
        on: Box::new(signed_digest(on, None)),
        revocations: Some(list),
        policy: None,
    };
    node.request(&request).await
}

#[tokio::test]
async fn two_admins_open_at_once_keep_each_others_revocations() {
    let net = Net::new();
    let home = holder(&net, "home").await;
    let (a, b) = (admin(&home).await, admin(&home).await);
    let (lost, stolen) = (key(), key());
    a.revoke(&lost.to_string()).await.unwrap();
    b.revoke(&stolen.to_string()).await.unwrap();
    assert!(revoked(&home, lost).await, "the first is gone");
    assert!(revoked(&home, stolen).await, "the second was never taken");
}

#[tokio::test]
async fn a_list_not_signed_on_the_newest_one_is_refused() {
    let net = Net::new();
    let home = holder(&net, "home").await;
    let (first, second) = (sign(&net, 5, key()), sign(&net, 6, key()));
    publish(&home, None, first.clone()).await.unwrap();
    publish(&home, Some(&first), second.clone()).await.unwrap();
    // Whether its serial is older, the same or newer, taking it would undo the second.
    for serial in [5, 6, 7] {
        let late = publish(&home, Some(&first), sign(&net, serial, key())).await;
        assert!(late.is_err(), "serial {serial}: {late:?}");
        assert_eq!(list(&home).await.as_ref(), Some(&second));
    }
}

/// The network key on two machines that can't reach each other while both revoke.
#[tokio::test]
async fn a_revocation_lost_to_another_machines_list_is_warned_about() {
    let net = Net::new();
    let (home, office) = (holder(&net, "home").await, holder(&net, "office").await);
    let (lost, stolen) = (key(), key());
    admin(&home).await.revoke(&lost.to_string()).await.unwrap();
    // A later second, so office's list is the newer one.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    admin(&office)
        .await
        .revoke(&stolen.to_string())
        .await
        .unwrap();

    meet(&net, &home, &office).await;
    agree(&home, &office).await;
    assert!(
        !revoked(&home, lost).await,
        "setup: home's list was newer after all"
    );
    let lost_id = lost.fmt_short().to_string();
    assert!(
        warnings(&home).await.iter().any(|w| w.contains(&lost_id)),
        "home says nothing about {lost_id}: {:?}",
        warnings(&home).await
    );

    // What the warning says to do.
    admin(&home).await.revoke(&lost.to_string()).await.unwrap();
    agree(&home, &office).await;
    assert!(revoked(&office, lost).await && revoked(&office, stolen).await);
    assert!(!warnings(&home).await.iter().any(|w| w.contains(&lost_id)));
}

/// As above, but in the same second, where neither list is the newer one.
#[tokio::test]
async fn lists_signed_in_the_same_second_settle_on_one() {
    let net = Net::new();
    let (home, office) = (holder(&net, "home").await, holder(&net, "office").await);
    let (one, other) = (key(), key());
    publish(&home, None, sign(&net, 7, one)).await.unwrap();
    publish(&office, None, sign(&net, 7, other)).await.unwrap();
    meet(&net, &home, &office).await;
    agree(&home, &office).await;
}

/// Two copies of the key sign through one daemon, where no lock keeps them apart: what one
/// signs is refused when the other got there first, and it signs again on top.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_revocation_is_signed_again_on_the_newer_list() {
    let net = Net::new();
    let home = holder(&net, "home").await;
    let stick = tempfile::tempdir().unwrap();
    let copy = ConfigDir::new(stick.path());
    starmole_core::keyfile::write_new(&copy.network_key(), &net.key).unwrap();
    let a = admin(&home).await;
    let b = Admin::open(&copy, &home.socket).await.unwrap();
    for round in 0..20 {
        let (lost, stolen) = (key(), key());
        let (one, other) = (lost.to_string(), stolen.to_string());
        let (first, second) = tokio::join!(a.revoke(&one), b.revoke(&other));
        first.unwrap();
        second.unwrap();
        assert!(
            revoked(&home, lost).await && revoked(&home, stolen).await,
            "round {round}: one was lost"
        );
    }
}

/// What the stand-in daemon holds and was given to publish.
#[derive(Default)]
struct Held {
    list: Option<RevocationList>,
    policy: Option<NetworkPolicy>,
    published: usize,
}

/// Stands in for a daemon that hears of `rival`'s list and policy right before the first
/// publish, and so refuses that. `rival` is given what was refused.
fn refuses_once(socket: &Path, rival: impl Fn(&Held) -> Held + Send + 'static) -> Arc<Mutex<Held>> {
    let listener = UnixListener::bind(socket).unwrap();
    let held = Arc::new(Mutex::new(Held::default()));
    let shared = held.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _: Hello = read_frame(&mut stream).await.unwrap().unwrap();
            let request: Request = read_frame(&mut stream).await.unwrap().unwrap();
            let response = {
                let mut held = shared.lock().unwrap();
                match request {
                    Request::Signed => Response::Signed {
                        revocations: held.list.clone(),
                        policy: held.policy.clone(),
                    },
                    Request::Publish {
                        on,
                        revocations,
                        policy,
                    } => {
                        assert_eq!(*on, signed_digest(held.list.as_ref(), held.policy.as_ref()));
                        let offered = Held {
                            list: revocations,
                            policy,
                            published: held.published + 1,
                        };
                        if held.published == 0 {
                            *held = Held {
                                published: 1,
                                ..rival(&offered)
                            };
                            Response::Error("something newer came in".into())
                        } else {
                            *held = offered;
                            Response::Done
                        }
                    }
                    other => panic!("{other:?}"),
                }
            };
            write_frame(&mut stream, &Hello::ours()).await.unwrap();
            write_frame(&mut stream, &response).await.unwrap();
        }
    });
    held
}

async fn admin_at(net: &Net, dir: &Path, socket: &Path) -> Admin {
    let dir = ConfigDir::new(dir);
    starmole_core::keyfile::write_new(&dir.network_key(), &net.key).unwrap();
    Admin::open(&dir, socket).await.unwrap()
}

/// The other machine signed a second earlier, so the refused list has the higher serial.
#[tokio::test]
async fn a_refused_list_doesnt_win_over_the_one_that_was_taken() {
    let net = Net::new();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("daemon.sock");
    let (lost, stolen) = (key(), key());
    let signer = net.key.clone();
    let network = net.id;
    let held = refuses_once(&socket, move |offered| {
        let body = RevocationBody {
            network,
            serial: offered.list.as_ref().unwrap().body.serial - 1,
            entries: vec![(Revoked::Key(stolen), u64::MAX)],
        };
        Held {
            list: Some(RevocationList::sign(body, &signer).unwrap()),
            ..Held::default()
        }
    });
    let admin = admin_at(&net, dir.path(), &socket).await;
    admin.revoke(&lost.to_string()).await.unwrap();

    let held = held.lock().unwrap();
    let revoked: HashSet<_> = held.list.as_ref().unwrap().keys().collect();
    assert_eq!(revoked, HashSet::from([lost, stolen]));
}

#[tokio::test]
async fn a_refused_policy_leaves_nothing_behind() {
    let net = Net::new();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("daemon.sock");
    let signer = net.key.clone();
    let held = refuses_once(&socket, move |offered| {
        let mut body = offered.policy.as_ref().unwrap().body().clone();
        body.version -= 1;
        body.require_sign_in = None;
        body.rules = vec![rule("theirs")];
        Held {
            policy: Some(NetworkPolicy::sign(body, &signer).unwrap()),
            ..Held::default()
        }
    });
    let admin = admin_at(&net, dir.path(), &socket).await;
    admin.add_rule(rule("refused")).await.unwrap_err();
    admin.add_rule(rule("mine")).await.unwrap();

    let held = held.lock().unwrap();
    let rules = &held.policy.as_ref().unwrap().body().rules;
    assert_eq!(*rules, [rule("theirs"), rule("mine")]);
}

/// A machine home lets in by a `[[peer]]` entry, and home, which has the network key.
async fn listed(net: &Net) -> (Node, Node, String) {
    let nas = spawn(Setup::default()).await;
    let config = format!(
        "[network]\nid = \"{}\"\n[[peer]]\nname = \"nas\"\nnode = \"{}\"\ncaps = [\"exec\"]\n",
        net.id,
        nas.id()
    );
    let home = spawn(Setup {
        config: config.clone(),
        cert: Some(&|k| net.sign_named(k, "home", &[], 3_600)),
        network_key: Some(&net.key),
        ..Setup::default()
    })
    .await;
    introduce(&nas, &home);
    introduce(&home, &nas);
    (home, nas, config)
}

fn blocked(warnings: &[String]) -> bool {
    warnings
        .iter()
        .any(|w| w.contains("[[peer]] nas") && w.contains("starmole unrevoke"))
}

#[tokio::test]
async fn a_revoked_machine_stays_out_whatever_a_peer_entry_says() {
    let net = Net::new();
    let (home, nas, config) = listed(&net).await;
    eventually_exec(&nas, &home.id()).await;
    assert!(!blocked(&warnings(&home).await));

    let admin_here = admin(&home).await;
    admin_here.revoke("nas").await.unwrap();
    assert!(exec_on(&nas, &home.id()).await.is_err());
    assert!(blocked(&warnings(&home).await));
    let dialed = exec_on(&home, "nas").await.unwrap_err().to_string();
    assert!(dialed.contains("revoked"), "{dialed}");

    reload(&home, &config).await;
    assert!(exec_on(&nas, &home.id()).await.is_err(), "after a reload");
    let home = restart(home).await;
    introduce(&nas, &home);
    assert!(exec_on(&nas, &home.id()).await.is_err(), "after a restart");
    assert!(blocked(&warnings(&home).await));

    let unrevoke = admin(&home).await.unrevoke(nas.key.public()).await;
    unrevoke.unwrap();
    eventually_exec(&nas, &home.id()).await;
    assert!(!blocked(&warnings(&home).await));
}

/// As `invite --replace` does, which only ends the certificate that had the name.
#[tokio::test]
async fn a_revocation_that_ends_leaves_peer_entries_alone() {
    let net = Net::new();
    let (home, nas, _) = listed(&net).await;
    let until = starmole_core::cert::now() + 3_600;
    let admin = admin(&home).await;
    admin.revoke_until("nas", until).await.unwrap();
    eventually_exec(&nas, &home.id()).await;
    assert!(!blocked(&warnings(&home).await));

    // One for good after that still counts.
    admin.revoke("nas").await.unwrap();
    assert!(exec_on(&nas, &home.id()).await.is_err());
}
