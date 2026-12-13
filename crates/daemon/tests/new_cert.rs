//! A machine that gets a certificate from another issuer than before, as one invited at home
//! does when somebody signs in on it.

mod common;

use std::time::Duration;

use common::{Net, Node, any_issuer, exec_on, introduce, reload, run_on, start};
use starmole::ipc::{Request, Response};
use starmole_core::SecretKey;
use starmole_core::cert::{self, Cert, CertBody, Chain, Claims, Member};

/// What signing in on `node` gives it: a certificate from an auth service, in group `eng`.
fn signed_in(net: &Net, node: &Node) -> Chain {
    let auth = SecretKey::generate();
    let member = Member {
        name: "laptop".into(),
        groups: vec!["eng".into()],
        ..Member::default()
    };
    let body = CertBody::new(
        net.id,
        auth.public(),
        node.key.public(),
        cert::now(),
        3_600,
        Claims::Member(member),
    );
    Chain {
        member: Cert::sign(body, &auth).unwrap(),
        issuer: Some(any_issuer(&net.key, &auth)),
    }
}

/// A server with `rules` and a laptop that can reach each other.
async fn pair(net: &Net, rules: &str) -> (Node, Node) {
    let server = start(
        net,
        Some(&|k| net.sign_named(k, "server", &[], 3_600)),
        rules,
    )
    .await;
    let laptop = start(net, Some(&|k| net.sign_named(k, "laptop", &[], 3_600)), "").await;
    introduce(&laptop, &server);
    introduce(&server, &laptop);
    (server, laptop)
}

async fn sign_in(net: &Net, laptop: &Node) {
    let chain = signed_in(net, laptop);
    std::fs::write(laptop.path().join("cert"), chain.to_text()).unwrap();
    reload(laptop, &format!("[network]\nid = \"{}\"\n", net.id)).await;
}

#[tokio::test]
async fn a_machine_met_before_goes_by_the_new_one_on_the_next_try() {
    let net = Net::new();
    let rules = "[[allow]]\nfrom = [\"group:eng\"]\ncaps = [\"exec\"]\n";
    let (server, laptop) = pair(&net, rules).await;
    assert!(exec_on(&laptop, &server.id()).await.is_err());
    sign_in(&net, &laptop).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    exec_on(&laptop, &server.id()).await.unwrap();
}

/// What the server lets the laptop do changes on the connection they have, as for a tun.
#[tokio::test]
async fn a_machine_with_a_connection_open_goes_by_the_new_one_within_seconds() {
    let net = Net::new();
    let rules = "[[allow]]\nfrom = [\"member\"]\ncaps = [\"exec\"]\n\
                 [[allow]]\nfrom = [\"group:eng\"]\ncaps = [\"tun\"]\n";
    let (server, laptop) = pair(&net, rules).await;
    exec_on(&laptop, &server.id()).await.unwrap();
    let session = tokio::spawn(run_on(
        laptop.socket.clone(),
        server.id(),
        "sleep 60".into(),
    ));
    tokio::time::sleep(Duration::from_millis(500)).await;
    sign_in(&net, &laptop).await;
    let mut caps = Vec::new();
    for _ in 0..30 {
        let Response::Access(access) = server.request(&Request::Access).await.unwrap() else {
            panic!("no access list");
        };
        caps = access.into_iter().flat_map(|a| a.caps).collect();
        if caps.contains(&"tun".to_string()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(caps.contains(&"tun".to_string()), "still only {caps:?}");
    assert!(!session.is_finished(), "the session ended");
    session.abort();
}

#[tokio::test]
async fn machines_that_change_network_together_reach_each_other_at_once() {
    let (one, two) = (Net::new(), Net::new());
    let rules = "[[allow]]\nfrom = [\"member\"]\ncaps = [\"exec\"]\n";
    let (server, laptop) = pair(&one, rules).await;
    exec_on(&laptop, &server.id()).await.unwrap();
    for node in [&server, &laptop] {
        let chain = two.sign_named(&node.key, "n", &[], 3_600);
        std::fs::write(node.path().join("cert"), chain.to_text()).unwrap();
        reload(node, &format!("[network]\nid = \"{}\"\n{rules}", two.id)).await;
    }
    exec_on(&laptop, &server.id()).await.unwrap();
}
