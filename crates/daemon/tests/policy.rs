//! The network policy: signed by the network key and spread to every member.

mod common;

use common::{Net, Node, Setup, introduce, spawn};
use starmole::ipc::{Request, Response};
use starmole_core::cert::IssuerLimits;
use starmole_core::network_policy::NetworkPolicy;

async fn policy(node: &Node) -> Option<NetworkPolicy> {
    match node.request(&Request::Policy).await.unwrap() {
        Response::Policy(policy) => policy,
        other => panic!("{other:?}"),
    }
}

async fn add_auth(home: &Node, node: &str) -> anyhow::Result<NetworkPolicy> {
    let request = Request::AuthAdd {
        node: node.into(),
        kinds: vec!["ssh".into()],
        limits: IssuerLimits {
            max_ttl: 3_600,
            names: vec!["*".into()],
            ..IssuerLimits::default()
        },
        ttl: 86_400,
    };
    match home.request(&request).await? {
        Response::Policy(Some(policy)) => Ok(policy),
        other => anyhow::bail!("{other:?}"),
    }
}

#[tokio::test]
async fn auth_services_named_on_home_reach_every_member() {
    let net = Net::new();
    let home = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "home", &[], 3_600)),
        network_key: Some(&net.key),
        ..Setup::default()
    })
    .await;
    let laptop = spawn(Setup {
        config: format!(
            "[network]\nid = \"{}\"\nissuer = \"{}\"\n",
            net.id,
            home.id()
        ),
        cert: Some(&|k| net.sign_named(k, "laptop", &[], 3_600)),
        ..Setup::default()
    })
    .await;
    introduce(&laptop, &home);
    introduce(&home, &laptop);
    assert_eq!(policy(&laptop).await, None);

    let added = add_auth(&home, &laptop.id()).await.unwrap();
    assert_eq!(added.body.auth[0].node, laptop.key.public());
    for _ in 0..50 {
        if policy(&laptop).await.as_ref() == Some(&added) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(policy(&laptop).await, Some(added));

    let request = Request::AuthRemove { node: laptop.id() };
    let Response::Policy(Some(removed)) = home.request(&request).await.unwrap() else {
        panic!("not removed");
    };
    assert!(removed.body.auth.is_empty());
}

#[tokio::test]
async fn only_the_node_with_the_network_key_names_auth_services() {
    let net = Net::new();
    let laptop = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "laptop", &[], 3_600)),
        ..Setup::default()
    })
    .await;
    let err = add_auth(&laptop, &laptop.id()).await.unwrap_err();
    assert!(err.to_string().contains("isn't an issuer"), "{err}");
}
