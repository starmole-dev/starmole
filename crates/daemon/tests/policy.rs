//! The network policy: signed by the network key and spread to every member.

mod common;

use common::{Net, Node, Setup, eventually_exec, exec_on, introduce, spawn};
use starmole::ipc::{Request, Response};
use starmole_core::cert::IssuerLimits;
use starmole_core::network_policy::{NetworkPolicy, SignedRule};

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
    assert_eq!(added.body().auth[0].node, laptop.key.public());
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
    assert!(removed.body().auth.is_empty());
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

async fn rules_request(home: &Node, request: Request) -> NetworkPolicy {
    match home.request(&request).await.unwrap() {
        Response::Policy(Some(policy)) => policy,
        other => panic!("{other:?}"),
    }
}

async fn wait_for_policy(node: &Node, wanted: &NetworkPolicy) {
    for _ in 0..50 {
        if policy(node).await.as_ref() == Some(wanted) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("the policy never reached {}", node.id());
}

#[tokio::test]
async fn signed_rules_apply_only_on_machines_that_take_them() {
    let net = Net::new();
    let home = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "home", &["admin"], 3_600)),
        network_key: Some(&net.key),
        ..Setup::default()
    })
    .await;
    let server = |name: &'static str, takes: bool| {
        let config = format!(
            "[network]\nid = \"{}\"\nissuer = \"{}\"\n[policy]\nsigned_rules = {takes}\n",
            net.id,
            home.id()
        );
        let net = &net;
        async move {
            spawn(Setup {
                config,
                cert: Some(&move |k| net.sign_named(k, name, &["server"], 3_600)),
                ..Setup::default()
            })
            .await
        }
    };
    let takes = server("takes", true).await;
    let ignores = server("ignores", false).await;
    for node in [&takes, &ignores] {
        introduce(&home, node);
        introduce(node, &home);
    }
    assert!(
        exec_on(&home, &takes.id()).await.is_err(),
        "nothing allowed yet"
    );

    let rule = |on: &str| {
        Request::RuleAdd(SignedRule {
            on: vec![on.into()],
            from: vec!["tag:admin".into()],
            caps: vec!["exec".into()],
            users: vec![],
        })
    };
    // A rule for other machines changes nothing here.
    rules_request(&home, rule("tag:database")).await;
    let signed = rules_request(&home, rule("tag:server")).await;
    assert_eq!(signed.body().rules.len(), 2);
    wait_for_policy(&takes, &signed).await;
    wait_for_policy(&ignores, &signed).await;
    eventually_exec(&home, &takes.id()).await;
    assert!(exec_on(&home, &ignores.id()).await.is_err());

    let removed = rules_request(&home, Request::RuleRemove { number: 2 }).await;
    assert_eq!(removed.body().rules.len(), 1);
    wait_for_policy(&takes, &removed).await;
    assert!(exec_on(&home, &takes.id()).await.is_err());

    let refused = home
        .request(&Request::RuleAdd(SignedRule {
            on: vec!["member".into()],
            from: vec!["member".into()],
            caps: vec!["shell".into()],
            users: vec!["root".into()],
        }))
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("root"), "{refused}");
}
