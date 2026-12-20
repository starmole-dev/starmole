//! The network policy: signed by the network key and spread to every member.

mod common;

use common::{
    Net, Node, Setup, admin, eventually_exec, exec_on, introduce, reload, run_on, spawn, start,
};
use starmole::admin::Admin;
use starmole::ipc::{Request, Response};
use starmole_core::cert::IssuerLimits;
use starmole_core::config::ConfigDir;
use starmole_core::network_policy::{NetworkPolicy, SignedRule};

async fn policy(node: &Node) -> Option<NetworkPolicy> {
    match node.request(&Request::Policy).await.unwrap() {
        Response::Policy(policy) => policy,
        other => panic!("{other:?}"),
    }
}

async fn add_auth(home: &Node, node: &str) -> anyhow::Result<NetworkPolicy> {
    let limits = IssuerLimits {
        max_ttl: 3_600,
        names: vec!["*".into()],
        ..IssuerLimits::default()
    };
    Admin::open(&ConfigDir::new(home.path()), &home.socket)
        .await?
        .add_auth(node, vec!["ssh".into()], limits, 86_400)
        .await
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

    let removed = admin(&home).await.remove_auth(&laptop.id()).await.unwrap();
    assert!(removed.body().auth.is_empty());
}

#[tokio::test]
async fn only_the_machine_with_the_network_key_names_auth_services() {
    let net = Net::new();
    let laptop = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "laptop", &[], 3_600)),
        ..Setup::default()
    })
    .await;
    let err = add_auth(&laptop, &laptop.id()).await.unwrap_err();
    assert!(err.to_string().contains("no network key"), "{err}");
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

    let rule = |on: &str| SignedRule {
        on: vec![on.into()],
        from: vec!["tag:admin".into()],
        caps: vec!["exec".into()],
        users: vec![],
        until: None,
    };
    let admin = admin(&home).await;
    // A rule for other machines changes nothing here.
    admin.add_rule(rule("tag:database")).await.unwrap();
    let signed = admin.add_rule(rule("tag:server")).await.unwrap();
    assert_eq!(signed.body().rules.len(), 2);
    wait_for_policy(&takes, &signed).await;
    wait_for_policy(&ignores, &signed).await;
    eventually_exec(&home, &takes.id()).await;
    assert!(exec_on(&home, &ignores.id()).await.is_err());

    let removed = admin.remove_rule(2).await.unwrap();
    assert_eq!(removed.body().rules.len(), 1);
    wait_for_policy(&takes, &removed).await;
    assert!(exec_on(&home, &takes.id()).await.is_err());

    let refused = admin
        .add_rule(SignedRule {
            on: vec!["member".into()],
            from: vec!["member".into()],
            caps: vec!["shell".into()],
            users: vec!["root".into()],
            until: None,
        })
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("root"), "{refused}");
}

#[tokio::test]
async fn the_daemon_takes_only_what_the_network_key_signed() {
    let net = Net::new();
    let other = Net::new();
    let home = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "home", &[], 3_600)),
        ..Setup::default()
    })
    .await;
    let body = starmole_core::network_policy::PolicyBody {
        network: other.id,
        version: 1,
        needs_format: 1,
        auth: vec![],
        require_sign_in: None,
        rules: vec![],
    };
    let forged = NetworkPolicy::sign(body, &other.key).unwrap();
    let publish = Request::Publish {
        on: Box::new(starmole_core::membership::signed_digest(None, None)),
        revocations: None,
        policy: Some(forged),
    };
    assert!(home.request(&publish).await.is_err());
    assert_eq!(policy(&home).await, None);
}

#[tokio::test]
async fn a_daemon_with_only_the_network_key_doesnt_issue() {
    let net = Net::new();
    let home = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "home", &[], 3_600)),
        ..Setup::default()
    })
    .await;
    starmole_core::keyfile::write_new(&home.path().join("network.key"), &net.key).unwrap();
    home.request(&Request::Reload).await.unwrap();
    let spec = starmole_core::enroll::InviteSpec {
        member: starmole_core::cert::Member {
            name: "vega".into(),
            ..Default::default()
        },
        cert_ttl: 3_600,
        token_ttl: 3_600,
        replace: false,
        uses: 1,
        prefix: None,
        renew_for: None,
    };
    let err = home.request(&Request::Invite(spec)).await.unwrap_err();
    assert!(err.to_string().contains("isn't an issuer"), "{err}");
    let Response::Status(status) = home.request(&Request::Status).await.unwrap() else {
        panic!("no status");
    };
    assert!(
        status.warnings[0].contains("no issuer certificate"),
        "{:?}",
        status.warnings
    );

    // What needs the key still works, signed on the CLI's side.
    admin(&home).await.require_sign_in(None).await.unwrap();
}

#[tokio::test]
async fn a_session_ends_when_the_rule_that_allowed_it_goes() {
    let net = Net::new();
    let rule = "[[allow]]\nfrom = [\"tag:admin\"]\ncaps = [\"exec\"]\n";
    let server = start(
        &net,
        Some(&|k| net.sign_named(k, "server", &[], 3_600)),
        rule,
    )
    .await;
    let laptop = start(
        &net,
        Some(&|k| net.sign_named(k, "laptop", &["admin"], 3_600)),
        "",
    )
    .await;
    introduce(&laptop, &server);
    introduce(&server, &laptop);
    eventually_exec(&laptop, &server.id()).await;

    let session = tokio::spawn(run_on(
        laptop.socket.clone(),
        server.id(),
        "sleep 60".into(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!session.is_finished());

    reload(&server, &format!("[network]\nid = \"{}\"\n", net.id)).await;
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), session).await;
    assert!(ended.is_ok(), "the session outlived its rule");
    assert!(exec_on(&laptop, &server.id()).await.is_err());
}

#[tokio::test]
async fn a_session_ends_when_the_machine_running_it_is_revoked() {
    let net = Net::new();
    let server = spawn(Setup {
        config: format!(
            "[network]\nid = \"{}\"\n[[allow]]\nfrom = [\"tag:admin\"]\ncaps = [\"exec\"]\n",
            net.id
        ),
        cert: Some(&|k| net.sign_named(k, "server", &[], 3_600)),
        network_key: Some(&net.key),
        ..Setup::default()
    })
    .await;
    let laptop = start(
        &net,
        Some(&|k| net.sign_named(k, "laptop", &["admin"], 3_600)),
        "",
    )
    .await;
    introduce(&laptop, &server);
    introduce(&server, &laptop);
    eventually_exec(&laptop, &server.id()).await;

    let session = tokio::spawn(run_on(
        laptop.socket.clone(),
        server.id(),
        "sleep 60".into(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!session.is_finished());

    admin(&server).await.revoke("laptop").await.unwrap();
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), session).await;
    assert!(ended.is_ok(), "the session outlived the revocation");
    assert!(exec_on(&laptop, &server.id()).await.is_err());
}

#[tokio::test]
async fn a_signed_rule_that_ends_ends_its_sessions_on_time() {
    let net = Net::new();
    let home = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "home", &["admin"], 3_600)),
        network_key: Some(&net.key),
        ..Setup::default()
    })
    .await;
    let server = spawn(Setup {
        config: format!(
            "[network]\nid = \"{}\"\nissuer = \"{}\"\n[policy]\nsigned_rules = true\n",
            net.id,
            home.id()
        ),
        cert: Some(&|k| net.sign_named(k, "server", &["server"], 3_600)),
        ..Setup::default()
    })
    .await;
    introduce(&home, &server);
    introduce(&server, &home);
    // Let the server settle into its half-minute wait before the rule arrives.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let until = starmole_core::cert::now() + 4;
    let signed = admin(&home)
        .await
        .add_rule(SignedRule {
            on: vec!["tag:server".into()],
            from: vec!["tag:admin".into()],
            caps: vec!["exec".into()],
            users: vec![],
            until: Some(until),
        })
        .await
        .unwrap();
    assert_eq!(signed.body().needs_format, 2);
    wait_for_policy(&server, &signed).await;
    eventually_exec(&home, &server.id()).await;
    let session = tokio::spawn(run_on(home.socket.clone(), server.id(), "sleep 60".into()));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!session.is_finished());

    // Well before the half-minute check would have caught it.
    let ended = tokio::time::timeout(std::time::Duration::from_secs(8), session).await;
    assert!(ended.is_ok(), "the session outlived its rule");
    assert!(starmole_core::cert::now() >= until);
    assert!(exec_on(&home, &server.id()).await.is_err());
}
