//! A running daemon whose files change, disappear or break under it.

mod common;

use std::time::Duration;

use common::{Net, Node, Setup, eventually_exec, introduce, run_on, spawn, start};
use starmole::ipc::{Request, Response};
use starmole_core::cert::{self, Chain};

const RULE: &str = "[[allow]]\nfrom = [\"tag:admin\"]\ncaps = [\"exec\"]\n";

/// Longer than the daemon takes to look at its files again.
const NOTICED: Duration = Duration::from_secs(5);

async fn pair(net: &Net) -> (Node, Node) {
    let server = start(
        net,
        Some(&|k| net.sign_named(k, "server", &[], 3_600)),
        RULE,
    )
    .await;
    let laptop = start(
        net,
        Some(&|k| net.sign_named(k, "laptop", &["admin"], 3_600)),
        "",
    )
    .await;
    introduce(&laptop, &server);
    introduce(&server, &laptop);
    (server, laptop)
}

/// Runs `change` on the server's config.toml with a session open and returns whether the
/// session and the daemon's rules are still there after a while.
async fn survives(change: impl FnOnce(&std::path::Path)) -> bool {
    let net = Net::new();
    let (server, laptop) = pair(&net).await;
    eventually_exec(&laptop, &server.id()).await;
    let session = tokio::spawn(run_on(
        laptop.socket.clone(),
        server.id(),
        "sleep 60".into(),
    ));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!session.is_finished());
    change(&server.path().join("config.toml"));
    tokio::time::sleep(NOTICED).await;
    let open = !session.is_finished();
    session.abort();
    open && common::exec_on(&laptop, &server.id()).await.is_ok()
}

#[tokio::test]
async fn an_emptied_config_doesnt_end_sessions() {
    assert!(survives(|config| std::fs::write(config, "").unwrap()).await);
}

#[tokio::test]
async fn a_missing_config_doesnt_end_sessions() {
    assert!(survives(|config| std::fs::remove_file(config).unwrap()).await);
}

/// Asked for, an empty config is applied: that's how a machine leaves its network.
#[tokio::test]
async fn an_emptied_config_is_applied_by_a_reload() {
    let net = Net::new();
    let (server, laptop) = pair(&net).await;
    eventually_exec(&laptop, &server.id()).await;
    common::reload(&server, "").await;
    assert!(common::exec_on(&laptop, &server.id()).await.is_err());
}

/// As a new generation on NixOS does: every file in the store has the same time, and this
/// one the same length too.
#[tokio::test]
async fn a_config_replaced_by_one_as_old_and_as_long_is_noticed() {
    let net = Net::new();
    let (server, laptop) = pair(&net).await;
    let config = server.path().join("config.toml");
    let store = |name: &str, cap: &str| {
        let text = std::fs::read_to_string(&config)
            .unwrap()
            .replace("\"exec\"", cap);
        let path = server.path().join(name);
        std::fs::write(&path, text).unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(std::time::UNIX_EPOCH).unwrap();
        path
    };
    let (with, without) = (store("with", "\"exec\""), store("without", "\"tun\" "));
    let link = |to: &std::path::Path| {
        let new = server.path().join("new-link");
        std::os::unix::fs::symlink(to, &new).unwrap();
        std::fs::rename(new, &config).unwrap();
    };
    link(&with);
    tokio::time::sleep(NOTICED).await;
    eventually_exec(&laptop, &server.id()).await;
    link(&without);
    tokio::time::sleep(NOTICED).await;
    assert!(
        common::exec_on(&laptop, &server.id()).await.is_err(),
        "still on the old config"
    );
}

/// A config.toml that doesn't parse is kept out, and shouldn't keep a new certificate out.
#[tokio::test]
async fn a_renewed_certificate_is_used_with_a_broken_config() {
    let net = Net::new();
    let home = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "home", &[], 3_600)),
        issuer_cert: Some(&|k| common::any_issuer(&net.key, k)),
        ..Setup::default()
    })
    .await;
    // Once it has looked at its files the first time.
    tokio::time::sleep(Duration::from_secs(1)).await;
    std::fs::write(home.path().join("config.toml"), "[network\n").unwrap();
    let text = net.sign_named(&home.key, "renamed", &[], 7_200).to_text();
    std::fs::write(home.path().join("cert"), text).unwrap();
    tokio::time::sleep(NOTICED).await;
    let resolve = Request::Resolve {
        peer: "renamed".into(),
    };
    let resolved = home.request(&resolve).await;
    assert!(
        matches!(resolved, Ok(Response::Resolved { node }) if node == home.key.public()),
        "{resolved:?}"
    );
    let saved = std::fs::read_to_string(home.path().join("cert")).unwrap();
    assert!(Chain::from_text(&saved).unwrap().member.body.not_after > cert::now() + 3_600);
}

async fn warnings(node: &Node) -> Vec<String> {
    let Response::Status(status) = node.request(&Request::Status).await.unwrap() else {
        panic!("not a status")
    };
    status.warnings
}

#[tokio::test]
async fn a_config_that_cant_be_used_is_warned_about_until_its_fixed() {
    let net = Net::new();
    let home = start(&net, Some(&|k| net.sign_named(k, "home", &[], 3_600)), "").await;
    assert_eq!(warnings(&home).await, Vec::<String>::new());
    let path = home.path().join("config.toml");
    let good = std::fs::read_to_string(&path).unwrap();

    // Noticed by itself.
    std::fs::write(&path, format!("{good}\n[secret-looking\n")).unwrap();
    tokio::time::sleep(NOTICED).await;
    let [warning] = &warnings(&home).await[..] else {
        panic!("one warning")
    };
    assert!(warning.contains("config.toml"), "{warning}");
    assert!(warning.contains("line "), "{warning}");
    assert!(!warning.contains("secret-looking"), "{warning}");
    assert!(!warning.contains('\n'), "{warning}");

    std::fs::write(&path, &good).unwrap();
    tokio::time::sleep(NOTICED).await;
    assert_eq!(warnings(&home).await, Vec::<String>::new());

    // Asked for with a reload.
    std::fs::write(&path, "nonsense").unwrap();
    assert!(home.request(&Request::Reload).await.is_err());
    assert_eq!(warnings(&home).await.len(), 1);
    common::reload(&home, &good).await;
    assert_eq!(warnings(&home).await, Vec::<String>::new());
}

#[tokio::test]
async fn an_emptied_config_is_warned_about() {
    let net = Net::new();
    let home = start(&net, Some(&|k| net.sign_named(k, "home", &[], 3_600)), "").await;
    // Once it has looked at its files the first time.
    tokio::time::sleep(Duration::from_secs(1)).await;
    std::fs::write(home.path().join("config.toml"), "").unwrap();
    tokio::time::sleep(NOTICED).await;
    let warnings = warnings(&home).await;
    assert!(
        warnings.iter().any(|w| w.contains("gone or empty")),
        "{warnings:?}"
    );
}
