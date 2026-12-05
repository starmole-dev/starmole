//! `starmole net sign`, `starmole invite`, `starmole join`, `starmole cert install` and `starmole cert show` against real
//! config directories.

use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

fn x(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_starmole"))
        .arg("--config-dir")
        .arg(dir)
        .args(args)
        .output()
        .unwrap()
}

/// Runs `starmole` and returns stdout, failing the test with stderr if it fails.
fn ok(dir: &Path, args: &[&str]) -> String {
    let out = x(dir, args);
    assert!(
        out.status.success(),
        "starmole {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn err(dir: &Path, args: &[&str]) -> String {
    let out = x(dir, args);
    assert!(
        !out.status.success(),
        "starmole {args:?} should have failed"
    );
    String::from_utf8(out.stderr).unwrap()
}

/// An admin directory holding a network key, and a node in that network.
fn setup() -> (TempDir, TempDir, String, String) {
    let (admin, node) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let net = ok(admin.path(), &["net", "init"]).trim().to_string();
    let id = ok(node.path(), &["init"]).trim().to_string();
    std::fs::write(
        node.path().join("config.toml"),
        format!("[network]\nid = \"{net}\"\n"),
    )
    .unwrap();
    (admin, node, net, id)
}

#[test]
fn signed_cert_installs_and_shows() {
    let (admin, node, net, id) = setup();
    let cert = ok(
        admin.path(),
        &[
            "net",
            "sign",
            &id,
            "--name",
            "build-01",
            "--tags",
            "server,prod",
            "--ttl",
            "7d",
        ],
    );
    let cert = cert.trim();
    assert!(cert.starts_with("starmolecert1:"));

    let shown = ok(node.path(), &["cert", "install", cert]);
    assert!(shown.contains("build-01"), "{shown}");
    assert!(node.path().join("cert").exists());

    let shown = ok(node.path(), &["cert", "show"]);
    for expected in [
        "name      build-01",
        "tags      server, prod",
        &format!("network   {net}"),
        &format!("node      {id}"),
        "signed by network key",
        "valid     for this node",
    ] {
        assert!(
            shown.contains(expected),
            "missing {expected:?} in:\n{shown}"
        );
    }
    // Signed this second or the one before.
    assert!(
        shown.contains("expires   in 7d 0h") || shown.contains("expires   in 6d 23h"),
        "{shown}"
    );
}

#[test]
fn cert_for_another_node_is_not_installed() {
    let (admin, node, _, _) = setup();
    let other = TempDir::new().unwrap();
    let other_id = ok(other.path(), &["init"]).trim().to_string();
    let cert = ok(admin.path(), &["net", "sign", &other_id, "--name", "other"]);
    let stderr = err(node.path(), &["cert", "install", cert.trim()]);
    assert!(stderr.contains("another node"), "{stderr}");
    assert!(!node.path().join("cert").exists());
}

#[test]
fn cert_from_another_network_is_not_installed() {
    let (_, node, _, id) = setup();
    let stranger = TempDir::new().unwrap();
    ok(stranger.path(), &["net", "init"]);
    let cert = ok(stranger.path(), &["net", "sign", &id, "--name", "build-01"]);
    let stderr = err(node.path(), &["cert", "install", cert.trim()]);
    assert!(stderr.contains("another network"), "{stderr}");
}

#[test]
fn signing_needs_the_network_key() {
    let (_, node, _, id) = setup();
    let stderr = err(node.path(), &["net", "sign", &id, "--name", "build-01"]);
    assert!(stderr.contains("no network key"), "{stderr}");
}

#[test]
fn garbage_is_rejected() {
    let (_, node, _, _) = setup();
    let stderr = err(node.path(), &["cert", "install", "starmolecert1:00ff"]);
    assert!(stderr.contains("malformed"), "{stderr}");
}

/// A daemon serving `dir` with its identity, on `dir/d.sock`.
async fn daemon(dir: &Path) -> starmole::Daemon {
    let dir = starmole_core::config::ConfigDir::new(dir);
    let key = starmole_core::keyfile::read(&dir.identity_key()).unwrap();
    let listener = starmole::bind_socket(&dir.path().join("d.sock"))
        .await
        .unwrap();
    let daemon = starmole::Daemon::new(
        starmole_core::testing::bind_with(key).await,
        dir.clone(),
        dir.load_config().unwrap(),
    );
    tokio::spawn(daemon.serve(listener));
    daemon
}

/// `starmole --socket dir/d.sock args`, off the runtime so the daemons keep running.
async fn x_daemon(dir: &Path, args: &[&str]) -> Output {
    let socket = dir.join("d.sock");
    let mut all = vec!["--socket".to_string(), socket.display().to_string()];
    all.extend(args.iter().map(|a| a.to_string()));
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let args: Vec<&str> = all.iter().map(String::as_str).collect();
        x(&dir, &args)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn invite_and_join() {
    let (admin, node) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let net = ok(admin.path(), &["net", "init"]).trim().to_string();
    ok(admin.path(), &["init"]);
    let node_id = ok(node.path(), &["init"]).trim().to_string();
    std::fs::write(
        admin.path().join("config.toml"),
        format!("[network]\nid = \"{net}\"\n"),
    )
    .unwrap();
    let cert = ok(admin.path(), &["net", "sign", "--name", "home"]);
    ok(admin.path(), &["cert", "install", cert.trim()]);
    let issuer = ok(admin.path(), &["net", "sign-issuer", "--any"]);
    ok(admin.path(), &["cert", "install", issuer.trim()]);
    let _admin_daemon = daemon(admin.path()).await;
    let _node_daemon = daemon(node.path()).await;
    let alone = x_daemon(admin.path(), &["check"]).await;
    assert_eq!(
        String::from_utf8_lossy(&alone.stdout),
        "daemon up, no other members known\n"
    );

    let out = x_daemon(
        admin.path(),
        &["invite", "--name", "work", "--tags", "server"],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let token = String::from_utf8(out.stdout).unwrap();
    assert!(token.starts_with("starmole1:"), "{token}");

    let out = x_daemon(node.path(), &["join", token.trim()]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout, format!("joined network {net} as work\n"));

    let shown = ok(node.path(), &["cert", "show"]);
    assert!(shown.contains("name      work"), "{shown}");
    assert!(shown.contains("valid     for this node"), "{shown}");

    let out = x_daemon(node.path(), &["check", "--timeout", "20s"]).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.starts_with("reached "), "{stdout}");

    // Nothing is wrong on either, and the node has no rules, so nobody may do anything.
    for dir in [admin.path(), node.path()] {
        let out = x_daemon(dir, &["doctor"]).await;
        assert_eq!(String::from_utf8_lossy(&out.stdout), "nothing wrong\n");
    }
    std::fs::write(
        admin.path().join("config.toml"),
        format!(
            "[network]\nid = \"{net}\"\n[[allow]]\nfrom = [\"tag:server\"]\ncaps = [\"exec\"]\n"
        ),
    )
    .unwrap();
    assert!(x_daemon(admin.path(), &["reload"]).await.status.success());
    let out = x_daemon(admin.path(), &["access"]).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("work  "), "{stdout}");
    assert!(
        stdout.trim_end().ends_with("exec  (tags server)"),
        "{stdout}"
    );

    let out = x_daemon(node.path(), &["invite", "--name", "other"]).await;
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("isn't an issuer"));

    // Retagged on the issuer, the node gets its new certificate from it through sync.
    let out = x_daemon(admin.path(), &["retag", "work", "--tags", "storage,prod"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("work ("));
    let mut shown = String::new();
    for _ in 0..100 {
        shown = ok(node.path(), &["cert", "show"]);
        if shown.contains("tags      storage, prod") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(shown.contains("tags      storage, prod"), "{shown}");
    assert!(shown.contains("name      work"), "{shown}");

    let out = x_daemon(admin.path(), &["retag", "nobody", "--tags", "x"]).await;
    assert!(String::from_utf8_lossy(&out.stderr).contains("isn't on record"));
    let out = x_daemon(node.path(), &["retag", "work", "--tags", "x"]).await;
    assert!(String::from_utf8_lossy(&out.stderr).contains("isn't an issuer"));

    // Giving the name away where the network key is revokes the machine that had it.
    let out = x_daemon(admin.path(), &["invite", "--name", "work", "--replace"]).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains(&format!("revoked {node_id}, which had work")),
        "{stderr}"
    );
    let out = x_daemon(admin.path(), &["invite", "--name", "home", "--replace"]).await;
    assert!(String::from_utf8_lossy(&out.stderr).contains("is this machine"));

    // A key stays revoked until the network key takes it back.
    let out = x_daemon(admin.path(), &["unrevoke", &node_id]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = x_daemon(admin.path(), &["unrevoke", &node_id]).await;
    assert!(String::from_utf8_lossy(&out.stderr).contains("isn't revoked"));
}

#[test]
fn signing_without_a_node_certifies_this_one() {
    let dir = TempDir::new().unwrap();
    let net = ok(dir.path(), &["net", "init"]).trim().to_string();
    ok(dir.path(), &["init"]);
    std::fs::write(
        dir.path().join("config.toml"),
        format!("[network]\nid = \"{net}\"\n"),
    )
    .unwrap();
    let cert = ok(
        dir.path(),
        &["net", "sign", "--name", "home", "--tags", "admin"],
    );
    let installed = ok(dir.path(), &["cert", "install", cert.trim()]);
    assert!(installed.contains("name      home"), "{installed}");
}

#[tokio::test]
async fn delegated_issuer_invites_within_its_limits() {
    let (admin, office, node) = (
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
    );
    let net = ok(admin.path(), &["net", "init"]).trim().to_string();
    let office_id = ok(office.path(), &["init"]).trim().to_string();
    let node_id = ok(node.path(), &["init"]).trim().to_string();
    std::fs::write(
        office.path().join("config.toml"),
        format!("[network]\nid = \"{net}\"\n"),
    )
    .unwrap();

    let cert = ok(
        admin.path(),
        &[
            "net",
            "sign-issuer",
            &office_id,
            "--names",
            "w*",
            "--tags",
            "server-*",
            "--max-ttl",
            "7d",
        ],
    );
    assert!(cert.starts_with("starmoleissuer1:"), "{cert}");
    let installed = ok(office.path(), &["cert", "install", cert.trim()]);
    assert!(installed.contains("names     w*"), "{installed}");
    assert!(installed.contains("tags      server-*"), "{installed}");
    assert!(office.path().join("issuer.cert").exists());

    let _office_daemon = daemon(office.path()).await;
    let _node_daemon = daemon(node.path()).await;
    let out = x_daemon(office.path(), &["invite", "--name", "w", "--tags", "admin"]).await;
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("tag admin"));
    let out = x_daemon(
        office.path(),
        &["invite", "--name", "home", "--tags", "server-1"],
    )
    .await;
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("name home"));

    let out = x_daemon(
        office.path(),
        &["invite", "--name", "w", "--tags", "server-1"],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let token = String::from_utf8(out.stdout).unwrap();
    let out = x_daemon(node.path(), &["join", token.trim()]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let shown = ok(node.path(), &["cert", "show"]);
    assert!(shown.contains("signed by issuer"), "{shown}");
    assert!(shown.contains("valid     for this node"), "{shown}");
    // Capped at the issuer's week; a second may have passed.
    assert!(
        shown.contains("expires   in 7d 0h") || shown.contains("expires   in 6d 23h"),
        "{shown}"
    );

    // Without the network key the old machine can't be revoked here, so it says how.
    let out = x_daemon(office.path(), &["invite", "--name", "w", "--replace"]).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains(&format!("starmole revoke {node_id}")),
        "{stderr}"
    );
}

#[test]
fn check_fails_without_a_daemon() {
    let dir = TempDir::new().unwrap();
    let socket = dir.path().join("d.sock");
    let stderr = err(
        dir.path(),
        &[
            "--socket",
            socket.to_str().unwrap(),
            "check",
            "--timeout",
            "1s",
        ],
    );
    assert!(stderr.contains("not ready after 1s"), "{stderr}");
    assert!(stderr.contains("isn't answering"), "{stderr}");
}

#[test]
fn allow_rules_from_the_command_line() {
    let (_admin, node, _net, _id) = setup();
    let dir = node.path();
    assert_eq!(
        ok(dir, &["allow", "list"]),
        "no rules: members may do nothing here\n"
    );
    ok(
        dir,
        &[
            "allow",
            "add",
            "--from",
            "tag:admin",
            "--caps",
            "shell,forward",
        ],
    );
    ok(
        dir,
        &[
            "allow",
            "add",
            "--from",
            "group:ops,user:bob",
            "--caps",
            "exec",
            "--as",
            "bob,deploy",
        ],
    );
    assert_eq!(
        ok(dir, &["allow", "list"]),
        "1  tag:admin  shell, forward\n2  group:ops, user:bob  exec  as bob, deploy\n"
    );
    let stderr = err(
        dir,
        &["allow", "add", "--from", "tag:admin", "--caps", "root"],
    );
    assert!(stderr.contains("unknown cap"), "{stderr}");
    ok(dir, &["allow", "remove", "1"]);
    assert_eq!(
        ok(dir, &["allow", "list"]),
        "1  group:ops, user:bob  exec  as bob, deploy\n"
    );
    let stderr = err(dir, &["allow", "remove", "5"]);
    assert!(stderr.contains("no rule 5"), "{stderr}");
}

#[test]
fn a_network_key_with_a_passphrase_signs_only_with_it() {
    let (keys, node) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let key = keys.path().join("stick").join("network.key");
    let run = |passphrase: Option<&str>, args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_starmole"));
        cmd.arg("--config-dir").arg(node.path()).args(args);
        cmd.env("STARMOLE_NETWORK_KEY", &key);
        match passphrase {
            Some(passphrase) => cmd.env("STARMOLE_NETWORK_KEY_PASSPHRASE", passphrase),
            None => cmd.env_remove("STARMOLE_NETWORK_KEY_PASSPHRASE"),
        };
        cmd.output().unwrap()
    };
    assert!(
        run(Some("correct horse"), &["net", "init"])
            .status
            .success()
    );
    assert!(
        std::fs::read_to_string(&key)
            .unwrap()
            .starts_with("starmole-sealed-key-v1 ")
    );
    assert!(!node.path().join("network.key").exists());
    ok(node.path(), &["init"]);

    let signed = run(Some("correct horse"), &["net", "sign", "--name", "home"]);
    assert!(signed.status.success());
    let wrong = run(Some("battery staple"), &["net", "sign", "--name", "home"]);
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("wrong passphrase"));
    // Nobody to ask.
    assert!(
        !run(None, &["net", "sign", "--name", "home"])
            .status
            .success()
    );
}

#[tokio::test]
async fn revoking_an_issuer_needs_a_yes() {
    let (admin, node) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let net = ok(admin.path(), &["net", "init"]).trim().to_string();
    let admin_id = ok(admin.path(), &["init"]).trim().to_string();
    ok(node.path(), &["init"]);
    std::fs::write(
        admin.path().join("config.toml"),
        format!("[network]\nid = \"{net}\"\n"),
    )
    .unwrap();
    let cert = ok(admin.path(), &["net", "sign", "--name", "home"]);
    ok(admin.path(), &["cert", "install", cert.trim()]);
    let issuer = ok(admin.path(), &["net", "sign-issuer", "--any"]);
    ok(admin.path(), &["cert", "install", issuer.trim()]);
    let _admin_daemon = daemon(admin.path()).await;
    let _node_daemon = daemon(node.path()).await;
    let out = x_daemon(admin.path(), &["invite", "--name", "work"]).await;
    let token = String::from_utf8(out.stdout).unwrap();
    assert!(
        x_daemon(node.path(), &["join", token.trim()])
            .await
            .status
            .success()
    );

    // Nobody is at the terminal to say yes.
    let out = x_daemon(admin.path(), &["revoke", &admin_id]).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("issued the certificates of 1"), "{stderr}");
    assert!(stderr.contains("--yes"), "{stderr}");
    // A machine that issued nothing needs no asking.
    let out = x_daemon(admin.path(), &["revoke", "work"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
