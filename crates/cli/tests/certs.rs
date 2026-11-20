//! `x net sign`, `x cert install` and `x cert show` against real config directories.

use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

fn x(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_x"))
        .arg("--config-dir")
        .arg(dir)
        .args(args)
        .output()
        .unwrap()
}

/// Runs `x` and returns stdout, failing the test with stderr if it fails.
fn ok(dir: &Path, args: &[&str]) -> String {
    let out = x(dir, args);
    assert!(
        out.status.success(),
        "x {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn err(dir: &Path, args: &[&str]) -> String {
    let out = x(dir, args);
    assert!(!out.status.success(), "x {args:?} should have failed");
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
    assert!(cert.starts_with("xcert1:"));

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
    let stderr = err(node.path(), &["cert", "install", "xcert1:00ff"]);
    assert!(stderr.contains("malformed"), "{stderr}");
}
