//! Tun failure modes that don't need CAP_NET_ADMIN. The working path is covered by
//! scripts/tun-netns-test.sh, which runs in unprivileged network namespaces.

use iroh::SecretKey;
use tailormesh_core::config::{Config, ConfigDir};
use tailormesh_core::testing::bind_with;
use tailormesh_daemon::ipc::{self, Request, Response};
use tailormesh_daemon::{Daemon, bind_socket};
use tempfile::TempDir;

async fn start(toml: &str) -> (Daemon, TempDir) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), toml).unwrap();
    let listener = bind_socket(&dir.path().join("d.sock")).await.unwrap();
    let daemon = Daemon::new(
        bind_with(SecretKey::generate()).await,
        ConfigDir::new(dir.path()),
        Config::parse(toml).unwrap(),
    );
    tokio::spawn(daemon.serve(listener));
    (daemon, dir)
}

/// Whether this process has any effective capabilities (e.g. runs as root).
fn privileged() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .any(|l| l.starts_with("CapEff:") && !l.ends_with("0000000000000000"))
}

async fn request(dir: &TempDir, request: &Request) -> anyhow::Result<Response> {
    ipc::request(&dir.path().join("d.sock"), request).await
}

#[tokio::test]
async fn up_without_network_id_explains_why() {
    let (_daemon, dir) = start("").await;
    let err = request(&dir, &Request::TunUp)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("[network] id"), "{err}");
}

#[tokio::test]
async fn up_without_privileges_explains_why() {
    if privileged() {
        eprintln!("running with capabilities; skipping");
        return;
    }
    let net = SecretKey::generate().public();
    let (_daemon, dir) = start(&format!("[network]\nid = \"{net}\"\nrelays = []")).await;
    let err = request(&dir, &Request::TunUp)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("CAP_NET_ADMIN"), "{err}");
}

#[tokio::test]
async fn enabled_but_failing_tun_doesnt_stop_the_daemon() {
    let net = SecretKey::generate().public();
    let (_daemon, dir) = start(&format!("[network]\nid = \"{net}\"\n[tun]\nenable = true")).await;
    let Response::Status(status) = request(&dir, &Request::Status).await.unwrap() else {
        panic!()
    };
    // Without privileges the device can't come up, but the daemon still answers.
    if !privileged() {
        assert!(status.tun.is_none());
    }
}

#[tokio::test]
async fn down_when_not_up_is_fine() {
    let (_daemon, dir) = start("").await;
    assert_eq!(
        request(&dir, &Request::TunDown).await.unwrap(),
        Response::Done
    );
    let Response::Status(status) = request(&dir, &Request::Status).await.unwrap() else {
        panic!()
    };
    assert!(status.tun.is_none());
}
