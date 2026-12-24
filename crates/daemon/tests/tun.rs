//! Tun failure modes that don't need CAP_NET_ADMIN. The working path is covered by
//! scripts/tun-netns-test.sh, which runs in unprivileged network namespaces.

use iroh::SecretKey;
use starmole::ipc::{self, Request, Response};
use starmole::{Daemon, bind_socket};
use starmole_core::config::{Config, ConfigDir};
use starmole_core::testing::bind_with;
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
    if privileged() {
        eprintln!("running with capabilities; skipping");
        return;
    }
    let net = SecretKey::generate().public();
    let config = format!("[network]\nid = \"{net}\"\nrelays = []\n[tun]\nenable = true");
    let (_daemon, dir) = start(&config).await;
    // The device can't come up, but the daemon still answers, and says so.
    let warned = async || {
        let Response::Status(status) = request(&dir, &Request::Status).await.unwrap() else {
            panic!()
        };
        assert!(status.tun.is_none());
        let about_tun = |w: &&String| w.contains("tun device isn't up");
        status.warnings.iter().find(about_tun).cloned()
    };
    let mut warning = None;
    for _ in 0..50 {
        warning = warned().await;
        if warning.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let warning = warning.expect("a warning");
    assert!(warning.contains("CAP_NET_ADMIN"), "{warning}");

    request(&dir, &Request::TunDown).await.unwrap();
    assert_eq!(warned().await, None, "taken down on purpose");
}

#[tokio::test]
async fn a_tun_that_failed_is_forgotten_once_its_turned_off() {
    if privileged() {
        eprintln!("running with capabilities; skipping");
        return;
    }
    let net = SecretKey::generate().public();
    let off = format!("[network]\nid = \"{net}\"\nrelays = []\n");
    let (_daemon, dir) = start(&off).await;
    let config = dir.path().join("config.toml");
    let warned = async || {
        let Response::Status(status) = request(&dir, &Request::Status).await.unwrap() else {
            panic!()
        };
        status.warnings.iter().any(|w| w.contains("tun device"))
    };
    std::fs::write(&config, format!("{off}[tun]\nenable = true\n")).unwrap();
    assert!(request(&dir, &Request::Reload).await.is_err());
    assert!(warned().await);

    std::fs::write(&config, &off).unwrap();
    request(&dir, &Request::Reload).await.unwrap();
    assert!(!warned().await);
}

#[tokio::test]
async fn a_tun_tried_by_hand_isnt_warned_about() {
    if privileged() {
        eprintln!("running with capabilities; skipping");
        return;
    }
    let net = SecretKey::generate().public();
    let (_daemon, dir) = start(&format!("[network]\nid = \"{net}\"\nrelays = []")).await;
    assert!(request(&dir, &Request::TunUp).await.is_err());
    let Response::Status(status) = request(&dir, &Request::Status).await.unwrap() else {
        panic!()
    };
    assert!(!status.warnings.iter().any(|w| w.contains("tun device")));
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
