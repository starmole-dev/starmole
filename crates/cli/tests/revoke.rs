//! Several `starmole revoke` at once, as `&` or `xargs -P` run them.

use std::path::Path;
use std::process::{Child, Command, Stdio};

use starmole::ipc::{self, Request, Response};
use starmole::{Daemon, bind_socket};
use starmole_core::SecretKey;
use starmole_core::config::{Config, ConfigDir};
use starmole_core::keyfile;
use starmole_core::testing::bind_with;

fn revoke(dir: &Path, socket: &Path, node: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_starmole"))
        .arg("--config-dir")
        .arg(dir)
        .arg("--socket")
        .arg(socket)
        .args(["revoke", "--yes", node])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn revocations_at_once_all_hold() {
    for round in 0..5 {
        let dir = tempfile::tempdir().unwrap();
        let net = SecretKey::generate();
        let config_dir = ConfigDir::new(dir.path());
        keyfile::write_new(&config_dir.network_key(), &net).unwrap();
        let toml = format!("[network]\nid = \"{}\"\n", net.public());
        std::fs::write(config_dir.config_file(), &toml).unwrap();
        let socket = dir.path().join("daemon.sock");
        let listener = bind_socket(&socket).await.unwrap();
        let endpoint = bind_with(SecretKey::generate()).await;
        let daemon = Daemon::new(endpoint, config_dir, Config::parse(&toml).unwrap());
        tokio::spawn(daemon.serve(listener));

        let keys: Vec<_> = (0..6).map(|_| SecretKey::generate().public()).collect();
        let running: Vec<Child> = keys
            .iter()
            .map(|key| revoke(dir.path(), &socket, &key.to_string()))
            .collect();
        for command in running {
            let out = command.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{stderr}");
        }
        let Response::Signed { revocations, .. } =
            ipc::request(&socket, &Request::Signed).await.unwrap()
        else {
            panic!("no list");
        };
        let held = format!("{:?}", revocations.unwrap().body.entries);
        let lost = keys
            .iter()
            .filter(|key| !held.contains(&format!("{key:?}")))
            .count();
        assert_eq!(
            lost,
            0,
            "round {round}: all {} commands succeeded, {lost} lost",
            keys.len()
        );
    }
}
