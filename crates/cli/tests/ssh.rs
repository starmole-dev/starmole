//! `starmole-ssh`: the real binary, linked under that name, run the way greed, rsync and git run
//! ssh, against two in-process daemons.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use iroh::SecretKey;
use iroh::address_lookup::MemoryLookup;
use starmole::{Daemon, bind_socket};
use starmole_core::config::{Config, ConfigDir};
use starmole_core::testing::{bind_with, loopback_addr};
use starmole_proto_shell::account::Account;
use tempfile::TempDir;

async fn start(key: SecretKey, toml: &str, dir: &TempDir) -> Daemon {
    std::fs::write(dir.path().join("config.toml"), toml).unwrap();
    let listener = bind_socket(&dir.path().join("d.sock")).await.unwrap();
    let daemon = Daemon::new(
        bind_with(key).await,
        ConfigDir::new(dir.path()),
        Config::parse(toml).unwrap(),
    );
    tokio::spawn(daemon.serve(listener));
    daemon
}

/// `starmole` linked as `starmole-ssh` in `dir`.
fn x_ssh(dir: &Path) -> PathBuf {
    let link = dir.join("starmole-ssh");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_starmole"), &link).unwrap();
    link
}

/// Runs `starmole-ssh args` against the daemon on `socket`, feeding it `input`.
async fn run(x_ssh: &Path, socket: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(x_ssh)
        .args(args)
        .env("STARMOLE_SOCKET", socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_string();
    tokio::task::spawn_blocking(move || {
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn ssh_command_lines_run_through_x() {
    let (a_key, b_key) = (SecretKey::generate(), SecretKey::generate());
    let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let peer = |name: &str, key: &SecretKey, caps: &str| {
        format!(
            "[[peer]]\nname = \"{name}\"\nnode = \"{}\"\ncaps = {caps}\n",
            key.public()
        )
    };
    let b = start(b_key.clone(), &peer("a", &a_key, r#"["exec"]"#), &b_dir).await;
    let a = start(a_key, &peer("b", &b_key, "[]"), &a_dir).await;
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(loopback_addr(b.endpoint()));
    a.endpoint().address_lookup().unwrap().add(lookup);
    let socket = a_dir.path().join("d.sock");
    let x_ssh = x_ssh(a_dir.path());

    // Like greed: options, -T, and a script on stdin for `sh -s`.
    let out = run(
        &x_ssh,
        &socket,
        &[
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=15",
            "-T",
            "b",
            "sh",
            "-s",
        ],
        "echo hello from $((40+2))\nexit 3\n",
    )
    .await;
    assert_eq!(String::from_utf8_lossy(&out.stdout), "hello from 42\n");
    assert_eq!(out.status.code(), Some(3));

    // Like git: user@host and the command as one word. A daemon running as a normal user
    // runs everything as itself, and says so when asked for anyone else.
    let me = Account::current().unwrap().name;
    let out = run(
        &x_ssh,
        &socket,
        &["-p22", &format!("{me}@b"), "echo one word"],
        "",
    )
    .await;
    assert_eq!(String::from_utf8_lossy(&out.stdout), "one word\n");
    let out = run(&x_ssh, &socket, &["git@b", "true"], "").await;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(&format!("runs as {me}")), "{stderr}");

    // -n: the command reads nothing even when there is input.
    let out = run(&x_ssh, &socket, &["-n", "b", "cat; echo done"], "ignored\n").await;
    assert_eq!(String::from_utf8_lossy(&out.stdout), "done\n");

    // What it can't do fails with a pointer to what does it.
    let out = run(&x_ssh, &socket, &["-L", "8080:localhost:80", "b"], "").await;
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("starmole forward"));

    // -G is ssh's own question about its config, so ssh answers it.
    let out = run(&x_ssh, &socket, &["-F", "/dev/null", "-G", "b"], "").await;
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("hostname b\n"));
}
