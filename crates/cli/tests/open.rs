//! `starmole open --stdio` and `starmole services --json`: the real binary, run the way a
//! program like wrath runs it, against two in-process daemons.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use iroh::SecretKey;
use iroh::address_lookup::MemoryLookup;
use starmole::{Daemon, bind_socket};
use starmole_core::config::{Config, ConfigDir};
use starmole_core::testing::{bind_with, loopback_addr};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

struct Pair {
    _a: Daemon,
    b: Daemon,
    _b_dir: TempDir,
    a_dir: TempDir,
}

/// Starts daemons `a` and `b`, where `b` lets `a` open `service` and has the `[services]`
/// sections in `services`.
async fn pair(service: &str, services: &str) -> Pair {
    let (a_key, b_key) = (SecretKey::generate(), SecretKey::generate());
    let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let b_config = format!(
        "[[peer]]\nname = \"a\"\nnode = \"{}\"\ncaps = [\"service:{service}\"]\n{services}",
        a_key.public()
    );
    let a_config = format!(
        "[[peer]]\nname = \"b\"\nnode = \"{}\"\ncaps = []\n",
        b_key.public()
    );
    let b = start(b_key, &b_config, &b_dir).await;
    let a = start(a_key, &a_config, &a_dir).await;
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(loopback_addr(b.endpoint()));
    a.endpoint().address_lookup().unwrap().add(lookup);
    Pair {
        a_dir,
        b,
        _a: a,
        _b_dir: b_dir,
    }
}

/// Answers each connection with what it read, uppercased, once the other side is done.
async fn upper_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut got = Vec::new();
                tcp.read_to_end(&mut got).await.unwrap();
                tcp.write_all(&got.to_ascii_uppercase()).await.unwrap();
            });
        }
    });
    addr
}

/// Runs `starmole args` against the daemon on `socket`, feeding it `input`.
async fn run(socket: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_starmole"))
        .arg("--socket")
        .arg(socket)
        .args(args)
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

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[tokio::test]
async fn a_program_opens_a_service_over_stdio_and_asks_what_a_peer_offers() {
    let upper = upper_server().await;
    let pair = pair(
        "upper",
        &format!(
            "[services.upper]\nconnect = \"{upper}\"\n\
             [services.hidden]\nconnect = \"{upper}\"\n"
        ),
    )
    .await;
    let socket = pair.a_dir.path().join("d.sock");

    // Only what this machine may open is listed.
    let out = run(&socket, &["services", "b", "--json"], "").await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "{\"peer\":\"b\",\"services\":[\"upper\"]}\n");

    let out = run(&socket, &["services", "nobody", "--json"], "").await;
    assert!(!out.status.success());
    assert_eq!(stdout(&out), "");

    // stdin goes to the service, its answer comes back on stdout, and the end of stdin
    // reaches it as the end of the stream.
    let out = run(&socket, &["open", "--stdio", "b/upper"], "hello wrath").await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "HELLO WRATH");

    // A service it may not open, or that doesn't exist, fails before anything is sent.
    for target in ["b/hidden", "b/missing"] {
        let out = run(&socket, &["open", "--stdio", target], "hi").await;
        assert!(!out.status.success(), "{target}");
        assert!(stderr(&out).contains("doesn't offer"), "{}", stderr(&out));
    }

    // --stdio and --port are one or the other.
    let out = run(
        &socket,
        &["open", "--stdio", "--port", "9000", "b/upper"],
        "",
    )
    .await;
    assert!(!out.status.success());
}

#[tokio::test]
async fn a_stdio_stream_ends_when_the_far_daemon_stops() {
    // A service that answers once and then waits, as an agent following a switch does.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        tcp.write_all(b"started\n").await.unwrap();
        let mut rest = Vec::new();
        let _ = tcp.read_to_end(&mut rest).await;
    });
    let pair = pair("slow", &format!("[services.slow]\nconnect = \"{addr}\"\n")).await;

    // stdin stays open the whole time, as a program waiting for more output keeps it.
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_starmole"))
        .arg("--socket")
        .arg(pair.a_dir.path().join("d.sock"))
        .args(["open", "--stdio", "b/slow"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let _stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut first = [0u8; 8];
    stdout.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"started\n");

    pair.b.shutdown().await.unwrap();
    let exited = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait()).await;
    assert!(
        exited.is_ok(),
        "open --stdio kept running after the far daemon stopped"
    );
}
