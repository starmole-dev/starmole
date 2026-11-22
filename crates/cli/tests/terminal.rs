//! Drives the real `starmole shell` binary under a PTY, against two in-process daemons.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::SecretKey;
use iroh::address_lookup::MemoryLookup;
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use starmole_core::config::{Config, ConfigDir};
use starmole_core::testing::{bind_with, loopback_addr};
use starmole_daemon::{Daemon, bind_socket};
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

fn size(cols: u16, rows: u16) -> PtySize {
    PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    }
}

struct Keys(Box<dyn Write + Send>);

impl Keys {
    fn press(&mut self, bytes: &[u8]) {
        self.0.write_all(bytes).unwrap();
        self.0.flush().unwrap();
    }

    fn line(&mut self, line: &str) {
        self.press(format!("{line}\r").as_bytes());
    }
}

/// Collects PTY output on a thread so tests can wait for patterns.
struct Screen(Arc<Mutex<String>>);

impl Screen {
    fn new(mut reader: Box<dyn Read + Send>) -> Self {
        let text = Arc::new(Mutex::new(String::new()));
        let sink = text.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });
        Self(text)
    }

    async fn wait_for(&self, needle: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !self.0.lock().unwrap().contains(needle) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {needle:?}, screen:\n{}",
                self.0.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn interactive_shell() {
    // The remote login shell comes from the daemon's $SHELL. This binary has one test.
    unsafe { std::env::set_var("SHELL", "/bin/sh") };

    let (a_key, b_key) = (SecretKey::generate(), SecretKey::generate());
    let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let peer = |name: &str, key: &SecretKey, caps: &str| {
        format!(
            "[[peer]]\nname = \"{name}\"\nnode = \"{}\"\ncaps = {caps}\n",
            key.public()
        )
    };
    let b = start(b_key.clone(), &peer("a", &a_key, r#"["shell"]"#), &b_dir).await;
    let a = start(a_key, &peer("b", &b_key, "[]"), &a_dir).await;
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(loopback_addr(b.endpoint()));
    a.endpoint().address_lookup().unwrap().add(lookup);

    let pair = native_pty_system().openpty(size(80, 24)).unwrap();
    let mut cmd = CommandBuilder::new(env!("CARGO_BIN_EXE_starmole"));
    cmd.args([
        "--socket",
        a_dir.path().join("d.sock").to_str().unwrap(),
        "shell",
        "b",
    ]);
    cmd.env("TERM", "dumb");
    let mut child = pair.slave.spawn_command(cmd).unwrap();
    drop(pair.slave);
    let screen = Screen::new(pair.master.try_clone_reader().unwrap());
    let mut keys = Keys(pair.master.take_writer().unwrap());

    // Arithmetic in the commands keeps the echoed input from matching the output.
    keys.line("echo READY$((40+2))");
    screen.wait_for("READY42").await;

    keys.line("echo SIZE$(stty size | tr ' ' x)END");
    screen.wait_for("SIZE24x80END").await;

    // Resizing the local terminal reaches the remote PTY via SIGWINCH.
    pair.master.resize(size(120, 40)).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    keys.line("echo SIZE$(stty size | tr ' ' x)END");
    screen.wait_for("SIZE40x120END").await;

    // In raw mode Ctrl-C goes to the remote foreground job instead of killing `starmole`.
    keys.line("sleep 30");
    tokio::time::sleep(Duration::from_millis(300)).await;
    keys.press(b"\x03");
    keys.line("echo AFTER$((1+1))");
    screen.wait_for("AFTER2").await;

    keys.line("exit 3");
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.exit_code(), 3);
}
