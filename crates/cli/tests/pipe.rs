//! Output into a pipe that closes early ends `starmole` quietly, like other command-line tools.

use std::process::{Command, Stdio};

#[test]
fn closed_stdout_ends_without_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let x = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_starmole"));
        command.arg("--config-dir").arg(dir.path());
        command
    };
    assert!(x().arg("init").output().unwrap().status.success());

    // `starmole id | true`: the reader is gone before `starmole` writes.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = x()
        .arg("id")
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
}
