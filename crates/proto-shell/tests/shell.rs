use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use iroh::SecretKey;
use iroh::protocol::Router;
use tailormesh_core::config::Config;
use tailormesh_core::framing::{read_frame, write_frame};
use tailormesh_core::policy::AllowlistPolicy;
use tailormesh_core::testing::{bind, bind_with, loopback_addr};
use tailormesh_proto_shell::channels::ClientForwards;
use tailormesh_proto_shell::client::session;
use tailormesh_proto_shell::server::ShellServer;
use tailormesh_proto_shell::{ALPN, ServerFrame, ShellReply, ShellRequest};
use tokio::sync::mpsc;

struct Harness {
    router: Router,
    client: iroh::Endpoint,
    conn: iroh::endpoint::Connection,
}

impl Harness {
    async fn new(caps: &str) -> Self {
        let client_key = SecretKey::generate();
        let config = Config::parse(&format!(
            "[[peer]]\nname = \"c\"\nnode = \"{}\"\ncaps = {caps}",
            client_key.public()
        ))
        .unwrap();
        let policy = Arc::new(AllowlistPolicy::from_config(&config));

        let server = bind().await;
        let addr = loopback_addr(&server);
        let router = Router::builder(server)
            .accept(ALPN, ShellServer::new(policy))
            .spawn();
        let client = bind_with(client_key).await;
        let conn = client.connect(addr, ALPN).await.unwrap();
        Self {
            router,
            client,
            conn,
        }
    }

    /// Runs `command` with `input` on stdin; returns (exit code, output).
    async fn run(
        &self,
        command: &str,
        input: &'static [u8],
        resizes: mpsc::Receiver<(u16, u16)>,
    ) -> Result<(i32, String)> {
        let (send, recv) = self.conn.open_bi().await?;
        let request = ShellRequest {
            term: "dumb".into(),
            cols: 100,
            rows: 40,
            env: vec![
                ("LANG".into(), "C.UTF-8".into()),
                ("EVIL".into(), "1".into()),
            ],
            command: Some(vec![command.into()]),
            forwards: vec![],
            user: None,
        };
        let mut output = Vec::new();
        let code = session(
            recv,
            send,
            &request,
            &ClientForwards::none(),
            input,
            &mut output,
            resizes,
        )
        .await?;
        Ok((code, String::from_utf8_lossy(&output).into_owned()))
    }

    async fn shutdown(self) {
        self.conn.close(0u32.into(), b"done");
        self.client.close().await;
        self.router.shutdown().await.unwrap();
    }
}

fn no_resizes() -> mpsc::Receiver<(u16, u16)> {
    mpsc::channel(1).1
}

#[tokio::test]
async fn runs_command_and_returns_exit_code() {
    let h = Harness::new(r#"["shell"]"#).await;
    let (code, out) = h
        .run("echo hello; exit 3", b"", no_resizes())
        .await
        .unwrap();
    assert_eq!(code, 3);
    assert!(out.contains("hello"), "{out:?}");
    h.shutdown().await;
}

#[tokio::test]
async fn forwards_stdin() {
    let h = Harness::new(r#"["shell"]"#).await;
    let (code, out) = h
        .run("read line; echo got:$line", b"abc\n", no_resizes())
        .await
        .unwrap();
    assert_eq!(code, 0);
    assert!(out.contains("got:abc"), "{out:?}");
    h.shutdown().await;
}

#[tokio::test]
async fn stdin_eof_reaches_the_command() {
    let h = Harness::new(r#"["shell"]"#).await;
    let (code, out) = h
        .run("cat; echo done", b"xyz\n", no_resizes())
        .await
        .unwrap();
    assert_eq!(code, 0);
    assert!(out.contains("done"), "{out:?}");
    h.shutdown().await;
}

#[tokio::test]
async fn pty_has_requested_size() {
    let h = Harness::new(r#"["shell"]"#).await;
    let (_, out) = h.run("stty size", b"", no_resizes()).await.unwrap();
    assert!(out.contains("40 100"), "{out:?}");
    h.shutdown().await;
}

#[tokio::test]
async fn resize_changes_pty_size() {
    let h = Harness::new(r#"["shell"]"#).await;
    let (tx, rx) = mpsc::channel(1);
    tx.send((132, 50)).await.unwrap();
    let (_, out) = h.run("sleep 0.3; stty size", b"", rx).await.unwrap();
    assert!(out.contains("50 132"), "{out:?}");
    h.shutdown().await;
}

#[tokio::test]
async fn only_allowed_env_is_passed() {
    let h = Harness::new(r#"["shell"]"#).await;
    let (_, out) = h
        .run(
            "echo lang=$LANG evil=${EVIL:-unset} term=$TERM",
            b"",
            no_resizes(),
        )
        .await
        .unwrap();
    assert!(out.contains("lang=C.UTF-8"), "{out:?}");
    assert!(out.contains("evil=unset"), "{out:?}");
    assert!(out.contains("term=dumb"), "{out:?}");
    h.shutdown().await;
}

#[tokio::test]
async fn member_without_shell_cap_is_denied() {
    let h = Harness::new(r#"["forward"]"#).await;
    let err = h.run("echo nope", b"", no_resizes()).await.unwrap_err();
    assert!(err.to_string().contains("denied"), "{err}");
    h.shutdown().await;
}

#[tokio::test]
async fn several_sessions_on_one_connection() {
    let h = Harness::new(r#"["shell"]"#).await;
    let (a, b) = tokio::join!(
        h.run("exit 1", b"", no_resizes()),
        h.run("exit 2", b"", no_resizes())
    );
    assert_eq!(a.unwrap().0, 1);
    assert_eq!(b.unwrap().0, 2);
    h.shutdown().await;
}

/// Starts `exec sleep 60` remotely, waits until it runs, then hangs up with `hang_up`
/// and checks the remote process is gone.
async fn assert_hangup_kills_shell(
    hang_up: impl FnOnce(&Harness, iroh::endpoint::SendStream, iroh::endpoint::RecvStream),
) {
    let h = Harness::new(r#"["shell"]"#).await;
    let (mut send, mut recv) = h.conn.open_bi().await.unwrap();
    let request = ShellRequest {
        term: "dumb".into(),
        cols: 80,
        rows: 24,
        env: vec![],
        command: Some(vec!["echo pid=$$; exec sleep 60".into()]),
        forwards: vec![],
        user: None,
    };
    write_frame(&mut send, &request).await.unwrap();
    let reply: ShellReply = read_frame(&mut recv).await.unwrap().unwrap();
    assert_eq!(reply, ShellReply::Ok);

    let mut out = String::new();
    let pid: u32 = loop {
        match read_frame(&mut recv).await.unwrap().unwrap() {
            ServerFrame::Data(data) => out.push_str(&String::from_utf8_lossy(&data)),
            ServerFrame::Exit(code) => panic!("exited early with {code}: {out:?}"),
            ServerFrame::Channel(msg) => panic!("unexpected channel message {msg:?}"),
        }
        if let Some(pid) = out
            .split("pid=")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|pid| pid.parse().ok())
        {
            break pid;
        }
    };
    let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
    assert!(proc.exists());

    hang_up(&h, send, recv);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while proc.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "pid {pid} still running"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.shutdown().await;
}

#[tokio::test]
async fn closing_the_stream_kills_the_shell() {
    assert_hangup_kills_shell(|_, mut send, recv| {
        send.finish().unwrap();
        drop(recv);
    })
    .await;
}

#[tokio::test]
async fn losing_the_connection_kills_the_shell() {
    assert_hangup_kills_shell(|h, _send, _recv| {
        h.conn.close(0u32.into(), b"gone");
    })
    .await;
}

mod support;

#[tokio::test]
async fn agent_is_forwarded_into_shell_sessions() {
    let agent = support::TestAgent::start();
    let h = Harness::new(r#"["shell"]"#).await;
    let (send, recv) = h.conn.open_bi().await.unwrap();
    let forwards = ClientForwards::agent(agent.socket().to_path_buf());
    let request = ShellRequest {
        term: "dumb".into(),
        cols: 80,
        rows: 24,
        env: vec![],
        command: Some(vec!["ssh-add -l".into()]),
        forwards: forwards.forwards().to_vec(),
        user: None,
    };
    let mut out = Vec::new();
    let code = session(
        recv,
        send,
        &request,
        &forwards,
        &b""[..],
        &mut out,
        no_resizes(),
    )
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&out);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(support::KEY_COMMENT), "{out}");
    h.shutdown().await;
}

#[tokio::test]
async fn exec_cap_does_not_grant_a_shell() {
    let h = Harness::new(r#"["exec"]"#).await;
    let err = h.run("echo nope", b"", no_resizes()).await.unwrap_err();
    assert!(err.to_string().contains("denied"), "{err}");
    h.shutdown().await;
}
