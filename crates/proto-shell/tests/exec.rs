use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use iroh::SecretKey;
use iroh::protocol::Router;
use tailormesh_core::config::Config;
use tailormesh_core::framing::{read_frame, write_frame};
use tailormesh_core::policy::AllowlistPolicy;
use tailormesh_core::testing::{bind, bind_with, loopback_addr};
use tailormesh_proto_shell::ShellReply;
use tailormesh_proto_shell::exec::{
    ALPN, ExecClientFrame, ExecRequest, ExecServer, ExecServerFrame, run,
};

struct Harness {
    router: Router,
    client: iroh::Endpoint,
    conn: iroh::endpoint::Connection,
}

#[derive(Debug)]
struct Output {
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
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
            .accept(ALPN, ExecServer::new(policy))
            .spawn();
        let client = bind_with(client_key).await;
        let conn = client.connect(addr, ALPN).await.unwrap();
        Self {
            router,
            client,
            conn,
        }
    }

    async fn exec(&self, command: &[&str], stdin: Vec<u8>) -> Result<Output> {
        let (send, recv) = self.conn.open_bi().await?;
        let request = ExecRequest {
            command: command.iter().map(|s| s.to_string()).collect(),
            env: vec![
                ("LANG".into(), "C.UTF-8".into()),
                ("EVIL".into(), "1".into()),
            ],
        };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = run(
            recv,
            send,
            &request,
            std::io::Cursor::new(stdin),
            &mut stdout,
            &mut stderr,
        )
        .await?;
        Ok(Output {
            code,
            stdout,
            stderr,
        })
    }

    async fn shutdown(self) {
        self.conn.close(0u32.into(), b"done");
        self.client.close().await;
        self.router.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn stdout_stderr_and_exit_code_are_separate() {
    let h = Harness::new(r#"["shell"]"#).await;
    let out = h
        .exec(&["echo out; echo err >&2; exit 4"], vec![])
        .await
        .unwrap();
    assert_eq!(out.code, 4);
    assert_eq!(out.stdout, b"out\n");
    assert_eq!(out.stderr, b"err\n");
    h.shutdown().await;
}

#[tokio::test]
async fn arguments_are_joined_like_ssh() {
    let h = Harness::new(r#"["shell"]"#).await;
    let out = h.exec(&["echo", "a", "b"], vec![]).await.unwrap();
    assert_eq!(out.stdout, b"a b\n");
    h.shutdown().await;
}

#[tokio::test]
async fn binary_stdin_roundtrips_through_cat() {
    let h = Harness::new(r#"["shell"]"#).await;
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 % 256) as u8).collect();
    let out = h.exec(&["cat"], data.clone()).await.unwrap();
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout.len(), data.len());
    assert!(out.stdout == data);
    h.shutdown().await;
}

#[tokio::test]
async fn large_output_while_stdin_is_ignored() {
    // The command never reads stdin; output must still flow.
    let h = Harness::new(r#"["shell"]"#).await;
    let out = h
        .exec(&["head -c 5000000 /dev/zero"], vec![1; 4_000_000])
        .await
        .unwrap();
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout.len(), 5_000_000);
    h.shutdown().await;
}

#[tokio::test]
async fn sh_reading_its_script_from_stdin() {
    // How greed drives a remote: `sh -s` with the line on stdin.
    let h = Harness::new(r#"["shell"]"#).await;
    let out = h
        .exec(
            &["sh", "-s"],
            b"echo ready; read x; echo got:$x\nhello\n".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout, b"ready\ngot:hello\n");
    h.shutdown().await;
}

#[tokio::test]
async fn killed_command_reports_128_plus_signal() {
    let h = Harness::new(r#"["shell"]"#).await;
    let out = h.exec(&["kill -9 $$"], vec![]).await.unwrap();
    assert_eq!(out.code, 128 + 9);
    h.shutdown().await;
}

#[tokio::test]
async fn only_allowed_env_is_passed() {
    let h = Harness::new(r#"["shell"]"#).await;
    let out = h
        .exec(&["echo lang=$LANG evil=${EVIL:-unset}"], vec![])
        .await
        .unwrap();
    assert_eq!(out.stdout, b"lang=C.UTF-8 evil=unset\n");
    h.shutdown().await;
}

#[tokio::test]
async fn member_without_shell_cap_is_denied() {
    let h = Harness::new(r#"["forward"]"#).await;
    let err = h.exec(&["true"], vec![]).await.unwrap_err();
    assert!(err.to_string().contains("denied"), "{err}");
    h.shutdown().await;
}

#[tokio::test]
async fn hangup_kills_the_command() {
    let h = Harness::new(r#"["shell"]"#).await;
    let (mut send, mut recv) = h.conn.open_bi().await.unwrap();
    let request = ExecRequest {
        command: vec!["echo $$; exec sleep 60".into()],
        env: vec![],
    };
    write_frame(&mut send, &request).await.unwrap();
    let reply: ShellReply = read_frame(&mut recv).await.unwrap().unwrap();
    assert_eq!(reply, ShellReply::Ok);
    let Some(ExecServerFrame::Stdout(data)) = read_frame(&mut recv).await.unwrap() else {
        panic!("expected stdout");
    };
    let pid: u32 = String::from_utf8(data).unwrap().trim().parse().unwrap();
    let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
    assert!(proc.exists());

    send.finish().unwrap();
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
async fn connection_loss_kills_command_blocked_on_stdin() {
    // The command never reads stdin, so the server's stdin writer blocks once the pipe
    // fills. Losing the connection must still kill it.
    let h = Harness::new(r#"["shell"]"#).await;
    let (mut send, mut recv) = h.conn.open_bi().await.unwrap();
    let request = ExecRequest {
        command: vec!["echo $$; exec sleep 60".into()],
        env: vec![],
    };
    write_frame(&mut send, &request).await.unwrap();
    let reply: ShellReply = read_frame(&mut recv).await.unwrap().unwrap();
    assert_eq!(reply, ShellReply::Ok);
    let Some(ExecServerFrame::Stdout(data)) = read_frame(&mut recv).await.unwrap() else {
        panic!("expected stdout");
    };
    let pid: u32 = String::from_utf8(data).unwrap().trim().parse().unwrap();
    let proc = std::path::PathBuf::from(format!("/proc/{pid}"));

    let flood = tokio::spawn(async move {
        let chunk = ExecClientFrame::Stdin(vec![0; 64 * 1024]);
        for _ in 0..64 {
            if write_frame(&mut send, &chunk).await.is_err() {
                break;
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(proc.exists());

    h.conn.close(0u32.into(), b"gone");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while proc.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "pid {pid} still running"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    flood.abort();
    h.shutdown().await;
}
