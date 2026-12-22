mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use common::Slow;
use iroh::endpoint::Connection;
use iroh::protocol::Router;
use iroh::{EndpointId, SecretKey};
use starmole_core::config::Config;
use starmole_core::framing::{read_frame, write_frame};
use starmole_core::policy::{AllowlistPolicy, Capability, Policy};
use starmole_core::testing::{bind, bind_with, loopback_addr};
use starmole_proto_shell::ShellReply;
use starmole_proto_shell::channels::ClientForwards;
use starmole_proto_shell::exec::{
    ALPN, ExecClientFrame, ExecRequest, ExecServer, ExecServerFrame, run,
};
use tokio::task::JoinSet;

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

/// Allows what the config does until `over` is set, and nothing after.
#[derive(Debug)]
struct Until {
    config: AllowlistPolicy,
    over: Arc<AtomicBool>,
}

impl Policy for Until {
    fn is_member(&self, peer: &EndpointId) -> bool {
        self.config.is_member(peer)
    }

    fn authorize(&self, peer: &EndpointId, cap: &Capability) -> bool {
        !self.over.load(Ordering::Relaxed) && self.config.authorize(peer, cap)
    }

    fn users(&self, peer: &EndpointId, cap: &Capability) -> Vec<String> {
        self.config.users(peer, cap)
    }
}

impl Harness {
    async fn new(caps: &str) -> Self {
        Self::until(caps, Arc::default()).await
    }

    async fn until(caps: &str, over: Arc<AtomicBool>) -> Self {
        let client_key = SecretKey::generate();
        let config = Config::parse(&format!(
            "[[peer]]\nname = \"c\"\nnode = \"{}\"\ncaps = {caps}",
            client_key.public()
        ))
        .unwrap();
        let config = AllowlistPolicy::from_config(&config);
        let policy = Arc::new(Until { config, over });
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
        self.exec_with(command, stdin, &ClientForwards::none())
            .await
    }

    async fn exec_with(
        &self,
        command: &[&str],
        stdin: Vec<u8>,
        forwards: &ClientForwards,
    ) -> Result<Output> {
        let (send, recv) = self.conn.open_bi().await?;
        let request = ExecRequest {
            command: command.iter().map(|s| s.to_string()).collect(),
            env: vec![
                ("LANG".into(), "C.UTF-8".into()),
                ("EVIL".into(), "1".into()),
            ],
            forwards: forwards.forwards().to_vec(),
            user: None,
        };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = run(
            recv,
            send,
            &request,
            forwards,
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
    // How greed drives a remote: a shell reading its script from stdin. bash, since dash
    // reads ahead and would take the line meant for `read` as part of the script.
    let h = Harness::new(r#"["shell"]"#).await;
    let out = h
        .exec(
            &["bash", "-s"],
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
async fn member_without_exec_or_shell_cap_is_denied() {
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
        forwards: vec![],
        user: None,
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
async fn hangup_kills_what_the_command_started_too() {
    let h = Harness::new(r#"["shell"]"#).await;
    let (mut send, mut recv) = h.conn.open_bi().await.unwrap();
    let request = ExecRequest {
        command: vec!["sleep 60 & echo $!; wait".into()],
        env: vec![],
        forwards: vec![],
        user: None,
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
            "background pid {pid} still running"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.shutdown().await;
}

/// A client that has stopped reading has the server waiting to write to it.
#[tokio::test]
async fn a_command_ends_with_the_right_to_it_even_if_nobody_reads_its_output() {
    let over = Arc::new(AtomicBool::new(false));
    let h = Harness::until(r#"["exec"]"#, over.clone()).await;
    let (mut send, mut recv) = h.conn.open_bi().await.unwrap();
    let request = ExecRequest {
        command: vec!["echo $$; exec yes".into()],
        env: vec![],
        forwards: vec![],
        user: None,
    };
    write_frame(&mut send, &request).await.unwrap();
    let reply: ShellReply = read_frame(&mut recv).await.unwrap().unwrap();
    assert_eq!(reply, ShellReply::Ok);
    let Some(ExecServerFrame::Stdout(data)) = read_frame(&mut recv).await.unwrap() else {
        panic!("expected stdout");
    };
    let text = String::from_utf8(data).unwrap();
    let pid: u32 = text.lines().next().unwrap().parse().unwrap();
    let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(proc.exists());

    over.store(true, Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(10);
    while proc.exists() {
        assert!(Instant::now() < deadline, "pid {pid} still running");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop((send, recv));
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
        forwards: vec![],
        user: None,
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

mod support;

#[tokio::test]
async fn agent_is_forwarded() {
    let agent = support::TestAgent::start();
    let h = Harness::new(r#"["shell"]"#).await;
    let forwards = ClientForwards::agent(agent.socket().to_path_buf());
    let out = h
        .exec_with(&["ssh-add -l"], vec![], &forwards)
        .await
        .unwrap();
    assert_eq!(out.code, 0, "{}", String::from_utf8_lossy(&out.stderr));
    let listing = String::from_utf8(out.stdout).unwrap();
    assert!(listing.contains(support::KEY_COMMENT), "{listing}");
    h.shutdown().await;
}

#[tokio::test]
async fn agent_handles_concurrent_connections() {
    let agent = support::TestAgent::start();
    let h = Harness::new(r#"["shell"]"#).await;
    let forwards = ClientForwards::agent(agent.socket().to_path_buf());
    let script = "for i in 1 2 3 4 5 6 7 8; do ssh-add -l > /dev/null & done; \
                  fails=0; for job in $(jobs -p); do wait $job || fails=$((fails+1)); done; \
                  echo fails=$fails";
    let out = h.exec_with(&[script], vec![], &forwards).await.unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "fails=0");
    h.shutdown().await;
}

#[tokio::test]
async fn agent_socket_is_removed_after_the_command() {
    let agent = support::TestAgent::start();
    let h = Harness::new(r#"["shell"]"#).await;
    let forwards = ClientForwards::agent(agent.socket().to_path_buf());
    let out = h
        .exec_with(&["echo $SSH_AUTH_SOCK"], vec![], &forwards)
        .await
        .unwrap();
    let remote_socket = std::path::PathBuf::from(String::from_utf8(out.stdout).unwrap().trim());
    assert!(remote_socket.ends_with("agent.sock"), "{remote_socket:?}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while remote_socket.exists() {
        assert!(tokio::time::Instant::now() < deadline, "socket left behind");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    h.shutdown().await;
}

#[tokio::test]
async fn unreachable_local_agent_fails_remotely_without_ending_the_session() {
    let h = Harness::new(r#"["shell"]"#).await;
    let forwards = ClientForwards::agent("/nonexistent/agent.sock".into());
    let out = h
        .exec_with(&["ssh-add -l; echo still-here"], vec![], &forwards)
        .await
        .unwrap();
    assert_eq!(out.code, 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("still-here"));
    h.shutdown().await;
}

#[tokio::test]
async fn no_agent_socket_without_forwarding() {
    let h = Harness::new(r#"["shell"]"#).await;
    let out = h
        .exec(
            &["case \"$SSH_AUTH_SOCK\" in */starmole-agent-*) echo forwarded;; *) echo none;; esac"],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(out.stdout, b"none\n");
    h.shutdown().await;
}

#[tokio::test]
async fn exec_cap_alone_is_enough() {
    let h = Harness::new(r#"["exec"]"#).await;
    let out = h.exec(&["echo", "hi"], vec![]).await.unwrap();
    assert_eq!(out.stdout, b"hi\n");
    h.shutdown().await;
}

/// Runs `command`, taking its output with `stdout`. Returns the exit code and how many bytes
/// came.
async fn exec_into(conn: Connection, command: String, mut stdout: Slow) -> (i32, usize) {
    let (send, recv) = conn.open_bi().await.unwrap();
    let request = ExecRequest {
        command: vec![command],
        env: vec![],
        forwards: vec![],
        user: None,
    };
    let none = ClientForwards::none();
    let (stdin, stderr) = (tokio::io::empty(), tokio::io::sink());
    let code = run(recv, send, &request, &none, stdin, &mut stdout, stderr)
        .await
        .unwrap();
    (code, stdout.taken)
}

/// The command is done long before its output has been taken.
#[tokio::test]
async fn a_slow_reader_gets_all_the_output() {
    let h = Harness::new(r#"["shell"]"#).await;
    let mut runs = JoinSet::new();
    for (size, pause, rate) in [
        (2_200_000, 4, 1e9),
        (2_800_000, 4, 1e9),
        (3_400_000, 4, 1e9),
        (2_500_000, 0, 5e5),
        (4_000_000, 0, 8e5),
    ] {
        let command = format!("head -c {size} /dev/zero; exit 3");
        let out = Slow::new(Duration::from_secs(pause), rate);
        let run = exec_into(h.conn.clone(), command, out);
        runs.spawn(async move { assert_eq!(run.await, (3, size)) });
    }
    runs.join_all().await;
    h.shutdown().await;
}

/// What a command leaves running doesn't keep the session open, whatever it prints.
#[tokio::test]
async fn the_session_ends_soon_after_the_command() {
    let h = Harness::new(r#"["shell"]"#).await;
    for left_running in [
        "sleep 20",
        "while sleep 0.1; do echo x; done",
        "timeout 20 yes",
    ] {
        let command = format!("({left_running}) & sleep 0.2; exit 3");
        let out = Slow::new(Duration::ZERO, 1e9);
        let started = Instant::now();
        assert_eq!(exec_into(h.conn.clone(), command, out).await.0, 3);
        let took = started.elapsed();
        assert!(took < Duration::from_secs(4), "{left_running}: {took:?}");
    }
    h.shutdown().await;
}
