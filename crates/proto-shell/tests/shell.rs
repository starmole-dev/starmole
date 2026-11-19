use std::sync::Arc;

use anyhow::Result;
use iroh::SecretKey;
use iroh::protocol::Router;
use tailormesh_core::config::Config;
use tailormesh_core::policy::AllowlistPolicy;
use tailormesh_core::testing::{bind, bind_with, loopback_addr};
use tailormesh_proto_shell::client::session;
use tailormesh_proto_shell::server::ShellServer;
use tailormesh_proto_shell::{ALPN, ShellRequest};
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
        };
        let mut output = Vec::new();
        let code = session(recv, send, &request, input, &mut output, resizes).await?;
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
