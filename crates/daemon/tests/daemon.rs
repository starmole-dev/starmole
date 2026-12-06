use std::path::{Path, PathBuf};
use std::time::Duration;

use iroh::SecretKey;
use iroh::address_lookup::MemoryLookup;
use starmole::audit::Entry;
use starmole::ipc::{self, Request, Response};
use starmole::{Daemon, bind_socket};
use starmole_core::audit::TARGET;
use starmole_core::config::{Config, ConfigDir};
use starmole_core::framing::{MAX_FRAME, read_frame, write_frame};
use starmole_core::testing::{bind_with, loopback_addr};
use starmole_proto_shell::ShellRequest;
use starmole_proto_shell::channels::ClientForwards;
use starmole_proto_shell::client::session;
use tempfile::TempDir;
use tokio::net::UnixStream;
use tokio::sync::mpsc;

struct Node {
    daemon: Daemon,
    dir: TempDir,
    socket: PathBuf,
}

/// Takes no events itself, but never tells a callsite it's unwanted for good: whether it's
/// wanted depends on the thread, as with [`record_into`].
struct Undecided;

impl tracing::Subscriber for Undecided {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        false
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, _: &tracing::Event<'_>) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

async fn start(key: SecretKey, config_toml: &str) -> Node {
    // Some subscriber everywhere, so an event first seen on a thread without one isn't cached
    // as unwanted and then skipped on a thread that records it ([`record_into`]).
    static GLOBAL: std::sync::Once = std::sync::Once::new();
    GLOBAL.call_once(|| {
        tracing::subscriber::set_global_default(Undecided).unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), config_toml).unwrap();
    let config_dir = ConfigDir::new(dir.path());
    let config = Config::parse(config_toml).unwrap();
    let socket = dir.path().join("daemon.sock");
    let listener = bind_socket(&socket).await.unwrap();

    let daemon = Daemon::new(bind_with(key).await, config_dir, config);
    tokio::spawn(daemon.serve(listener));
    Node {
        daemon,
        dir,
        socket,
    }
}

fn peer_toml(name: &str, key: &SecretKey, caps: &str) -> String {
    format!(
        "[[peer]]\nname = \"{name}\"\nnode = \"{}\"\ncaps = {caps}\n",
        key.public()
    )
}

/// Lets `a` dial `b` over loopback without address lookup.
fn introduce(a: &Node, b: &Node) {
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(loopback_addr(b.daemon.endpoint()));
    a.daemon.endpoint().address_lookup().unwrap().add(lookup);
}

/// A (client side) knows B as "b"; B allows A with `b_grants_a`.
async fn pair(b_grants_a: &str) -> (Node, Node) {
    let (a_key, b_key) = (SecretKey::generate(), SecretKey::generate());
    let b = start(b_key.clone(), &peer_toml("a", &a_key, b_grants_a)).await;
    let a = start(a_key, &peer_toml("b", &b_key, "[]")).await;
    introduce(&a, &b);
    (a, b)
}

fn ping(peer: &str, seq: u64) -> Request {
    Request::Ping {
        peer: peer.into(),
        seq,
    }
}

async fn open_shell_stream(socket: &Path) -> (Response, UnixStream) {
    let request = Request::OpenStream {
        peer: "b".into(),
        alpn: starmole_proto_shell::ALPN.to_vec(),
    };
    ipc::call(socket, &request).await.unwrap()
}

fn shell_request(command: &str) -> ShellRequest {
    ShellRequest {
        term: "dumb".into(),
        cols: 80,
        rows: 24,
        env: vec![],
        command: Some(vec![command.into()]),
        forwards: vec![],
        user: None,
    }
}

async fn status(socket: &Path) -> ipc::Status {
    let Response::Status(status) = ipc::request(socket, &Request::Status).await.unwrap() else {
        panic!()
    };
    *status
}

#[tokio::test]
async fn ping_through_daemon() {
    let (a, _b) = pair("[]").await;
    let response = ipc::request(&a.socket, &ping("b", 7)).await.unwrap();
    let Response::Pong { path, .. } = response else {
        panic!("{response:?}")
    };
    assert!(path.starts_with("direct"), "{path}");
}

#[tokio::test]
async fn status_lists_peers_and_connections() {
    let (a, b) = pair("[]").await;
    ipc::request(&a.socket, &ping("b", 1)).await.unwrap();

    let status = status(&a.socket).await;
    assert_eq!(status.node, a.daemon.endpoint().id());
    assert_eq!(status.peers.len(), 1);
    assert_eq!(status.peers[0].name.as_deref(), Some("b"));
    assert_eq!(status.peers[0].node, b.daemon.endpoint().id());
    assert!(status.peers[0].path.is_some());
}

#[tokio::test]
async fn status_shows_peers_that_connected_to_us() {
    let (a, b) = pair("[]").await;
    ipc::request(&a.socket, &ping("b", 1)).await.unwrap();

    let status = status(&b.socket).await;
    assert_eq!(status.peers.len(), 1);
    assert_eq!(status.peers[0].name.as_deref(), Some("a"));
    let path = status.peers[0].path.as_deref().unwrap_or_default();
    assert!(path.starts_with("direct"), "{path:?}");
    assert!(status.peers[0].rtt_micros.is_some());
}

#[tokio::test]
async fn shell_session_through_socket() {
    let (a, _b) = pair(r#"["shell"]"#).await;
    let (response, stream) = open_shell_stream(&a.socket).await;
    assert_eq!(response, Response::StreamOpened);

    let (recv, send) = stream.into_split();
    let request = shell_request("echo via-daemon; exit 5");
    let mut out = Vec::new();
    let code = session(
        recv,
        send,
        &request,
        &ClientForwards::none(),
        &b""[..],
        &mut out,
        mpsc::channel(1).1,
    )
    .await
    .unwrap();
    assert_eq!(code, 5);
    assert!(String::from_utf8_lossy(&out).contains("via-daemon"));
}

#[tokio::test]
async fn shell_denied_without_cap() {
    let (a, _b) = pair("[]").await;
    let (_, stream) = open_shell_stream(&a.socket).await;
    let (recv, send) = stream.into_split();
    let request = shell_request("true");
    let err = session(
        recv,
        send,
        &request,
        &ClientForwards::none(),
        &b""[..],
        Vec::new(),
        mpsc::channel(1).1,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("denied"), "{err}");
}

#[tokio::test]
async fn unknown_peer_is_an_error() {
    let (a, _b) = pair("[]").await;
    let err = ipc::request(&a.socket, &ping("nope", 1)).await.unwrap_err();
    assert!(err.to_string().contains("neither a known peer"), "{err}");
}

#[tokio::test]
async fn a_peer_resolves_by_the_start_of_its_id() {
    let (a, b) = pair("[]").await;
    let resolve = async |peer: String| ipc::request(&a.socket, &Request::Resolve { peer }).await;
    let b_id = b.daemon.endpoint().id();
    let short = b_id.to_string()[..10].to_string();

    for peer in [short.clone(), short.to_uppercase()] {
        let Response::Resolved { node } = resolve(peer).await.unwrap() else {
            panic!("not resolved");
        };
        assert_eq!(node, b_id);
    }
    let err = resolve(short[..5].into()).await.unwrap_err();
    assert!(err.to_string().contains("neither a known peer"), "{err}");
}

#[tokio::test]
async fn stranger_is_rejected_by_peer() {
    // B doesn't list A at all.
    let (a_key, b_key) = (SecretKey::generate(), SecretKey::generate());
    let b = start(b_key.clone(), "").await;
    let a = start(a_key, &peer_toml("b", &b_key, "[]")).await;
    introduce(&a, &b);

    assert!(ipc::request(&a.socket, &ping("b", 1)).await.is_err());
}

#[tokio::test]
async fn reload_picks_up_new_peers() {
    let (a, _b) = pair("[]").await;
    let extra = SecretKey::generate();
    let config = std::fs::read_to_string(a.dir.path().join("config.toml")).unwrap()
        + &peer_toml("c", &extra, "[]");
    std::fs::write(a.dir.path().join("config.toml"), config).unwrap();

    assert_eq!(
        ipc::request(&a.socket, &Request::Reload).await.unwrap(),
        Response::Reloaded
    );
    let status = status(&a.socket).await;
    assert!(status.peers.iter().any(|p| p.name.as_deref() == Some("c")));
}

#[tokio::test]
async fn reload_with_broken_config_keeps_old_one() {
    let (a, _b) = pair("[]").await;
    std::fs::write(a.dir.path().join("config.toml"), "[nope]").unwrap();
    assert!(ipc::request(&a.socket, &Request::Reload).await.is_err());
    assert_eq!(status(&a.socket).await.peers.len(), 1);
}

#[tokio::test]
async fn second_daemon_on_same_socket_is_refused() {
    let (a, _b) = pair("[]").await;
    let err = bind_socket(&a.socket).await.unwrap_err();
    assert!(err.to_string().contains("already listening"), "{err}");
}

#[tokio::test]
async fn stale_socket_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.sock");
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    assert!(path.exists());
    bind_socket(&path).await.unwrap();
}

#[tokio::test]
async fn bind_socket_sets_the_mode_of_a_directory_it_makes_only() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o751)).unwrap();
    bind_socket(&dir.path().join("s.sock")).await.unwrap();
    assert_eq!(mode(dir.path()), 0o751);

    let made = dir.path().join("run");
    bind_socket(&made.join("s.sock")).await.unwrap();
    assert_eq!(mode(&made), 0o700);
}

#[tokio::test]
async fn exec_through_socket() {
    use starmole_proto_shell::exec::{self, ExecRequest};

    let (a, _b) = pair(r#"["shell"]"#).await;
    let request = Request::OpenStream {
        peer: "b".into(),
        alpn: exec::ALPN.to_vec(),
    };
    let (response, stream) = ipc::call(&a.socket, &request).await.unwrap();
    assert_eq!(response, Response::StreamOpened);

    let (recv, send) = stream.into_split();
    let request = ExecRequest {
        command: vec!["tr a-z A-Z; exit 2".into()],
        env: vec![],
        forwards: vec![],
        user: None,
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = exec::run(
        recv,
        send,
        &request,
        &ClientForwards::none(),
        &b"piped\n"[..],
        &mut out,
        &mut err,
    )
    .await
    .unwrap();
    assert_eq!(code, 2);
    assert_eq!(out, b"PIPED\n");
}

#[tokio::test]
async fn peers_are_found_by_static_addrs() {
    let (a_key, b_key) = (SecretKey::generate(), SecretKey::generate());
    let b = start(b_key.clone(), &peer_toml("a", &a_key, "[]")).await;
    let b_addr = loopback_addr(b.daemon.endpoint())
        .addrs
        .into_iter()
        .next()
        .unwrap();
    let iroh::TransportAddr::Ip(b_addr) = b_addr else {
        panic!("ip address expected")
    };

    // No addrs yet: A can't find B (no lookup in tests).
    let a = start(a_key, &peer_toml("b", &b_key, "[]")).await;
    assert!(ipc::request(&a.socket, &ping("b", 1)).await.is_err());

    // Added on reload.
    let config = format!("{}addrs = [\"{b_addr}\"]\n", peer_toml("b", &b_key, "[]"));
    std::fs::write(a.dir.path().join("config.toml"), config).unwrap();
    ipc::request(&a.socket, &Request::Reload).await.unwrap();
    let response = ipc::request(&a.socket, &ping("b", 2)).await.unwrap();
    assert!(matches!(response, Response::Pong { .. }), "{response:?}");
}

/// The connection log entries `node`'s daemon returns.
async fn log_entries(node: &Node) -> Vec<Entry> {
    let (lines, _) = ipc::log(&node.socket, &Request::Log { limit: 100_000 })
        .await
        .unwrap();
    lines.iter().map(|l| Entry::from_json(l).unwrap()).collect()
}

/// Records connection log events into `node`'s config dir while the guard lives. The
/// test runtime is single-threaded, so the daemons' tasks see it too.
fn record_into(node: &Node) -> tracing::subscriber::DefaultGuard {
    use tracing_subscriber::layer::SubscriberExt;
    let recorder = starmole::audit::Recorder::new(node.dir.path()).layer();
    tracing::subscriber::set_default(tracing_subscriber::registry().with(recorder))
}

#[tokio::test]
async fn shell_sessions_are_logged() {
    let (a, b) = pair(r#"["shell"]"#).await;
    let _recording = record_into(&b);
    let (_, stream) = open_shell_stream(&a.socket).await;
    let (recv, send) = stream.into_split();
    let code = session(
        recv,
        send,
        &shell_request("exit 3"),
        &ClientForwards::none(),
        &b""[..],
        Vec::new(),
        mpsc::channel(1).1,
    )
    .await
    .unwrap();
    assert_eq!(code, 3);

    let entries = log_entries(&b).await;
    let a_id = a.daemon.endpoint().id().to_string();
    let start = entries
        .iter()
        .find(|e| e.event == "shell.start")
        .expect("start");
    assert_eq!(start.peer.as_deref(), Some(a_id.as_str()));
    assert_eq!(start.fields["command"], "exit 3");
    let end = entries
        .iter()
        .find(|e| e.event == "shell.end")
        .expect("end");
    assert_eq!(end.fields["code"], "3");
}

#[tokio::test]
async fn denials_are_logged() {
    let (a, b) = pair("[]").await;
    let _recording = record_into(&b);
    let (_, stream) = open_shell_stream(&a.socket).await;
    let (recv, send) = stream.into_split();
    let denied = session(
        recv,
        send,
        &shell_request("true"),
        &ClientForwards::none(),
        &b""[..],
        Vec::new(),
        mpsc::channel(1).1,
    )
    .await;
    assert!(denied.is_err());
    let entries = log_entries(&b).await;
    assert!(
        entries.iter().any(|e| e.event == "shell.denied"),
        "{entries:?}"
    );
}

#[tokio::test]
async fn following_the_log_gives_what_was_there_then_each_new_entry() {
    let (_a, b) = pair("[]").await;
    let _recording = record_into(&b);
    tracing::info!(target: TARGET, event = "before");

    let follow = Request::FollowLog { limit: 10 };
    let (lines, mut stream) = ipc::log(&b.socket, &follow).await.unwrap();
    let events = |lines: Vec<String>| {
        lines
            .iter()
            .map(|l| Entry::from_json(l).unwrap().event)
            .collect::<Vec<_>>()
    };
    assert_eq!(events(lines), ["before"]);

    tracing::info!(target: TARGET, event = "after");
    let next = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream))
        .await
        .expect("a new entry within the poll")
        .unwrap()
        .unwrap();
    let Response::Log(lines) = next else {
        panic!("{next:?}");
    };
    assert_eq!(events(lines), ["after"]);
}

#[tokio::test]
async fn a_log_bigger_than_one_message_comes_whole() {
    let (_a, b) = pair("[]").await;
    let field = "x".repeat(400);
    let mut text = String::new();
    for n in 0..5_000 {
        let entry = Entry {
            time: 1,
            event: format!("e{n}"),
            peer: None,
            fields: [("detail".to_string(), field.clone())].into(),
        };
        text += &entry.to_json();
        text.push('\n');
    }
    assert!(text.len() > MAX_FRAME);
    std::fs::write(b.dir.path().join(starmole::audit::FILE), text).unwrap();

    let entries = log_entries(&b).await;
    assert_eq!(entries.len(), 5_000);
    assert_eq!(entries[0].event, "e0");
    assert_eq!(entries[4_999].event, "e4999");
}

#[tokio::test]
async fn reload_closes_connections_of_removed_peers() {
    let (a, b) = pair("[]").await;
    ipc::request(&a.socket, &ping("b", 1)).await.unwrap();

    std::fs::write(b.dir.path().join("config.toml"), "").unwrap();
    let response = ipc::request(&b.socket, &Request::Reload).await.unwrap();
    assert_eq!(response, Response::Reloaded);
    assert!(ipc::request(&a.socket, &ping("b", 2)).await.is_err());
}

#[tokio::test]
async fn a_client_from_an_older_build_gets_no_answer_it_would_misread() {
    let node = start(SecretKey::generate(), "").await;
    let mut old = UnixStream::connect(&node.socket).await.unwrap();
    write_frame(&mut old, &Request::Status).await.unwrap();
    let hello: ipc::Hello = read_frame(&mut old).await.unwrap().unwrap();
    assert_eq!(hello, ipc::Hello::ours());
    assert!(read_frame::<_, Response>(&mut old).await.unwrap().is_none());
    // The daemon goes on answering clients that match it.
    status(&node.socket).await;
}

#[tokio::test]
async fn a_daemon_from_an_older_build_is_named_as_one() {
    let dir = TempDir::new().unwrap();
    let socket = dir.path().join("old.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // As a daemon before the check: one frame in, an error about it out.
        let _: Option<ipc::Hello> = read_frame(&mut stream).await.unwrap_or_default();
        let refusal = Response::Error("malformed frame".into());
        write_frame(&mut stream, &refusal).await.unwrap();
    });
    let error = ipc::request(&socket, &Request::Status)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("the daemon is from an older starmole"),
        "{error}"
    );
    assert!(error.contains("restart the daemon"), "{error}");
}
