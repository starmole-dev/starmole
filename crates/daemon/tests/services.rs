//! Services: things a machine offers peers by name, with who's asking passed along.

mod common;

use common::{Net, Node, echo_server, free_port, introduce, reload, start};
use starmole::ipc::{self, Request, Response};
use starmole::services;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

const LAPTOPS_GET_ECHO: &str = "[[allow]]\nfrom = [\"tag:laptop\"]\ncaps = [\"service:echo\"]\n";

async fn stream(from: &Node, peer: &Node) -> anyhow::Result<UnixStream> {
    let request = Request::OpenStream {
        peer: peer.id(),
        alpn: services::ALPN.to_vec(),
    };
    let (response, stream) = ipc::call(&from.socket, &request).await?;
    anyhow::ensure!(response == Response::StreamOpened, "{response:?}");
    Ok(stream)
}

async fn open(from: &Node, peer: &Node, name: &str) -> anyhow::Result<UnixStream> {
    let mut stream = stream(from, peer).await?;
    services::open(&mut stream, name).await?;
    Ok(stream)
}

async fn roundtrip(mut stream: UnixStream) -> Vec<u8> {
    stream.write_all(b"ping").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut back = Vec::new();
    stream.read_to_end(&mut back).await.unwrap();
    back
}

/// A server offering `services` (TOML under `[services]`) to laptops by `rules`, and a laptop.
async fn pair(services: &str, rules: &str) -> (Node, Node) {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        &format!("{rules}\n{services}"),
    )
    .await;
    let laptop = start(
        &net,
        Some(&|k| net.sign_named(k, "laptop", &["laptop"], 3_600)),
        "",
    )
    .await;
    introduce(&laptop, &server);
    (server, laptop)
}

#[tokio::test]
async fn a_member_with_the_cap_opens_a_service_by_name() {
    let echo = echo_server().await;
    let (server, laptop) = pair(
        &format!("[services.echo]\nconnect = \"{echo}\""),
        LAPTOPS_GET_ECHO,
    )
    .await;
    let stream = open(&laptop, &server, "echo").await.unwrap();
    assert_eq!(roundtrip(stream).await, b"ping");
}

#[tokio::test]
async fn without_the_cap_a_service_looks_the_same_as_one_that_doesnt_exist() {
    let echo = echo_server().await;
    let config =
        format!("[services.echo]\nconnect = \"{echo}\"\n[services.other]\nconnect = \"{echo}\"");
    let (server, laptop) = pair(&config, LAPTOPS_GET_ECHO).await;
    let denied = open(&laptop, &server, "other")
        .await
        .unwrap_err()
        .to_string();
    let missing = open(&laptop, &server, "nothing")
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(
        denied.replace("other", "X"),
        missing.replace("nothing", "X"),
        "{denied} / {missing}"
    );
    assert!(denied.contains("no service called other"), "{denied}");
}

#[tokio::test]
async fn the_list_only_has_what_the_asker_may_open() {
    let echo = echo_server().await;
    let config =
        format!("[services.echo]\nconnect = \"{echo}\"\n[services.other]\nconnect = \"{echo}\"");
    let (server, laptop) = pair(&config, LAPTOPS_GET_ECHO).await;
    let mut stream = stream(&laptop, &server).await.unwrap();
    assert_eq!(services::list(&mut stream).await.unwrap(), ["echo"]);
}

#[tokio::test]
async fn a_service_can_be_told_who_is_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let config = format!(
        "[services.app]\nconnect = \"{}\"\nidentity = true",
        path.display()
    );
    let (server, laptop) = pair(&config, LAPTOPS_GET_ECHO.replace("echo", "*").as_str()).await;
    let _stream = open(&laptop, &server, "app").await.unwrap();
    let (backend, _) = listener.accept().await.unwrap();
    let mut first = String::new();
    BufReader::new(backend).read_line(&mut first).await.unwrap();
    assert!(first.starts_with(r#"{"v":1,"node":"#), "{first}");
    let who: serde_json::Value = serde_json::from_str(&first).unwrap();
    assert_eq!(who["v"], starmole::services::IDENTITY_LINE_VERSION);
    assert_eq!(who["node"], laptop.id());
    assert_eq!(who["name"], "laptop");
    assert_eq!(who["tags"], serde_json::json!(["laptop"]));
}

#[tokio::test]
async fn a_service_that_isnt_running_says_so() {
    let free = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (server, laptop) = pair(
        &format!("[services.echo]\nconnect = \"{free}\""),
        LAPTOPS_GET_ECHO,
    )
    .await;
    let err = open(&laptop, &server, "echo")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("isn't running there"), "{err}");
}

#[tokio::test]
async fn services_added_on_reload_are_offered() {
    let echo = echo_server().await;
    let (server, laptop) = pair("", LAPTOPS_GET_ECHO).await;
    assert!(open(&laptop, &server, "echo").await.is_err());
    let config = std::fs::read_to_string(server.path().join("config.toml")).unwrap();
    reload(
        &server,
        &format!("{config}\n[services.echo]\nconnect = \"{echo}\"\n"),
    )
    .await;
    let stream = open(&laptop, &server, "echo").await.unwrap();
    assert_eq!(roundtrip(stream).await, b"ping");
}

#[tokio::test]
async fn a_machine_opens_its_own_services_by_the_same_rules() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let net = Net::new();
    let config = format!(
        "{}\n[services.app]\nconnect = \"{}\"\nidentity = true\n[services.hidden]\nconnect = \"{}\"",
        LAPTOPS_GET_ECHO.replace("echo", "app"),
        path.display(),
        path.display(),
    );
    let laptop = start(
        &net,
        Some(&|k| net.sign_named(k, "laptop", &["laptop"], 3_600)),
        &config,
    )
    .await;

    let mut list = stream(&laptop, &laptop).await.unwrap();
    assert_eq!(services::list(&mut list).await.unwrap(), ["app"]);
    assert!(open(&laptop, &laptop, "hidden").await.is_err());

    let _stream = open(&laptop, &laptop, "app").await.unwrap();
    let (backend, _) = listener.accept().await.unwrap();
    let mut first = String::new();
    BufReader::new(backend).read_line(&mut first).await.unwrap();
    let who: serde_json::Value = serde_json::from_str(&first).unwrap();
    assert_eq!(who["node"], laptop.id());
    assert_eq!(who["name"], "laptop");
}

/// A TCP server on loopback that sends `name` to whoever connects, and closes.
async fn says(name: &'static str) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let _ = tcp.write_all(name.as_bytes()).await;
        }
    });
    addr
}

/// Machines called and tagged as `names` say, each offering `app` to laptops, and a laptop keeping
/// `app` open on a local port from any of them. The laptop has seen their certificates.
async fn control_planes(names: &[(&'static str, &str)]) -> (Vec<Node>, Node, std::net::SocketAddr) {
    let net = Net::new();
    let rules = LAPTOPS_GET_ECHO.replace("echo", "app");
    let mut planes = Vec::new();
    for (name, tag) in names {
        let app = says(name).await;
        let config = format!("{rules}\n[services.app]\nconnect = \"{app}\"");
        let plane = start(
            &net,
            Some(&|k| net.sign_named(k, name, &[tag], 3_600)),
            &config,
        )
        .await;
        planes.push(plane);
    }
    let port = free_port();
    let laptop = start(
        &net,
        Some(&|k| net.sign_named(k, "laptop", &["laptop"], 3_600)),
        &format!("[open.app]\nlisten = \"{port}\"\nfrom = [\"tag:cp\"]\n"),
    )
    .await;
    for plane in &planes {
        introduce(&laptop, plane);
        let mut list = stream(&laptop, plane).await.unwrap();
        assert_eq!(services::list(&mut list).await.unwrap(), ["app"]);
    }
    (planes, laptop, ([127, 0, 0, 1], port).into())
}

async fn answer(addr: std::net::SocketAddr) -> String {
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut got = String::new();
    tcp.read_to_string(&mut got).await.unwrap();
    got
}

async fn open_status(laptop: &Node) -> starmole::ipc::ForwardStatus {
    match laptop.request(&Request::Status).await.unwrap() {
        Response::Status(status) => status.forwards.into_iter().next().unwrap(),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_open_service_stays_with_the_machine_that_answered() {
    let (_planes, laptop, addr) = control_planes(&[("cp1", "cp"), ("cp2", "cp")]).await;
    assert_eq!(answer(addr).await, "cp1");
    assert_eq!(answer(addr).await, "cp1");
    let status = open_status(&laptop).await;
    assert_eq!(status.peer, "cp1 (tag:cp)");
    assert_eq!(status.target, "service:app");
}

#[tokio::test]
async fn an_open_service_moves_on_when_its_machine_goes_away() {
    let (mut planes, laptop, addr) = control_planes(&[("cp1", "cp"), ("cp2", "cp")]).await;
    assert_eq!(answer(addr).await, "cp1");
    let cp1 = planes.remove(0);
    cp1.daemon.shutdown().await.unwrap();
    assert_eq!(answer(addr).await, "cp2");
    assert_eq!(open_status(&laptop).await.peer, "cp2 (tag:cp)");
}

#[tokio::test]
async fn an_open_service_moves_on_when_a_machine_stops_offering_it() {
    let (planes, _laptop, addr) = control_planes(&[("cp1", "cp"), ("cp2", "cp")]).await;
    let config = std::fs::read_to_string(planes[0].path().join("config.toml")).unwrap();
    let without = config.split("[services.app]").next().unwrap().to_string();
    reload(&planes[0], &without).await;
    assert_eq!(answer(addr).await, "cp2");
}

#[tokio::test]
async fn an_open_service_only_uses_the_machines_it_names() {
    let (mut planes, laptop, addr) = control_planes(&[("cp1", "cp"), ("other", "web")]).await;
    assert_eq!(answer(addr).await, "cp1");
    planes.remove(0).daemon.shutdown().await.unwrap();
    // Nothing else matches, so the connection is closed without data.
    assert_eq!(answer(addr).await, "");
    assert_eq!(open_status(&laptop).await.peer, "tag:cp");
}

#[tokio::test]
async fn an_open_service_reaches_a_peer_entry_by_its_node() {
    let net = Net::new();
    let app = says("vega").await;
    let vega = start(&net, None, "").await;
    let laptop = start(&net, None, "").await;
    let port = free_port();
    let entry = |name: &str, node: &Node, caps: &str| {
        format!(
            "[[peer]]\nname = \"{name}\"\nnode = \"{}\"\ncaps = [{caps}]\n",
            node.id()
        )
    };
    reload(
        &vega,
        &format!(
            "{}[services.app]\nconnect = \"{app}\"\n",
            entry("laptop", &laptop, "\"service:app\"")
        ),
    )
    .await;
    reload(
        &laptop,
        &format!(
            "{}[open.app]\nlisten = \"{port}\"\nfrom = [\"node:{}\"]\n",
            entry("vega", &vega, ""),
            vega.id()
        ),
    )
    .await;
    introduce(&laptop, &vega);
    assert_eq!(answer(([127, 0, 0, 1], port).into()).await, "vega");
    assert_eq!(
        open_status(&laptop).await.peer,
        format!("vega (node:{})", vega.id())
    );
}

#[tokio::test]
async fn an_open_stream_ends_when_the_rule_for_its_service_goes() {
    let echo = echo_server().await;
    let services =
        format!("[services.echo]\nconnect = \"{echo}\"\n[services.db]\nconnect = \"{echo}\"\n");
    let rules =
        |caps: &str| format!("[[allow]]\nfrom = [\"tag:laptop\"]\ncaps = [{caps}]\n{services}");
    let (server, laptop) = pair(&rules("\"service:echo\", \"service:db\""), "").await;
    let mut db = open(&laptop, &server, "db").await.unwrap();
    let kept = open(&laptop, &server, "echo").await.unwrap();

    let config = std::fs::read_to_string(server.path().join("config.toml")).unwrap();
    reload(&server, &config.replace(", \"service:db\"", "")).await;
    let ended = tokio::time::timeout(std::time::Duration::from_secs(10), db.read_u8()).await;
    assert!(ended.expect("still open").is_err());
    assert_eq!(roundtrip(kept).await, b"ping", "the other went with it");
}
