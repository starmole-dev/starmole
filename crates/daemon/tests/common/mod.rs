//! Daemons in temporary directories, for the certificate and enrollment tests.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};

use iroh::SecretKey;
use iroh::address_lookup::MemoryLookup;
use starmole::admin::Admin;
use starmole::ipc::{self, Request, Response};
use starmole::{Builder, Daemon, bind_socket};
use starmole_core::cert::{self, Cert, CertBody, Chain, Claims, IssuerLimits, Member};
use starmole_core::config::{Config, ConfigDir};
use starmole_core::keyfile;
use starmole_core::network::NetworkId;
use starmole_core::testing::{bind_with, loopback_addr};
use starmole_proto_shell::channels::ClientForwards;
use starmole_proto_shell::exec::{self, ExecRequest};
use tempfile::TempDir;

pub struct Net {
    pub key: SecretKey,
    pub id: NetworkId,
}

impl Net {
    pub fn new() -> Self {
        Self::of(SecretKey::generate())
    }

    pub fn of(key: SecretKey) -> Self {
        let id = NetworkId::new(key.public());
        Self { key, id }
    }

    /// A member cert for `node`, valid for an hour.
    pub fn sign(&self, node: &SecretKey, tags: &[&str]) -> Chain {
        self.sign_named(node, "n", tags, 3_600)
    }

    /// An issuer cert for `node`, allowing `tags`, valid for a day.
    pub fn delegate(&self, node: &SecretKey, tags: &[&str]) -> Cert {
        let limits = IssuerLimits {
            max_ttl: 3_600,
            names: vec!["*".into()],
            tags: tags.iter().map(|t| t.to_string()).collect(),
            ..IssuerLimits::default()
        };
        let body = CertBody::new(
            self.id,
            self.key.public(),
            node.public(),
            cert::now() - 60,
            86_400,
            Claims::Issuer(limits),
        );
        Cert::sign(body, &self.key).unwrap()
    }

    pub fn sign_named(&self, node: &SecretKey, name: &str, tags: &[&str], ttl: u64) -> Chain {
        let member = Member {
            name: name.into(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            ..Member::default()
        };
        self.sign_member(node, member, ttl)
    }

    /// A member cert for `node` with `member`'s claims, valid for `ttl` seconds.
    pub fn sign_member(&self, node: &SecretKey, member: Member, ttl: u64) -> Chain {
        self.sign_member_at(node, member, cert::now() - 60, ttl)
    }

    /// As [`Net::sign_member`], issued at `issued`: of two for one name, the newer counts.
    pub fn sign_member_at(&self, node: &SecretKey, member: Member, issued: u64, ttl: u64) -> Chain {
        let body = CertBody::new(
            self.id,
            self.key.public(),
            node.public(),
            issued,
            ttl,
            Claims::Member(member),
        );
        Chain {
            member: Cert::sign(body, &self.key).unwrap(),
            issuer: None,
        }
    }
}

pub struct Node {
    pub key: SecretKey,
    pub daemon: Daemon,
    pub socket: PathBuf,
    pub dir: TempDir,
}

impl Node {
    pub fn id(&self) -> String {
        self.key.public().to_string()
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub async fn request(&self, request: &Request) -> anyhow::Result<Response> {
        ipc::request(&self.socket, request).await
    }
}

/// What to put in a node's config directory before its daemon starts.
#[derive(Default)]
pub struct Setup<'a> {
    pub config: String,
    pub cert: Option<&'a dyn Fn(&SecretKey) -> Chain>,
    /// Puts `network.key` in its directory, for [`admin`], and makes it an issuer with no
    /// limits, unless `issuer_cert` is given.
    pub network_key: Option<&'a SecretKey>,
    /// Makes the node an issuer by delegation; given the node's key.
    pub issuer_cert: Option<&'a dyn Fn(&SecretKey) -> Cert>,
    /// Adds protocols of its own before it starts.
    pub protocols: Option<Box<dyn FnOnce(Builder) -> Builder>>,
}

/// What `starmole net sign-issuer --any` signs: an issuer cert for `node` with no limits
/// but the lifetime of what it signs.
pub fn any_issuer(network_key: &SecretKey, node: &SecretKey) -> Cert {
    let all = || vec!["*".to_string()];
    let limits = IssuerLimits {
        max_ttl: 30 * 86_400,
        names: all(),
        tags: all(),
        groups: all(),
        users: true,
        nets: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
    };
    let body = CertBody::new(
        NetworkId::new(network_key.public()),
        network_key.public(),
        node.public(),
        cert::now() - 60,
        86_400,
        Claims::Issuer(limits),
    );
    Cert::sign(body, network_key).unwrap()
}

/// Signs with the network key in `node`'s config directory, as the CLI does.
pub async fn admin(node: &Node) -> Admin {
    Admin::open(&ConfigDir::new(node.path()), &node.socket)
        .await
        .unwrap()
}

/// Stops `node`'s daemon and starts a new one with the same key and directory.
pub async fn restart(node: Node) -> Node {
    let Node {
        key, daemon, dir, ..
    } = node;
    daemon.shutdown().await.unwrap();
    let socket = dir.path().join("restarted.sock");
    let listener = bind_socket(&socket).await.unwrap();
    let config_dir = ConfigDir::new(dir.path());
    let config = config_dir.load_config().unwrap();
    let daemon = Daemon::new(bind_with(key.clone()).await, config_dir, config);
    tokio::spawn(daemon.serve(listener));
    Node {
        key,
        daemon,
        socket,
        dir,
    }
}

pub async fn spawn(setup: Setup<'_>) -> Node {
    let key = SecretKey::generate();
    let dir = tempfile::tempdir().unwrap();
    if let Some(cert) = setup.cert {
        std::fs::write(dir.path().join("cert"), cert(&key).to_text()).unwrap();
    }
    if let Some(network_key) = setup.network_key {
        keyfile::write_new(&dir.path().join("network.key"), network_key).unwrap();
    }
    let issuer_cert = match (setup.issuer_cert, setup.network_key) {
        (Some(issuer_cert), _) => Some(issuer_cert(&key)),
        (None, Some(network_key)) => Some(any_issuer(network_key, &key)),
        (None, None) => None,
    };
    if let Some(cert) = issuer_cert {
        std::fs::write(dir.path().join("issuer.cert"), cert.to_issuer_text()).unwrap();
    }
    std::fs::write(dir.path().join("config.toml"), &setup.config).unwrap();
    let socket = dir.path().join("daemon.sock");
    let listener = bind_socket(&socket).await.unwrap();
    let builder = Builder::new(
        ConfigDir::new(dir.path()),
        Config::parse(&setup.config).unwrap(),
    );
    let builder = match setup.protocols {
        Some(add) => add(builder),
        None => builder,
    };
    let daemon = builder.spawn(bind_with(key.clone()).await);
    tokio::spawn(daemon.serve(listener));
    Node {
        key,
        daemon,
        socket,
        dir,
    }
}

/// A daemon in `net` with `cert` installed (if any) and `extra` appended to its config.
pub async fn start(net: &Net, cert: Option<&dyn Fn(&SecretKey) -> Chain>, extra: &str) -> Node {
    spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n{extra}", net.id),
        cert,
        ..Setup::default()
    })
    .await
}

/// A free port on loopback, never the same one twice. It's below the ones the system picks
/// for others, so no other test gets it before it's used.
pub fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(20_000);
    std::iter::repeat_with(|| NEXT.fetch_add(1, Ordering::Relaxed))
        .take(10_000)
        .find(|port| std::net::TcpListener::bind(("127.0.0.1", *port)).is_ok())
        .expect("a free port")
}

/// Lets `a` dial `b` over loopback without address lookup.
pub fn introduce(a: &Node, b: &Node) {
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(loopback_addr(b.daemon.endpoint()));
    a.daemon.endpoint().address_lookup().unwrap().add(lookup);
}

/// Runs `echo hi` on `peer` (name or id) through `from`'s daemon. Returns stdout or the
/// error.
pub async fn exec_on(from: &Node, peer: &str) -> anyhow::Result<Vec<u8>> {
    run_on(from.socket.clone(), peer.into(), "echo hi".into()).await
}

/// Runs `command` on `peer` through the daemon at `socket`. Returns stdout or the error.
pub async fn run_on(
    socket: std::path::PathBuf,
    peer: String,
    command: String,
) -> anyhow::Result<Vec<u8>> {
    let request = Request::OpenStream {
        peer,
        alpn: exec::ALPN.to_vec(),
    };
    let (response, stream) = ipc::call(&socket, &request).await?;
    if response != Response::StreamOpened {
        anyhow::bail!("{response:?}");
    }
    let (recv, send) = stream.into_split();
    let request = ExecRequest {
        command: vec![command],
        env: vec![],
        forwards: vec![],
        user: None,
    };
    let mut out = Vec::new();
    exec::run(
        recv,
        send,
        &request,
        &ClientForwards::none(),
        &b""[..],
        &mut out,
        &mut Vec::new(),
    )
    .await?;
    Ok(out)
}

/// Polls `exec_on(from, peer)` for a few seconds, until it works.
pub async fn eventually_exec(from: &Node, peer: &str) {
    let mut last = None;
    for _ in 0..50 {
        match exec_on(from, peer).await {
            Ok(out) => return assert_eq!(out, b"hi\n"),
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("exec on {peer} never worked: {:#}", last.unwrap());
}

/// Replaces `node`'s config with `config` and reloads it.
pub async fn reload(node: &Node, config: &str) {
    std::fs::write(node.path().join("config.toml"), config).unwrap();
    assert_eq!(
        node.request(&Request::Reload).await.unwrap(),
        Response::Reloaded
    );
}

/// What `node`'s daemon tells its user about being turned away by `peer`.
pub async fn why_refused(node: &Node, peer: &str) -> String {
    let request = Request::WhyRefused { peer: peer.into() };
    match node.request(&request).await.unwrap() {
        Response::Refused(why) => why,
        other => panic!("not turned away: {other:?}"),
    }
}

/// A TCP server on loopback that sends back whatever it gets.
pub async fn echo_server() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = tcp.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    addr
}
