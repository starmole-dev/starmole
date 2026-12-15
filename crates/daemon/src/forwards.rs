//! Local listeners for the `forward` and `socks` entries of `[[peer]]` in config, and for
//! `[open.<name>]`. Each accepted connection becomes one `starmole/fwd/1` stream to the peer,
//! or one `starmole/svc/1` stream to a machine offering the service.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use anyhow::bail;
use iroh::EndpointId;
use iroh::endpoint::{RecvStream, SendStream};
use starmole_core::cert;
use starmole_core::config::{Config, Selector};
use starmole_proto_fwd::{forward_connection, socks};
use tokio::io::Join;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

use crate::Inner;
use crate::ipc::ForwardStatus;
use crate::services;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    Tcp { host: String, port: u16 },
    Socks,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Tcp { host, port } if host.contains(':') => write!(f, "[{host}]:{port}"),
            Target::Tcp { host, port } => write!(f, "{host}:{port}"),
            Target::Socks => f.write_str("socks"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Spec {
    /// Through the peer `node`, called `name` in config.
    Peer {
        name: String,
        node: EndpointId,
        target: Target,
    },
    /// Service `name`, from any of the machines `from` matches.
    Service { name: String, from: Vec<Selector> },
}

impl Spec {
    /// Who it goes to, for status: the peer, or which machines may answer.
    fn to(&self) -> String {
        match self {
            Spec::Peer { name, .. } => name.clone(),
            Spec::Service { from, .. } => selectors(from),
        }
    }

    fn target(&self) -> String {
        match self {
            Spec::Peer { target, .. } => target.to_string(),
            Spec::Service { name, .. } => format!("service:{name}"),
        }
    }
}

// First and longest wait between attempts to bind a busy port.
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);

/// How long a machine offering a service gets to answer before the next one is tried.
const ANSWER_WITHIN: Duration = Duration::from_secs(5);

struct Listener {
    /// Shared with the task, so a changed target applies without rebinding.
    spec: Arc<RwLock<Spec>>,
    /// Why the port isn't bound yet, while the task keeps trying.
    error: Arc<Mutex<Option<String>>>,
    /// For a service: the machine that answered last, tried first next time.
    using: Using,
    task: JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

type Using = Arc<Mutex<Option<(EndpointId, String)>>>;

#[derive(Default)]
pub(crate) struct Forwards(Mutex<BTreeMap<SocketAddr, Listener>>);

impl Forwards {
    /// The listeners `config` asks for, by local address.
    pub(crate) fn wanted(config: &Config) -> BTreeMap<SocketAddr, Spec> {
        config
            .peers
            .iter()
            .flat_map(|p| {
                let spec = move |target| Spec::Peer {
                    name: p.name.clone(),
                    node: p.node,
                    target,
                };
                p.forward
                    .iter()
                    .map(move |f| {
                        let target = Target::Tcp {
                            host: f.host.clone(),
                            port: f.port,
                        };
                        (f.listen, spec(target))
                    })
                    .chain(p.socks.map(|s| (s.0, spec(Target::Socks))))
            })
            .chain(config.open.iter().map(|(name, open)| {
                let spec = Spec::Service {
                    name: name.clone(),
                    from: open.from.clone(),
                };
                (open.listen.0, spec)
            }))
            .collect()
    }

    /// Makes the running listeners match `wanted`: stops removed ones, retargets changed
    /// ones in place, and starts new ones. A port that's taken is retried until it's free.
    pub(crate) fn apply(&self, wanted: BTreeMap<SocketAddr, Spec>, inner: &Weak<Inner>) {
        let mut listeners = self.lock();
        listeners.retain(|addr, _| wanted.contains_key(addr));
        for (addr, spec) in wanted {
            if let Some(listener) = listeners.get_mut(&addr) {
                let mut current = listener.spec.write().expect("spec lock poisoned");
                if *current != spec {
                    *current = spec;
                    *listener.using.lock().expect("using lock poisoned") = None;
                }
                continue;
            }
            let spec = Arc::new(RwLock::new(spec));
            // The first attempt happens here, so status shows a busy port right away.
            let first =
                bind(addr).inspect_err(|e| tracing::warn!(%addr, "forward not listening yet: {e}"));
            let error = Arc::new(Mutex::new(first.as_ref().err().map(ToString::to_string)));
            let using = Using::default();
            let task = tokio::spawn(serve(
                addr,
                first.ok(),
                spec.clone(),
                using.clone(),
                error.clone(),
                inner.clone(),
            ));
            let listener = Listener {
                spec,
                error,
                using,
                task,
            };
            listeners.insert(addr, listener);
        }
    }

    pub(crate) fn status(&self) -> Vec<ForwardStatus> {
        self.lock()
            .iter()
            .map(|(addr, listener)| {
                let spec = listener.spec.read().expect("spec lock poisoned");
                let using = listener.using.lock().expect("using lock poisoned");
                let peer = match using.as_ref() {
                    Some((_, name)) => format!("{name} ({})", spec.to()),
                    None => spec.to(),
                };
                ForwardStatus {
                    listen: *addr,
                    peer,
                    target: spec.target(),
                    error: listener.error.lock().expect("error lock poisoned").clone(),
                }
            })
            .collect()
    }

    pub(crate) fn stop_all(&self) {
        self.lock().clear();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<SocketAddr, Listener>> {
        self.0.lock().expect("forwards lock poisoned")
    }
}

/// Accepts on `addr`, binding it first if `bound` is `None`, and retrying while the port
/// is taken.
async fn serve(
    addr: SocketAddr,
    bound: Option<tokio::net::TcpListener>,
    spec: Arc<RwLock<Spec>>,
    using: Using,
    error: Arc<Mutex<Option<String>>>,
    inner: Weak<Inner>,
) {
    let tcp = match bound {
        Some(tcp) => tcp,
        None => {
            let mut delay = RETRY_MIN;
            loop {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(RETRY_MAX);
                match bind(addr) {
                    Ok(tcp) => break tcp,
                    Err(e) => *error.lock().expect("error lock poisoned") = Some(e.to_string()),
                }
            }
        }
    };
    *error.lock().expect("error lock poisoned") = None;
    tracing::info!(%addr, "forward listening");
    accept_loop(tcp, spec, using, inner).await;
}

fn bind(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let std = std::net::TcpListener::bind(addr)?;
    std.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(std)
}

async fn accept_loop(
    listener: tokio::net::TcpListener,
    spec: Arc<RwLock<Spec>>,
    using: Using,
    inner: Weak<Inner>,
) {
    while let Ok((tcp, _)) = listener.accept().await {
        let spec = spec.read().expect("spec lock poisoned").clone();
        let Some(inner) = inner.upgrade() else { return };
        let using = using.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(tcp, &spec, &using, &inner).await {
                tracing::debug!(to = %spec.to(), target = %spec.target(), "forward failed: {e:#}");
            }
        });
    }
}

async fn handle(
    mut tcp: TcpStream,
    spec: &Spec,
    using: &Using,
    inner: &Inner,
) -> anyhow::Result<()> {
    match spec {
        Spec::Peer { node, target, .. } => {
            let open = || inner.open_forward_stream(*node);
            match target {
                Target::Tcp { host, port } => {
                    forward_connection(tcp, open().await?, host, *port).await
                }
                Target::Socks => socks::serve_client(tcp, open).await,
            }
        }
        Spec::Service { name, from } => {
            let mut stream = open_service(inner, name, from, using).await?;
            tokio::io::copy_bidirectional(&mut tcp, &mut stream).await?;
            Ok(())
        }
    }
}

/// Opens service `name` on one of the machines `from` matches: the one that answered last
/// first, if it still matches, then the others by name. Each gets [`ANSWER_WITHIN`] to answer.
async fn open_service(
    inner: &Inner,
    name: &str,
    from: &[Selector],
    using: &Using,
) -> anyhow::Result<Join<RecvStream, SendStream>> {
    let mut machines = machines(inner, from);
    if machines.is_empty() {
        bail!(
            "no machine this one knows of matches {} for {name}",
            selectors(from)
        );
    }
    let last = using
        .lock()
        .expect("using lock poisoned")
        .as_ref()
        .map(|(node, _)| *node);
    machines.sort_by_cached_key(|(node, machine)| (last != Some(*node), machine.clone()));
    let mut failed = Vec::new();
    for (node, machine) in machines {
        let attempt = async {
            let conn = inner.connection(node, services::ALPN).await?;
            let (send, recv) = conn.open_bi().await?;
            let mut stream = tokio::io::join(recv, send);
            services::open(&mut stream, name).await?;
            anyhow::Ok(stream)
        };
        let answered = tokio::time::timeout(ANSWER_WITHIN, attempt)
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer within {ANSWER_WITHIN:?}")));
        match answered {
            Ok(stream) => {
                if !failed.is_empty() {
                    tracing::warn!(service = %name, %machine, "using another machine: {}", failed.join("; "));
                }
                *using.lock().expect("using lock poisoned") = Some((node, machine));
                return Ok(stream);
            }
            Err(e) => failed.push(format!("{machine} {e:#}")),
        }
    }
    *using.lock().expect("using lock poisoned") = None;
    bail!("no machine answered for {name}: {}", failed.join("; "))
}

/// The machines other than this one that `from` matches, with their names: by certificate,
/// and `node:` selectors for machines with no certificate, as `[[peer]]` entries let in.
fn machines(inner: &Inner, from: &[Selector]) -> Vec<(EndpointId, String)> {
    let mut machines = inner.policy.cache.matching(from, cert::now());
    let config = inner.config.read().expect("config lock poisoned");
    for selector in from {
        if let Selector::Node(node) = selector
            && !machines.iter().any(|(n, _)| n == node)
        {
            let name = config
                .peers
                .iter()
                .find(|p| p.node == *node)
                .map_or_else(|| node.fmt_short().to_string(), |p| p.name.clone());
            machines.push((*node, name));
        }
    }
    let own = inner.endpoint.id();
    machines.retain(|(node, _)| *node != own);
    machines
}

/// `tag:cp,name:vega`.
fn selectors(from: &[Selector]) -> String {
    let from: Vec<String> = from.iter().map(ToString::to_string).collect();
    from.join(",")
}
