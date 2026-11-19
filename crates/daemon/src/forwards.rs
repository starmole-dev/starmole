//! Local listeners for the `forward` and `socks` entries of `[[peer]]` in config. Each
//! accepted connection becomes one `x/fwd/1` stream to the peer.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock, Weak};

use iroh::EndpointId;
use tailormesh_core::config::Config;
use tailormesh_proto_fwd::{forward_connection, socks};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

use crate::Inner;
use crate::ipc::ForwardStatus;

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
pub(crate) struct Spec {
    peer_name: String,
    peer: EndpointId,
    target: Target,
}

struct Listener {
    /// Shared with the accept task, so a changed target applies without rebinding.
    spec: Arc<RwLock<Spec>>,
    task: Option<JoinHandle<()>>,
    error: Option<String>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[derive(Default)]
pub(crate) struct Forwards(Mutex<BTreeMap<SocketAddr, Listener>>);

impl Forwards {
    /// The listeners `config` asks for, by local address.
    pub(crate) fn wanted(config: &Config) -> BTreeMap<SocketAddr, Spec> {
        config
            .peers
            .iter()
            .flat_map(|p| {
                let spec = move |target| Spec {
                    peer_name: p.name.clone(),
                    peer: p.node,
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
            .collect()
    }

    /// Makes the running listeners match `wanted`: stops removed ones, retargets changed
    /// ones in place, and binds new or previously failed ones.
    pub(crate) fn apply(&self, wanted: BTreeMap<SocketAddr, Spec>, inner: &Weak<Inner>) {
        let mut listeners = self.lock();
        listeners.retain(|addr, _| wanted.contains_key(addr));
        for (addr, spec) in wanted {
            if let Some(listener) = listeners.get_mut(&addr)
                && listener.task.is_some()
            {
                *listener.spec.write().expect("spec lock poisoned") = spec;
                continue;
            }
            let spec = Arc::new(RwLock::new(spec));
            let (task, error) = match bind(addr) {
                Ok(tcp) => {
                    tracing::info!(%addr, "forward listening");
                    let task = tokio::spawn(accept_loop(tcp, spec.clone(), inner.clone()));
                    (Some(task), None)
                }
                Err(e) => {
                    tracing::warn!(%addr, "forward not listening: {e}");
                    (None, Some(e.to_string()))
                }
            };
            listeners.insert(addr, Listener { spec, task, error });
        }
    }

    pub(crate) fn status(&self) -> Vec<ForwardStatus> {
        self.lock()
            .iter()
            .map(|(addr, listener)| {
                let spec = listener.spec.read().expect("spec lock poisoned");
                ForwardStatus {
                    listen: *addr,
                    peer: spec.peer_name.clone(),
                    target: spec.target.to_string(),
                    error: listener.error.clone(),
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

fn bind(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let std = std::net::TcpListener::bind(addr)?;
    std.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(std)
}

async fn accept_loop(
    listener: tokio::net::TcpListener,
    spec: Arc<RwLock<Spec>>,
    inner: Weak<Inner>,
) {
    while let Ok((tcp, _)) = listener.accept().await {
        let spec = spec.read().expect("spec lock poisoned").clone();
        let Some(inner) = inner.upgrade() else { return };
        tokio::spawn(async move {
            if let Err(e) = handle(tcp, &spec, &inner).await {
                tracing::debug!(peer = %spec.peer_name, target = %spec.target, "forward failed: {e:#}");
            }
        });
    }
}

async fn handle(tcp: TcpStream, spec: &Spec, inner: &Inner) -> anyhow::Result<()> {
    let open = || inner.open_forward_stream(spec.peer);
    match &spec.target {
        Target::Tcp { host, port } => forward_connection(tcp, open().await?, host, *port).await,
        Target::Socks => socks::serve_client(tcp, open).await,
    }
}
