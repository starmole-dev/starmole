//! A starmole node: the daemon behind `starmole daemon`, which owns the iroh endpoint, serves
//! protocols to peers and opens streams for the CLI over a Unix socket. Other programs can
//! be nodes too, with protocols of their own: see [`Builder`].

mod accept;
pub mod admin;
pub mod audit;
#[cfg(target_os = "linux")]
pub mod caps;
mod enrollment;
mod exchange;
mod firewall;
mod forwards;
mod health;
pub mod ipc;
pub mod services;
mod tun;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
pub use iroh;
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::{
    ConnectOptions, Connection, ConnectionError, RecvStream, SendStream, WeakConnectionHandle,
};
use iroh::protocol::{DynProtocolHandler, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use starmole_core::addr::overlay_addr;
use starmole_core::cert::{self, Chain, Claims, Member, Revocations};
use starmole_core::config::{AddressLookup, DaemonConfig, ExchangeConfig};
pub use starmole_core::config::{Config, ConfigDir};
use starmole_core::congestion::Congestion;
use starmole_core::echo::{self, Echo, PathKind};
use starmole_core::enroll;
use starmole_core::framing::{MAX_FRAME, read_frame, write_frame};
use starmole_core::guard::{CLOSE_NOT_ALLOWED, Guarded};
use starmole_core::identity::Credential;
pub use starmole_core::identity::Identity;
use starmole_core::install;
use starmole_core::membership::{self, Membership, SyncHandler, SyncTask};
use starmole_core::network::NetworkId;
pub use starmole_core::policy::Capability;
use starmole_core::policy::{AllowlistPolicy, CertCache, CertPolicy, Policy};
use starmole_core::portmap::{self, PortMap};
use starmole_core::public_addrs;
use starmole_core::reach::{self, Reach};
use starmole_core::{endpoint, keyfile, limits};
use starmole_proto_fwd::ForwardServer;
use starmole_proto_shell::account::Account;
use starmole_proto_shell::exec::ExecServer;
use starmole_proto_shell::server::ShellServer;
use starmole_proto_tun::engine::Peer;
use tokio::io::{AsyncReadExt, AsyncWriteExt, Join};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;

use crate::accept::{Acceptor, Hooks};
use crate::exchange::ExchangeServer;
use crate::forwards::Forwards;
use crate::ipc::{PeerStatus, Request, Response, Status};
use crate::services::{ServiceServer, Services};
use crate::tun::Tun;

const DIAL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a peer has to say what its network is like.
const REACH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a connection may go unheard before a new one is dialed next to it.
const QUIET: Duration = Duration::from_secs(1);
/// How long a connection that answered counts as working.
const HEARD_FOR: Duration = Duration::from_secs(1);
/// How long the first dial gets after a connection to the same peer timed out.
const REDIAL: Duration = Duration::from_secs(3);
/// Longest wait between looks at whether an answer arrived.
const ANSWER_POLL: Duration = Duration::from_millis(20);
/// A connection that takes this long to open is logged.
const SLOW_DIAL: Duration = Duration::from_secs(3);
/// How long the far end of a local client's stream may say nothing before that's logged.
/// Shorter than shell and exec clients wait, so the log has it when they give up.
const SILENCE: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a network key command waits for this node to hear from other members first. Less
/// when it has a revocation list or policy to build on.
const CATCH_UP: Duration = Duration::from_secs(5);
/// Wait before accepting on the socket again after it failed.
const ACCEPT_RETRY: Duration = Duration::from_millis(200);
/// Connections one local user may have open on the socket, root and the daemon's own user
/// aside.
const IPC_PER_USER: usize = 32;
/// How often `starmole log --follow` looks for new entries.
const FOLLOW_POLL: Duration = Duration::from_millis(500);
/// The fewest hex digits of a node id that name it, where one node is meant. `starmole status`
/// shows ten.
const SHORT_ID_MIN: usize = 6;

/// The `[[peer]]` allowlist and the `[[allow]]` certificate policy, swapped on reload.
/// A peer gets whatever either grants, unless its key was revoked for good.
#[derive(Debug)]
pub struct SharedPolicy {
    allowlist: RwLock<AllowlistPolicy>,
    certs: RwLock<CertPolicy>,
    cache: Arc<CertCache>,
}

impl SharedPolicy {
    fn new(config: &Config, cache: Arc<CertCache>) -> Self {
        Self {
            allowlist: RwLock::new(AllowlistPolicy::from_config(config)),
            certs: RwLock::new(CertPolicy::from_config(config, cache.clone())),
            cache,
        }
    }

    fn set(&self, config: &Config) {
        *self.allowlist.write().expect("policy lock poisoned") =
            AllowlistPolicy::from_config(config);
        *self.certs.write().expect("policy lock poisoned") =
            CertPolicy::from_config(config, self.cache.clone());
    }
}

impl Policy for SharedPolicy {
    fn is_member(&self, peer: &EndpointId) -> bool {
        if self.cache.is_blocked(peer) {
            return false;
        }
        self.allowlist
            .read()
            .expect("policy lock poisoned")
            .is_member(peer)
            || self
                .certs
                .read()
                .expect("policy lock poisoned")
                .is_member(peer)
    }

    fn authorize(&self, peer: &EndpointId, cap: &Capability) -> bool {
        if self.cache.is_blocked(peer) {
            return false;
        }
        self.allowlist
            .read()
            .expect("policy lock poisoned")
            .authorize(peer, cap)
            || self
                .certs
                .read()
                .expect("policy lock poisoned")
                .authorize(peer, cap)
    }

    fn users(&self, peer: &EndpointId, cap: &Capability) -> Vec<String> {
        let mut users = self
            .allowlist
            .read()
            .expect("policy lock poisoned")
            .users(peer, cap);
        let certified = self
            .certs
            .read()
            .expect("policy lock poisoned")
            .users(peer, cap);
        for user in certified {
            if !users.contains(&user) {
                users.push(user);
            }
        }
        users
    }
}

fn guarded<P: ProtocolHandler>(
    handler: P,
    policy: &Arc<dyn Policy>,
) -> Box<dyn DynProtocolHandler> {
    Box::new(Guarded::new(handler, policy.clone()))
}

/// This node's certificate chain from `cert` in the config directory, if there is one
/// that verifies for this node in `network`.
fn own_chain(dir: &ConfigDir, me: &EndpointId, network: Option<NetworkId>) -> Option<Chain> {
    let network = network?;
    let path = dir.cert_file();
    let text = std::fs::read_to_string(&path).ok()?;
    Chain::from_text(&text)
        .and_then(|chain| {
            chain.verify(&network, me, cert::now(), &Revocations::new(network))?;
            Ok(chain)
        })
        .inspect_err(|e| tracing::warn!("ignoring {}: {e}", path.display()))
        .ok()
}

pub struct Daemon {
    inner: Arc<Inner>,
    acceptor: Acceptor,
    /// Works around iroh not mapping ports over PCP/NAT-PMP.
    _portmap: Option<PortMap>,
    _public_addrs: Task,
    firewall: Option<firewall::Firewall>,
    _renewal: Task,
    _sync: SyncTask,
    _cert_watch: Task,
    _config_watch: Task,
}

struct Inner {
    endpoint: Endpoint,
    /// What this machine's network is like.
    reach: reach::Own,
    dir: ConfigDir,
    config: RwLock<Config>,
    policy: Arc<SharedPolicy>,
    membership: Membership,
    /// Serves `starmole/enroll/1` when this node holds the network key.
    issuer: enroll::Service,
    /// Wakes certificate renewal after a reload.
    cert_changed: Arc<Notify>,
    /// Outbound connections, one per peer and ALPN.
    conns: Mutex<HashMap<(EndpointId, Vec<u8>), Connection>>,
    /// When those that answered in the last [`HEARD_FOR`] did, by stable id.
    heard: Mutex<HashMap<usize, Instant>>,
    /// Inbound connections, for status. Weak, so they close when their handler is done.
    accepted: Mutex<Vec<WeakConnectionHandle>>,
    /// The accepted connections, by stable id, whose peer was allowed what they're for when
    /// last checked.
    entitled: Mutex<HashSet<usize>>,
    /// What connections members opened here got of their peer's budget, by stable id. See
    /// [`limits::allow_member`].
    rooms: Mutex<HashMap<usize, (EndpointId, u32)>>,
    /// Unix time each peer's last connection was open, since the daemon started.
    last_seen: Arc<Mutex<HashMap<EndpointId, u64>>>,
    forwards: Forwards,
    tun: Tun,
    /// `[services]` from config, shared with the service server.
    services: Services,
    /// `[exchange]` from config, shared with the sign-in server.
    exchange_config: Arc<RwLock<ExchangeConfig>>,
    exchange: ExchangeServer,
    /// Peer `addrs` from config.
    static_addrs: Option<MemoryLookup>,
    /// Where members last connected from or were reached, when address lookup is off and
    /// nothing else says. iroh forgets it a minute after the last connection.
    met: Option<MemoryLookup>,
    /// ALPNs anyone may use, member or not.
    open: Vec<&'static [u8]>,
    /// Why renewing this node's certificate last failed, if it did.
    renewal_error: Mutex<Option<String>>,
    /// Why the config.toml on disk isn't the one in use, if it isn't.
    config_error: Mutex<Option<String>>,
    /// Why the tun device last didn't come up though it should be, if it didn't.
    tun_error: Mutex<Option<String>>,
    /// Open connections on the socket, by the uid at the other end.
    ipc_clients: Mutex<HashMap<u32, usize>>,
    /// For handing to tasks that must not keep the daemon alive.
    this: Weak<Inner>,
}

/// What a peer has to be allowed for a connection on `alpn` to stay open, for the protocols
/// that are allowed once, when a session starts.
fn needed_for(alpn: &[u8]) -> Option<Capability> {
    if alpn == starmole_proto_shell::ALPN {
        Some(Capability::Shell)
    } else if alpn == starmole_proto_shell::exec::ALPN {
        Some(Capability::Exec)
    } else if alpn == starmole_proto_fwd::ALPN {
        Some(Capability::AnyForward)
    } else if alpn == services::ALPN {
        Some(Capability::AnyService)
    } else if alpn == starmole_proto_tun::ALPN {
        Some(Capability::Tun)
    } else {
        None
    }
}

/// Starmole's own protocols, except the tun one, which has datagrams and streams both ways.
/// On these, whoever dialed opens the streams, two-way ones, and nobody sends datagrams.
const PLAIN: [&[u8]; 10] = [
    membership::ALPN,
    membership::SYNC_ALPN,
    enroll::ALPN,
    starmole_core::exchange::ALPN,
    echo::ALPN,
    reach::ALPN,
    starmole_proto_shell::ALPN,
    starmole_proto_shell::exec::ALPN,
    starmole_proto_fwd::ALPN,
    services::ALPN,
];

/// Whether a connection on `alpn` can use more than a stranger's room: those that carry
/// people's data, and protocols added with [`Builder::serve`]. A tunnel's packets go in
/// datagrams, and the rest only ask small things.
fn wants_room(alpn: &[u8]) -> bool {
    match needed_for(alpn) {
        Some(needs) => needs != Capability::Tun,
        None => !PLAIN.contains(&alpn),
    }
}

/// One local user's open connection on the socket.
struct IpcSlot<'a> {
    clients: &'a Mutex<HashMap<u32, usize>>,
    uid: u32,
}

impl Drop for IpcSlot<'_> {
    fn drop(&mut self) {
        let mut clients = self.clients.lock().expect("ipc lock poisoned");
        if let Some(open) = clients.get_mut(&self.uid) {
            *open -= 1;
            if *open == 0 {
                clients.remove(&self.uid);
            }
        }
    }
}

/// Who may connect to a protocol added with [`Builder::serve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Any machine, member or not. The handler decides everything itself.
    Open,
    /// Members only: machines with a certificate this node accepts, or listed as `[[peer]]`.
    Members,
}

/// Tells protocol handlers who a peer is and what this node's rules let it do.
#[derive(Debug, Clone)]
pub struct Peers(Arc<SharedPolicy>);

impl Peers {
    /// What `peer`'s certificate says about it, if it holds one this node accepts. The user and
    /// groups are left out when this node's rules ignore them, as when the network requires
    /// sign-in and the peer hasn't signed in.
    pub fn identity(&self, peer: &EndpointId) -> Option<Identity> {
        self.0.cache.counted_identity(peer, cert::now())
    }

    /// Whether this node's rules let `peer` use `cap`.
    pub fn authorize(&self, peer: &EndpointId, cap: &Capability) -> bool {
        self.0.authorize(peer, cap)
    }
}

/// A protocol added with [`Builder::serve`], made into a handler once the node's policy exists.
type Protocol = Box<dyn FnOnce(&Arc<dyn Policy>) -> Box<dyn DynProtocolHandler> + Send>;

/// Sets up a node: everything `starmole daemon` does, plus protocols of your own.
pub struct Builder {
    dir: ConfigDir,
    config: Config,
    policy: Arc<SharedPolicy>,
    protocols: Vec<(&'static [u8], Protocol)>,
    /// The ALPNs of protocols added with [`Access::Open`].
    open: Vec<&'static [u8]>,
}

impl Builder {
    /// A node using the key, certificate and other files in `dir`, configured by `config`.
    pub fn new(dir: ConfigDir, config: Config) -> Self {
        let policy = Arc::new(SharedPolicy::new(&config, Arc::default()));
        Self {
            dir,
            config,
            policy,
            protocols: Vec::new(),
            open: Vec::new(),
        }
    }

    /// For handlers that need to know who they're talking to.
    pub fn peers(&self) -> Peers {
        Peers(self.policy.clone())
    }

    /// Serves `handler` to peers that connect on `alpn` and that `access` lets in.
    ///
    /// # Panics
    ///
    /// When the node starts, if `alpn` is one starmole already serves or was added twice.
    pub fn serve<P: ProtocolHandler>(
        mut self,
        alpn: &'static [u8],
        access: Access,
        handler: P,
    ) -> Self {
        let protocol: Protocol = match access {
            Access::Open => Box::new(|_| Box::new(handler)),
            Access::Members => Box::new(|policy| guarded(handler, policy)),
        };
        if access == Access::Open {
            self.open.push(alpn);
        }
        self.protocols.push((alpn, protocol));
        self
    }

    /// Binds the endpoint with this node's key and starts the node. The key is the systemd
    /// credential `starmole.identity` when the unit passes one, or else `identity.key` in
    /// the config directory.
    pub async fn start(self) -> Result<Daemon> {
        let credentials = std::env::var_os("CREDENTIALS_DIRECTORY");
        let key = keyfile::read(&identity_key(&self.dir, credentials.as_deref()))?;
        let listen = self.dir.listen_addrs();
        let endpoint = endpoint::bind_again(key, &self.config.network, &listen).await?;
        Ok(self.spawn(endpoint))
    }

    /// Starts the node on an endpoint that's already bound.
    pub fn spawn(self, endpoint: Endpoint) -> Daemon {
        let Self {
            dir,
            config,
            policy,
            protocols,
            mut open,
        } = self;
        open.extend([
            membership::ALPN,
            enroll::ALPN,
            starmole_core::exchange::ALPN,
        ]);
        let shared: Arc<dyn Policy> = policy.clone();
        let certs = policy.cache.clone();
        let membership = Membership::new(endpoint.clone(), certs, Some(dir.known_peers()));
        membership.configure(
            config.network.id,
            own_chain(&dir, &endpoint.id(), config.network.id).map(Credential::Chain),
        );
        membership.set_issuer(config.first_contact());
        membership.set_follow(config.policy.follow);
        membership.set_signed_rules(config.policy.signed_rules);

        let issuer = enroll::Service::new(membership.clone());
        issuer.set(enrollment::load_issuer(
            &dir,
            config.network.id,
            endpoint.secret_key(),
        ));

        let static_addrs = endpoint::add_static_addrs(&endpoint, &config)
            .inspect_err(|e| tracing::warn!("static peer addresses unavailable: {e:#}"))
            .ok();
        let met = match endpoint.address_lookup() {
            Ok(services) if config.network.address_lookup == AddressLookup::Off => {
                let met = MemoryLookup::new();
                services.add(met.clone());
                Some(met)
            }
            _ => None,
        };
        let tun = Tun::default();
        let services: Services = Arc::new(RwLock::new(config.services.clone()));
        let exchange_config = Arc::new(RwLock::new(config.exchange.clone()));
        let _portmap = portmap::start(endpoint.clone());
        let (ports_change_tx, ports_change) = tokio::sync::watch::channel(None);
        let _public_addrs = Task(tokio::spawn(public_addrs::advertise(
            endpoint.clone(),
            endpoint::relay_mode(&config.network.relays).relay_map(),
            ports_change_tx,
        )));
        let reach = reach::Own::new(endpoint.clone(), ports_change, _portmap.as_ref());
        let exchange = ExchangeServer::new(
            endpoint.secret_key().clone(),
            membership.clone(),
            policy.cache.clone(),
            exchange_config.clone(),
        );
        let mut handlers: accept::Handlers = vec![
            (reach::ALPN, guarded(reach.clone(), &shared)),
            (echo::ALPN, guarded(Echo, &shared)),
            (
                starmole_proto_shell::ALPN,
                guarded(ShellServer::new(shared.clone()), &shared),
            ),
            (
                starmole_proto_shell::exec::ALPN,
                guarded(ExecServer::new(shared.clone()), &shared),
            ),
            (
                starmole_proto_fwd::ALPN,
                guarded(ForwardServer::new(shared.clone()), &shared),
            ),
            (
                starmole_proto_tun::ALPN,
                guarded(tun.server.clone(), &shared),
            ),
            (
                services::ALPN,
                guarded(
                    ServiceServer {
                        services: services.clone(),
                        policy: policy.clone(),
                    },
                    &shared,
                ),
            ),
            (
                membership::SYNC_ALPN,
                guarded(SyncHandler(membership.clone()), &shared),
            ),
            // Unguarded: this is how unknown peers become members.
            (membership::ALPN, Box::new(membership.clone())),
            // Unguarded: joining nodes aren't members yet.
            (enroll::ALPN, Box::new(issuer.clone())),
            // Unguarded: machines sign in here to become members, or more than that.
            (starmole_core::exchange::ALPN, Box::new(exchange.clone())),
        ];
        for (alpn, protocol) in protocols {
            assert!(
                handlers.iter().all(|(served, _)| *served != alpn),
                "{} is served already",
                String::from_utf8_lossy(alpn)
            );
            handlers.push((alpn, protocol(&shared)));
        }

        let wanted = Forwards::wanted(&config);
        let tun_enabled = config.tun.enable;
        let inner = Arc::new_cyclic(|this| Inner {
            endpoint,
            reach,
            dir,
            config: RwLock::new(config),
            policy,
            membership,
            issuer,
            cert_changed: Arc::default(),
            conns: Mutex::default(),
            heard: Mutex::default(),
            accepted: Mutex::default(),
            entitled: Mutex::default(),
            rooms: Mutex::default(),
            last_seen: Arc::default(),
            forwards: Forwards::default(),
            tun,
            services,
            exchange_config,
            exchange,
            static_addrs,
            met,
            open,
            renewal_error: Mutex::default(),
            config_error: Mutex::default(),
            tun_error: Mutex::default(),
            ipc_clients: Mutex::default(),
            this: this.clone(),
        });
        inner.forwards.apply(wanted, &inner.this);
        if tun_enabled {
            let inner = inner.clone();
            tokio::spawn(async move {
                if let Err(e) = inner.tun_up().await {
                    tracing::error!("tun not started: {e:#}");
                }
            });
        }

        let acceptor = Acceptor::spawn(
            inner.endpoint.clone(),
            handlers,
            Arc::new(InnerHooks(inner.this.clone())),
        );
        let firewall = inner
            .config
            .read()
            .expect("config lock poisoned")
            .network
            .firewall
            .then(|| firewall::Firewall::open(&inner.endpoint));
        let _renewal = enrollment::spawn_renewal(inner.this.clone());
        let _sync = inner.membership.spawn_sync();
        let _cert_watch = watch_certs(inner.this.clone(), inner.policy.cache.changes());
        let _config_watch = watch_config(inner.this.clone());
        Daemon {
            inner,
            acceptor,
            _portmap,
            _public_addrs,
            firewall,
            _renewal,
            _sync,
            _cert_watch,
            _config_watch,
        }
    }
}

impl Daemon {
    /// Starts `starmole daemon` on an endpoint that's already bound, with nothing added.
    pub fn new(endpoint: Endpoint, dir: ConfigDir, config: Config) -> Self {
        Builder::new(dir, config).spawn(endpoint)
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.inner.endpoint
    }

    /// Connects to `peer` on `alpn`, showing it this node's certificate first so a protocol
    /// it serves to members lets this node in. Connections are shared per peer and ALPN.
    pub async fn connect(&self, peer: EndpointId, alpn: &[u8]) -> Result<Connection> {
        self.inner.connection(peer, alpn).await
    }

    /// Accepts CLI connections for as long as it's polled.
    pub fn serve(
        &self,
        listener: UnixListener,
    ) -> impl Future<Output = Result<()>> + Send + 'static {
        let inner = self.inner.clone();
        async move {
            loop {
                let stream = match listener.accept().await {
                    Ok((stream, _)) => stream,
                    // Out of file descriptors, most likely. Stopping here would stop the
                    // daemon, so wait for some to come back.
                    Err(e) => {
                        tracing::warn!("accepting on the socket failed: {e}");
                        tokio::time::sleep(ACCEPT_RETRY).await;
                        continue;
                    }
                };
                let inner = inner.clone();
                tokio::spawn(async move {
                    if let Err(e) = inner.handle(stream).await {
                        tracing::debug!("ipc connection failed: {e:#}");
                    }
                });
            }
        }
    }

    /// Creates an invite for a new node, as `starmole invite` does. This node must be an
    /// issuer: it holds `issuer.cert`.
    pub fn invite(&self, spec: enroll::InviteSpec) -> Result<enroll::Invite> {
        self.inner.invite(spec)
    }

    /// Gives a member this node invited new tags, as `starmole retag` does, and passes its
    /// new certificate on to every machine, that member included.
    pub async fn retag(&self, name_or_node: &str, tags: Vec<String>) -> Result<Chain> {
        self.inner.retag(name_or_node, tags).await
    }

    pub async fn shutdown(self) -> Result<()> {
        self.inner.forwards.stop_all();
        self.inner.tun.down().await;
        self.acceptor.shutdown().await;
        if let Some(firewall) = self.firewall {
            firewall.close().await;
        }
        Ok(())
    }
}

/// Aborts its task when dropped.
pub(crate) struct Task(tokio::task::JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// How often connections are checked against what their peer may do now. Rights also end
/// with time alone, when a certificate or a sign-in runs out or sign-in starts being
/// required, and nothing else says so.
const ENTITLED_CHECK: Duration = Duration::from_secs(30);

/// Calls [`Inner::certs_changed`] whenever the certificate cache changes, and checks
/// connections every [`ENTITLED_CHECK`] besides, or sooner when a signed rule ends or a
/// certificate runs out.
fn watch_certs(inner: Weak<Inner>, mut changes: tokio::sync::watch::Receiver<u64>) -> Task {
    Task(tokio::spawn(async move {
        loop {
            let Some(wait) = inner.upgrade().map(|inner| inner.next_check()) else {
                return;
            };
            let changed = tokio::select! {
                changed = changes.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    true
                }
                () = tokio::time::sleep(wait) => false,
            };
            let Some(inner) = inner.upgrade() else { return };
            if changed {
                inner.certs_changed();
            } else {
                inner.time_passed();
            }
        }
    }))
}

/// How often `config.toml` and the certificates are checked for changes.
const CONFIG_POLL: Duration = Duration::from_secs(2);

/// Takes up changes to `config.toml`, `cert` and `issuer.cert`. See [`Inner::refresh`].
fn watch_config(inner: Weak<Inner>) -> Task {
    Task(tokio::spawn(async move {
        let stamp = |dir: &ConfigDir| {
            let files = [dir.config_file(), dir.cert_file(), dir.issuer_cert()];
            files.map(|path| {
                // The inode too: in the Nix store every file is from 1970.
                let meta = std::fs::metadata(path).ok()?;
                Some((meta.modified().ok()?, meta.len(), meta.ino()))
            })
        };
        let mut last = match inner.upgrade() {
            Some(inner) => stamp(&inner.dir),
            None => return,
        };
        loop {
            tokio::time::sleep(CONFIG_POLL).await;
            let Some(inner) = inner.upgrade() else { return };
            let now = stamp(&inner.dir);
            if now == last {
                continue;
            }
            last = now;
            if let Err(e) = inner.refresh().await {
                tracing::warn!("config changed but wasn't all applied: {e:#}");
            }
        }
    }))
}

static OVER_LIMIT: LazyLock<starmole_core::audit::Throttle> = LazyLock::new(Default::default);

/// The daemon's side of the acceptor. Weak, so the accept loop doesn't keep it alive.
struct InnerHooks(Weak<Inner>);

impl Hooks for InnerHooks {
    fn congestion_for(&self, alpn: &[u8]) -> Option<Congestion> {
        self.0.upgrade()?.congestion_for(alpn)
    }

    fn is_member(&self, peer: &EndpointId) -> bool {
        self.0
            .upgrade()
            .is_some_and(|inner| inner.policy.is_member(peer))
    }

    fn no_datagrams(&self, alpn: &[u8]) -> bool {
        PLAIN.contains(&alpn)
    }

    fn accepted(&self, conn: &Connection) -> bool {
        let Some(inner) = self.0.upgrade() else {
            return false;
        };
        let peer = conn.remote_id();
        {
            let mut accepted = inner.accepted.lock().expect("accepted lock poisoned");
            let mut theirs = 0;
            accepted.retain(|weak| {
                let live = weak.upgrade().filter(|conn| conn.close_reason().is_none());
                let Some(live) = live else {
                    return false;
                };
                if live.remote_id() == peer {
                    theirs += 1;
                }
                true
            });
            if theirs >= limits::MEMBER_CONNECTIONS && inner.policy.is_member(&peer) {
                if OVER_LIMIT.allow(&peer) {
                    tracing::warn!(
                        target: starmole_core::audit::TARGET,
                        event = "connection.limit",
                        %peer,
                        limit = limits::MEMBER_CONNECTIONS,
                        "refused a connection: too many open"
                    );
                }
                return false;
            }
            accepted.push(conn.weak_handle());
        }
        // An id is used again once its connection is gone.
        let id = conn.stable_id();
        inner
            .entitled
            .lock()
            .expect("entitled lock poisoned")
            .remove(&id);
        inner.rooms.lock().expect("rooms lock poisoned").remove(&id);
        inner.track(conn);
        // Noted now, so a right that goes before the next check still ends the session.
        inner.close_unentitled();
        true
    }
}

/// See [`Inner::tun_peers`]. An entry's own `ipv4` and `routes` go before those in its
/// machine's certificate, which count when it has none: an entry is often there for
/// something else, like a forward.
fn tun_peers(config: &Config, me: EndpointId, members: Vec<(EndpointId, Identity)>) -> Vec<Peer> {
    let Some(net) = config.network.id else {
        return Vec::new();
    };
    let peer = |id, ipv4, routes| Peer {
        id,
        overlay: overlay_addr(&net, &id),
        ipv4,
        routes,
    };
    let mut certified: HashMap<EndpointId, Identity> = members.into_iter().collect();
    certified.remove(&me);
    let mut peers = Vec::new();
    for entry in &config.peers {
        let (ipv4, mut routes) = certified
            .remove(&entry.node)
            .map_or((None, Vec::new()), |member| (member.ipv4, member.routes));
        if !entry.routes.is_empty() {
            routes.clone_from(&entry.routes);
        }
        peers.push(peer(entry.node, entry.ipv4.or(ipv4), routes));
    }
    for (node, member) in certified {
        peers.push(peer(node, member.ipv4, member.routes));
    }
    peers
}

impl Inner {
    async fn handle(&self, mut stream: UnixStream) -> Result<()> {
        let uid = stream.peer_cred()?.uid();
        let _slot = self.ipc_slot(uid)?;
        let client: Option<ipc::Hello> =
            tokio::time::timeout(REQUEST_TIMEOUT, read_frame(&mut stream))
                .await
                .context("timed out waiting for request")?
                .ok()
                .flatten();
        write_frame(&mut stream, &ipc::Hello::ours()).await?;
        if let Some(problem) =
            ipc::Hello::ours().mismatch(client.as_ref(), "a client", "the daemon")
        {
            tracing::warn!(uid, "{problem}");
            return Ok(());
        }
        let request: Request = tokio::time::timeout(REQUEST_TIMEOUT, read_frame(&mut stream))
            .await
            .context("timed out waiting for request")??
            .context("no request")?;

        let config = self
            .config
            .read()
            .expect("config lock poisoned")
            .daemon
            .clone();
        let rights = Rights::of(uid, starmole_core::euid(), config);
        if !rights.permit(&request) {
            tracing::warn!(uid, "refused a request from a local user");
            write_frame(&mut stream, &Response::Error(refusal(&request).into())).await?;
            return Ok(());
        }

        if let Request::OpenStream { peer, alpn } = request {
            // This machine's own services, checked and served as for a peer, without
            // dialing itself.
            if alpn == services::ALPN && self.resolve(&peer).ok() == Some(self.endpoint.id()) {
                write_frame(&mut stream, &Response::StreamOpened).await?;
                let server = ServiceServer {
                    services: self.services.clone(),
                    policy: self.policy.clone(),
                };
                let me = self.endpoint.id();
                let Rights::Open { user, services } = &rights else {
                    return server.serve(me, stream).await;
                };
                return match services::allowed_request(&mut stream, user, services).await? {
                    Some(request) => server.answer(me, request, stream).await,
                    None => Ok(()),
                };
            }
            let opened = self.open_stream(&peer, &alpn).await;
            let (conn, mut send, recv) = match opened {
                Ok(opened) => opened,
                Err(e) => {
                    tracing::warn!(
                        %peer,
                        alpn = %String::from_utf8_lossy(&alpn),
                        "couldn't open a stream: {e:#}"
                    );
                    write_frame(&mut stream, &Response::Error(format!("{e:#}"))).await?;
                    return Ok(());
                }
            };
            write_frame(&mut stream, &Response::StreamOpened).await?;
            if let Rights::Open { user, services } = &rights {
                let Some(request) = services::allowed_request(&mut stream, user, services).await?
                else {
                    return Ok(());
                };
                write_frame(&mut send, &request).await?;
            }
            return splice(stream, &conn, send, recv).await;
        }

        match request {
            Request::Log { limit } => return self.send_log(stream, limit, false).await,
            Request::FollowLog { limit } => return self.send_log(stream, limit, true).await,
            _ => {}
        }

        let response = match self.respond(request).await {
            Ok(response) => response,
            Err(e) => Response::Error(format!("{e:#}")),
        };
        write_frame(&mut stream, &response).await?;
        Ok(())
    }

    /// Sends the last `limit` log entries and [`Response::Done`]. With `follow`, then sends
    /// new ones every [`FOLLOW_POLL`] until the client hangs up.
    async fn send_log(&self, mut stream: UnixStream, limit: usize, follow: bool) -> Result<()> {
        let dir = self.dir.path().to_path_buf();
        let (entries, mut tail) =
            match tokio::task::spawn_blocking(move || audit::Tail::start(&dir, limit)).await? {
                Ok(started) => started,
                Err(e) => {
                    write_frame(&mut stream, &Response::Error(format!("{e:#}"))).await?;
                    return Ok(());
                }
            };
        send_entries(&mut stream, &entries).await?;
        write_frame(&mut stream, &Response::Done).await?;
        if !follow {
            return Ok(());
        }
        let mut tick = tokio::time::interval(FOLLOW_POLL);
        let mut byte = [0u8; 1];
        loop {
            tokio::select! {
                // The client sends nothing more, so any read ends the stream.
                _ = stream.read(&mut byte) => return Ok(()),
                _ = tick.tick() => {}
            }
            let entries;
            (entries, tail) = tokio::task::spawn_blocking(move || (tail.read_new(), tail)).await?;
            send_entries(&mut stream, &entries?).await?;
        }
    }

    /// Counts a connection from `uid` on the socket until the slot is dropped. Other local
    /// users get [`IPC_PER_USER`] at a time, so one of them can't use up the daemon's file
    /// descriptors.
    fn ipc_slot(&self, uid: u32) -> Result<IpcSlot<'_>> {
        let mut clients = self.ipc_clients.lock().expect("ipc lock poisoned");
        let open = clients.entry(uid).or_default();
        if *open >= IPC_PER_USER && uid != 0 && uid != starmole_core::euid() {
            bail!("uid {uid} has too many connections open");
        }
        *open += 1;
        Ok(IpcSlot {
            clients: &self.ipc_clients,
            uid,
        })
    }

    async fn respond(&self, request: Request) -> Result<Response> {
        match request {
            Request::OpenStream { .. } | Request::Log { .. } | Request::FollowLog { .. } => {
                unreachable!("handled by the caller")
            }
            Request::Ping { peer, seq } => {
                let conn = self.connection(self.resolve(&peer)?, echo::ALPN).await?;
                let rtt = echo::ping(&conn, seq).await?;
                Ok(Response::Pong {
                    rtt_micros: rtt.as_micros() as u64,
                    path: echo::selected_path(&conn).to_string(),
                })
            }
            Request::WhyRelayed { peer } => {
                let node = self.resolve(&peer)?;
                let theirs = tokio::time::timeout(REACH_TIMEOUT, self.ask_reach(node))
                    .await
                    .ok()
                    .and_then(Result::ok);
                let why = reach::why_relayed(self.reach.now(), &peer, theirs);
                Ok(Response::WhyRelayed(why))
            }
            Request::Status => Ok(Response::Status(Box::new(self.status()))),
            Request::TunUp => {
                self.tun_up().await?;
                Ok(Response::Done)
            }
            Request::TunDown => {
                self.tun.down().await;
                self.tun_failed(None);
                Ok(Response::Done)
            }
            Request::Reload => {
                self.reload().await?;
                Ok(Response::Reloaded)
            }
            Request::Refresh => {
                self.refresh().await?;
                Ok(Response::Done)
            }
            Request::Invite(spec) => Ok(Response::Invite(self.invite(spec)?.to_text())),
            Request::Join { token } => self.join(&token).await,
            Request::Retag { node, tags } => {
                let chain = self.retag(&node, tags).await?;
                let Claims::Member(member) = chain.member.body.claims else {
                    unreachable!("retag signs member certificates")
                };
                Ok(Response::Retagged {
                    node: chain.member.body.subject,
                    name: member.name,
                    tags: member.tags,
                })
            }
            Request::Install { text } => {
                let network = self.dir.load_config()?.network.id;
                let (_, path) = install::install(&self.dir, &text, &self.endpoint.id(), network)?;
                self.refresh().await?;
                Ok(Response::Installed {
                    path: path.display().to_string(),
                })
            }
            Request::Policy => Ok(Response::Policy(self.membership.policy())),
            Request::Signed => {
                self.membership.catch_up(CATCH_UP).await;
                Ok(Response::Signed {
                    revocations: self.membership.revocations(),
                    policy: self.membership.newest_policy(),
                })
            }
            Request::Publish {
                on,
                revocations,
                policy,
            } => {
                self.issuer.take_signed(&on, revocations, policy)?;
                Ok(Response::Done)
            }
            Request::Access => Ok(Response::Access(self.access())),
            Request::IssuedBy { node } => Ok(Response::IssuedBy {
                machines: self.issued_by(node),
            }),
            Request::Resolve { peer } => Ok(Response::Resolved {
                node: self.resolve(&peer)?,
            }),
            Request::CertEnd { node } => {
                let issued = self.issuer.get().and_then(|issuer| issuer.cert_end(node));
                let held = self.policy.cache.not_after(&node);
                Ok(Response::CertEnd {
                    not_after: issued.max(held),
                })
            }
            Request::WhyRefused { peer } => {
                let node = self.resolve(&peer)?;
                if self.turned_away(node) {
                    Ok(Response::Refused(self.why_refused(&peer, node).await))
                } else {
                    Ok(Response::Done)
                }
            }
        }
    }

    /// Re-reads `config.toml` and the certificate, and applies them.
    async fn reload(&self) -> Result<()> {
        let config = self
            .dir
            .load_config()
            .inspect_err(|e| self.config_unused(Some(e)))?;
        self.apply(config).await
    }

    /// As [`Inner::reload`], for when the files changed underneath it: noticed by itself, asked
    /// for by the CLI after it wrote one, or after this machine got a new certificate. Keeps the running config, with the new certificate, when
    /// the one on disk doesn't parse, or is gone or empty while this machine is in a network:
    /// somebody may be halfway through saving it, and applying it would end every session.
    async fn refresh(&self) -> Result<()> {
        let error = match self.dir.load_config() {
            Ok(_) if self.config_lost() => {
                anyhow!("it's gone or empty; `starmole reload` applies it anyway")
            }
            Ok(config) => return self.apply(config).await,
            Err(e) => e,
        };
        tracing::warn!("keeping the config as it was, config.toml can't be used: {error:#}");
        self.config_unused(Some(&error));
        let network = {
            let config = self.config.read().expect("config lock poisoned");
            config.network.id
        };
        self.use_certificate(network);
        self.use_issuer_cert(network);
        self.certs_changed();
        if self.tun.is_up() {
            self.tun_up().await?;
        }
        Ok(())
    }

    /// Whether `config.toml` is missing or blank though the running config names a network.
    fn config_lost(&self) -> bool {
        let text = std::fs::read_to_string(self.dir.config_file()).unwrap_or_default();
        let config = self.config.read().expect("config lock poisoned");
        text.trim().is_empty() && config.network.id.is_some()
    }

    /// Reads this node's certificate again, for use in `network`.
    fn use_certificate(&self, network: Option<NetworkId>) {
        let own = own_chain(&self.dir, &self.endpoint.id(), network).map(Credential::Chain);
        if self.membership.configure(network, own) {
            self.show_new_certificate();
        }
        self.cert_changed.notify_one();
    }

    /// Shows this machine's new certificate to the members it's connected to, who go by the
    /// old one until they see it. The rest see it when this machine next connects to them.
    fn show_new_certificate(&self) {
        let connected: HashSet<EndpointId> = self
            .live_connections()
            .iter()
            .map(|conn| conn.remote_id())
            .filter(|peer| self.policy.is_member(peer))
            .collect();
        for peer in connected {
            let membership = self.membership.clone();
            tokio::spawn(async move { membership.learn_peer(peer).await });
        }
    }

    async fn apply(&self, config: Config) -> Result<()> {
        self.config_unused(None);
        if let Some(lookup) = &self.static_addrs {
            let old = self.config.read().expect("config lock poisoned");
            endpoint::update_static_addrs(lookup, &old, &config);
        }
        self.policy.set(&config);
        self.use_certificate(config.network.id);
        self.membership.set_issuer(config.first_contact());
        self.membership.set_follow(config.policy.follow);
        self.membership.set_signed_rules(config.policy.signed_rules);
        self.use_issuer_cert(config.network.id);
        self.forwards.apply(Forwards::wanted(&config), &self.this);
        *self.services.write().expect("services lock poisoned") = config.services.clone();
        *self
            .exchange_config
            .write()
            .expect("exchange config lock poisoned") = config.exchange.clone();
        let want_tun = self.tun.is_up() || config.tun.enable;
        let offered = |config: &Config| format!("{:?}{:?}", config.expose, config.services);
        let offers_changed = {
            let mut current = self.config.write().expect("config lock poisoned");
            let changed = offered(&current) != offered(&config);
            *current = config;
            changed
        };
        if offers_changed {
            self.close_forwards();
        }
        // Machines whose `[[peer]]` entry or rule is gone lose their open connections now.
        self.certs_changed();
        if want_tun {
            self.tun_up().await?;
        } else {
            self.tun_failed(None);
        }
        tracing::info!("reloaded config");
        Ok(())
    }

    async fn tun_up(&self) -> Result<()> {
        let enabled = self.config.read().expect("config lock poisoned").tun.enable;
        // One tried by hand has its error on the terminal already.
        let expected = enabled || self.tun.is_up();
        let result = self.tun.up(self).await;
        self.tun_failed(result.as_ref().err().filter(|_| expected));
        result
    }

    /// The claims in this node's own certificate.
    pub(crate) fn own_member(&self) -> Option<Member> {
        let Credential::Chain(chain) = self.membership.own()?.1;
        match chain.member.body.claims {
            Claims::Member(member) => Some(member),
            Claims::Issuer(_) => None,
        }
    }

    /// Peers the tun device routes to: `[[peer]]` entries and members known by
    /// certificate. The engine skips those the policy denies tun.
    pub(crate) fn tun_peers(&self, config: &Config) -> Vec<Peer> {
        let members = self.policy.cache.members(cert::now());
        tun_peers(config, self.endpoint.id(), members)
    }

    /// After certificates changed: routes to the members now known, and closes
    /// connections of peers that are no longer members or lost what a connection was for.
    fn certs_changed(&self) {
        if self.tun.is_up() {
            let peers = self.tun_peers(&self.config.read().expect("config lock poisoned"));
            self.tun.set_peers(peers);
        }
        for conn in self.live_connections() {
            let peer = conn.remote_id();
            if !self.open.contains(&conn.alpn()) && !self.policy.is_member(&peer) {
                tracing::info!(peer = %peer.fmt_short(), "closing connection: no longer a member");
                conn.close(CLOSE_NOT_ALLOWED.into(), b"not a member");
            }
        }
        self.close_unentitled();
    }

    /// How long until connections should be checked again: [`ENTITLED_CHECK`], or until just
    /// after the next signed rule ends or certificate runs out, if that's sooner.
    fn next_check(&self) -> Duration {
        let now = cert::now();
        self.policy
            .cache
            .next_end(now)
            .map_or(ENTITLED_CHECK, |end| {
                Duration::from_secs(end - now).min(ENTITLED_CHECK)
            })
    }

    /// Ends what peers could do until now and no longer can, without anything new arriving. The
    /// tun device is only told when somebody lost it: being told also dials every peer.
    fn time_passed(&self) {
        if self.tun.rights_ended() {
            self.certs_changed();
        } else {
            self.close_unentitled();
        }
    }

    /// Closes the connections peers opened here for something they may no longer do: a
    /// shell after the rule allowing it went, or the peer's tags changed, or its sign-in
    /// ran out. Sessions are allowed once, when they start, so this is what ends them.
    ///
    /// A connection from a peer that was never allowed is left alone: each request on it is
    /// refused with the reason, which closing it would cut short. One that is allowed gets
    /// more room, see [`limits::allow_member`].
    fn close_unentitled(&self) {
        let live = self.live_accepted();
        let mut entitled = self.entitled.lock().expect("entitled lock poisoned");
        entitled.retain(|id| live.iter().any(|conn| conn.stable_id() == *id));
        let mut rooms = self.rooms.lock().expect("rooms lock poisoned");
        rooms.retain(|id, _| live.iter().any(|conn| conn.stable_id() == *id));
        for conn in live {
            let (peer, id) = (conn.remote_id(), conn.stable_id());
            let needs = needed_for(conn.alpn());
            let allowed = match &needs {
                Some(needs) => self.policy.authorize(&peer, needs),
                None => self.policy.is_member(&peer),
            };
            if allowed && wants_room(conn.alpn()) && !rooms.contains_key(&id) {
                let theirs = rooms.values().filter(|(owner, _)| *owner == peer);
                let taken = theirs.map(|(_, room)| room).sum();
                rooms.insert(id, (peer, limits::allow_member(&conn, taken)));
            }
            let Some(needs) = needs else {
                continue;
            };
            if allowed {
                entitled.insert(id);
            } else if entitled.remove(&id) {
                tracing::info!(
                    peer = %peer.fmt_short(),
                    "closing connection: no longer allowed {needs:?}"
                );
                conn.close(CLOSE_NOT_ALLOWED.into(), b"no longer allowed");
            }
        }
    }

    /// Closes forward and service connections peers opened here, after what this machine
    /// exposes or offers changed: a stream may be going somewhere that's no longer allowed.
    /// Peers open them again for what still is.
    fn close_forwards(&self) {
        for conn in self.live_accepted() {
            let alpn = conn.alpn();
            if alpn == starmole_proto_fwd::ALPN || alpn == services::ALPN {
                conn.close(CLOSE_NOT_ALLOWED.into(), b"what's exposed changed");
            }
        }
    }

    /// A peer by `[[peer]]` name, node id, the name in a certificate this node has seen or
    /// issued, its own included, or the start of a known node's id, as `starmole status`
    /// shows it. A name or id start more than one node has is refused, so nobody can step in
    /// for a machine by claiming its name.
    fn resolve(&self, peer: &str) -> Result<EndpointId> {
        let resolved = self
            .config
            .read()
            .expect("config lock poisoned")
            .resolve_peer(peer);
        resolved.or_else(|err| {
            let holders = self.policy.cache.find_name(peer, cert::now());
            if holders.len() > 1 {
                bail!(
                    "{} machines hold the name {peer}; name one by its id: {}",
                    holders.len(),
                    self.holders(&holders)
                );
            }
            let named = holders
                .first()
                .copied()
                .or_else(|| {
                    self.issuer
                        .get()?
                        .peers()
                        .into_iter()
                        .find(|p| p.name == peer)
                        .map(|p| p.node)
                })
                .or_else(|| {
                    let own = self.own_member()?;
                    (own.name == peer).then(|| self.endpoint.id())
                });
            match named {
                Some(node) => Ok(node),
                None => self.resolve_short(peer)?.ok_or(err),
            }
        })
    }

    /// The known node whose id starts with `short`, at least [`SHORT_ID_MIN`] hex digits.
    fn resolve_short(&self, short: &str) -> Result<Option<EndpointId>> {
        if short.len() < SHORT_ID_MIN || !short.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let short = short.to_ascii_lowercase();
        let config = self.config.read().expect("config lock poisoned");
        let known: BTreeSet<EndpointId> = config
            .peers
            .iter()
            .map(|p| p.node)
            .chain(
                self.policy
                    .cache
                    .members(cert::now())
                    .into_iter()
                    .map(|(n, _)| n),
            )
            .chain(config.network.issuer)
            .chain(
                self.issuer
                    .get()
                    .into_iter()
                    .flat_map(|i| i.peers())
                    .map(|p| p.node),
            )
            .chain(self.live_connections().iter().map(|c| c.remote_id()))
            .chain([self.endpoint.id()])
            .collect();
        let mut matching = known
            .into_iter()
            .filter(|n| n.to_string().starts_with(&short));
        let node = matching.next();
        if matching.next().is_some() {
            bail!("more than one node's id starts with {short}");
        }
        Ok(node)
    }

    async fn open_stream(
        &self,
        peer: &str,
        alpn: &[u8],
    ) -> Result<(Connection, SendStream, RecvStream)> {
        let conn = self.connection(self.resolve(peer)?, alpn).await?;
        let (send, recv) = conn.open_bi().await?;
        Ok((conn, send, recv))
    }

    /// Whether `peer` closed a connection from this node because it isn't let in. Tun
    /// connections are left out: they're closed the same way when only the tun cap is
    /// missing.
    fn turned_away(&self, peer: EndpointId) -> bool {
        let conns = self.conns.lock().expect("conns lock poisoned");
        conns.iter().any(|((node, alpn), conn)| {
            *node == peer
                && alpn != starmole_proto_tun::ALPN
                && matches!(
                    conn.close_reason(),
                    Some(ConnectionError::ApplicationClosed(close))
                        if close.error_code == CLOSE_NOT_ALLOWED.into()
                )
        })
    }

    /// Why `peer` turned this node away, and what to do about it: from this node's own state
    /// when that explains it, else by swapping certificates with `peer` again.
    async fn why_refused(&self, name: &str, peer: EndpointId) -> String {
        if self.membership.own().is_none() {
            let config = self.config.read().expect("config lock poisoned");
            return if config.network.id.is_none() {
                format!(
                    "{name} turned this machine away: it isn't in a network. Join one with \
                     `starmole join <invite>`, or ask {name}'s owner to add this machine as a \
                     [[peer]] (`starmole id` prints its id)."
                )
            } else {
                let get_one = if config.credential.helper.is_some() {
                    "Get a new one with `starmole login`."
                } else {
                    "Get a new one with an invite: `starmole join <invite>`."
                };
                format!(
                    "{name} turned this machine away: this machine has no valid certificate. \
                     `starmole cert show` says why. {get_one}"
                )
            };
        }
        match self.membership.check(peer).await {
            Ok(()) => format!(
                "{name} turned this machine away, but has taken its certificate now. Try again."
            ),
            Err(e) => match e.downcast_ref::<membership::Refused>() {
                Some(membership::Refused(why)) => {
                    let why = services::printable(why);
                    format!(
                        "{name} turned this machine away: {why}. `starmole cert show` shows this \
                         machine's certificate."
                    )
                }
                None => format!("{name} turned this machine away (not allowed)."),
            },
        }
    }

    async fn ask_reach(&self, peer: EndpointId) -> Result<Reach> {
        reach::ask(&self.connection(peer, reach::ALPN).await?).await
    }

    /// A new `starmole/fwd/1` stream to `peer`.
    async fn open_forward_stream(&self, peer: EndpointId) -> Result<Join<RecvStream, SendStream>> {
        let conn = self.connection(peer, starmole_proto_fwd::ALPN).await?;
        let (send, recv) = conn.open_bi().await?;
        Ok(tokio::io::join(recv, send))
    }

    /// Congestion control for connections on `alpn`, dialed or accepted, when it differs
    /// from QUIC's default: tun connections use the configured one.
    fn congestion_for(&self, alpn: &[u8]) -> Option<Congestion> {
        (alpn == starmole_proto_tun::ALPN).then(|| {
            self.config
                .read()
                .expect("config lock poisoned")
                .tun
                .congestion
        })
    }

    /// Returns the open connection to `peer` on `alpn`, dialing if there is none.
    ///
    /// A peer that was killed or lost power leaves a connection that looks open for another 30
    /// seconds. So one that has been quiet has to show the peer is there, and after [`QUIET`] a
    /// new one is dialed next to it: whichever works first is used. The old one is never closed
    /// here, as the peer may only be slow or asleep, and sessions on it go on when it's back.
    async fn connection(&self, peer: EndpointId, alpn: &[u8]) -> Result<Connection> {
        self.refuse_blocked(&peer)?;
        let key = (peer, alpn.to_vec());
        let open = self
            .conns
            .lock()
            .expect("conns lock poisoned")
            .get(&key)
            .filter(|conn| conn.close_reason().is_none())
            .cloned();
        let Some(open) = open else {
            return self.dial(peer, alpn).await;
        };
        if self.heard_lately(&open) {
            return Ok(open);
        }
        let answers = answers(&open);
        tokio::pin!(answers);
        let started = Instant::now();
        let answered = match tokio::time::timeout(QUIET, &mut answers).await {
            Ok(answered) => answered,
            Err(_) => tokio::select! {
                answered = &mut answers => answered,
                dialed = self.dial(peer, alpn) => match dialed {
                    Ok(dialed) => return Ok(dialed),
                    // Something else may be at the old address by now.
                    Err(_) => answers.as_mut().await,
                },
            },
        };
        if answered {
            let mut heard = self.heard.lock().expect("heard lock poisoned");
            heard.retain(|_, at| at.elapsed() < HEARD_FOR);
            heard.insert(open.stable_id(), Instant::now());
            return Ok(open.clone());
        }
        // iroh may not have noticed yet, and then sends to the old address without looking for a
        // new one. Dialing again makes it look.
        if let Ok(Ok(dialed)) = tokio::time::timeout(REDIAL, self.dial(peer, alpn)).await {
            return Ok(dialed);
        }
        let left = (DIAL_TIMEOUT + 2 * REDIAL).saturating_sub(started.elapsed());
        tokio::time::timeout(left.max(REDIAL), self.dial(peer, alpn))
            .await
            .map_err(|_| anyhow!("timed out connecting to {}", peer.fmt_short()))?
    }

    fn refuse_blocked(&self, peer: &EndpointId) -> Result<()> {
        if self.policy.cache.is_blocked(peer) {
            bail!("{} was revoked with `starmole revoke`", peer.fmt_short());
        }
        Ok(())
    }

    /// Whether `conn` answered in the last [`HEARD_FOR`].
    fn heard_lately(&self, conn: &Connection) -> bool {
        self.heard
            .lock()
            .expect("heard lock poisoned")
            .get(&conn.stable_id())
            .is_some_and(|at| at.elapsed() < HEARD_FOR)
    }

    /// Connects to `peer` on `alpn`, and keeps the connection for later calls.
    async fn dial(&self, peer: EndpointId, alpn: &[u8]) -> Result<Connection> {
        let key = (peer, alpn.to_vec());
        // The dialing side presents its certificate first. Peers never send theirs to a
        // machine they don't know, and only let this one in once they have its certificate.
        // Again after being turned away, in case the peer lost it.
        let started = Instant::now();
        if !self.membership.introduced(&peer) || self.turned_away(peer) {
            self.membership.learn_peer(peer).await;
        }
        let introduced = started.elapsed();
        let room = if wants_room(alpn) {
            limits::dialed()
        } else {
            limits::stranger()
        };
        let config = if PLAIN.contains(&alpn) {
            limits::only_mine(room)
        } else if alpn == starmole_proto_tun::ALPN {
            // Its routes come on a stream of its own.
            room.max_concurrent_uni_streams(1u32.into())
        } else {
            room
        };
        let congestion = self.congestion_for(alpn).unwrap_or(Congestion::Cubic);
        let options = ConnectOptions::new().with_transport_config(congestion.build(config));
        let dial = async {
            anyhow::Ok(
                self.endpoint
                    .connect_with_opts(peer, alpn, options)
                    .await?
                    .await?,
            )
        };
        let conn = tokio::time::timeout(DIAL_TIMEOUT, dial)
            .await
            .map_err(|_| anyhow!("timed out connecting to {}", peer.fmt_short()))?
            .with_context(|| format!("connecting to {}", peer.fmt_short()))?;
        let took = started.elapsed();
        if took >= SLOW_DIAL {
            tracing::warn!(
                peer = %peer.fmt_short(),
                alpn = %String::from_utf8_lossy(alpn),
                path = %echo::selected_path(&conn),
                ?took,
                swapping_certificates = ?introduced,
                "slow to connect"
            );
        }
        self.conns
            .lock()
            .expect("conns lock poisoned")
            .insert(key, conn.clone());
        self.track(&conn);
        // It may have been revoked while this was dialing, before there was one to close.
        if let Err(e) = self.refuse_blocked(&peer) {
            conn.close(CLOSE_NOT_ALLOWED.into(), b"not a member");
            return Err(e);
        }
        Ok(conn)
    }

    /// Notes `conn`'s peer as seen now and again when the connection closes, if it's a member
    /// then. Anyone can connect with as many keys as they like.
    fn track(&self, conn: &Connection) {
        let peer = conn.remote_id();
        self.remember_addr(conn);
        let (seen, policy) = (self.last_seen.clone(), self.policy.clone());
        let mark = move || {
            if policy.is_member(&peer) {
                seen.lock()
                    .expect("last seen lock poisoned")
                    .insert(peer, cert::now());
            }
        };
        mark();
        let closed = conn.weak_handle().closed();
        tokio::spawn(async move {
            closed.await;
            mark();
        });
    }

    /// Keeps the address of `conn`'s peer in [`Inner::met`] if it's a member with no `addrs` in
    /// config. Only a hint for dialing: whoever answers there still has to prove its key.
    fn remember_addr(&self, conn: &Connection) {
        let peer = conn.remote_id();
        let configured = |lookup: &MemoryLookup| lookup.get_endpoint_info(peer).is_some();
        if let Some(met) = &self.met
            && let PathKind::Direct(addr) = echo::selected_path(conn)
            && self.policy.is_member(&peer)
            && !self.static_addrs.as_ref().is_some_and(configured)
        {
            met.set_endpoint_info(EndpointAddr::new(peer).with_ip_addr(addr));
        }
    }

    /// The member name in `peer`'s certificate, if this node holds a valid one.
    fn cert_name(&self, peer: &EndpointId) -> Option<String> {
        self.policy
            .cache
            .with_identity(peer, cert::now(), |identity| identity.name.clone())
    }

    /// Open connections to peers, dialed or accepted. Prunes closed ones.
    fn live_connections(&self) -> Vec<Connection> {
        let mut conns = self.conns.lock().expect("conns lock poisoned");
        conns.retain(|_, conn| conn.close_reason().is_none());
        let dialed: Vec<Connection> = conns.values().cloned().collect();
        drop(conns);
        dialed.into_iter().chain(self.live_accepted()).collect()
    }

    /// Open connections peers made to this node. Prunes closed ones.
    fn live_accepted(&self) -> Vec<Connection> {
        let mut accepted = self.accepted.lock().expect("accepted lock poisoned");
        let live: Vec<Connection> = accepted
            .iter()
            .filter_map(WeakConnectionHandle::upgrade)
            .filter(|conn| conn.close_reason().is_none())
            .collect();
        *accepted = live.iter().map(Connection::weak_handle).collect();
        live
    }

    fn status(&self) -> Status {
        let config = self.config.read().expect("config lock poisoned");
        let live = self.live_connections();
        let now = cert::now();

        let peer_status = |name: Option<String>, node: EndpointId| {
            let selected = live
                .iter()
                .filter(|conn| conn.remote_id() == node)
                .find_map(|conn| {
                    let paths = conn.paths();
                    let rtt = echo::current_path(&paths)?.rtt();
                    Some((
                        echo::selected_path(conn).to_string(),
                        rtt.as_micros() as u64,
                    ))
                });
            let (path, rtt_micros) = selected.unzip();
            let last_seen = self.seen_at(&node);
            let (tags, issued, expires) = match self.policy.cache.standing(&node, now) {
                Some(s) => (s.tags, Some(s.issued), Some(s.expires)),
                None => (Vec::new(), None, None),
            };
            PeerStatus {
                name,
                node,
                path,
                rtt_micros,
                last_seen,
                tags,
                issued,
                expires,
            }
        };

        // `[[peer]]` entries, then members known by certificate, then the issuer (before this
        // node has synced, it may be the only one known), then anyone else connected, each
        // listed once.
        let me = self.endpoint.id();
        let mut members = self.policy.cache.members(now);
        members.sort_by(|a, b| a.1.name.cmp(&b.1.name));
        let mut listed = BTreeSet::new();
        let peers = config
            .peers
            .iter()
            .map(|p| (Some(p.name.clone()), p.node))
            .chain(members.into_iter().map(|(node, m)| (Some(m.name), node)))
            .chain(
                config
                    .network
                    .issuer
                    .map(|issuer| (self.cert_name(&issuer), issuer)),
            )
            .chain(
                live.iter()
                    .map(|c| (self.cert_name(&c.remote_id()), c.remote_id())),
            )
            .filter(|(_, node)| *node != me && listed.insert(*node))
            .map(|(name, node)| peer_status(name, node))
            .collect();

        Status {
            node: self.endpoint.id(),
            network: config.network.id,
            peers,
            forwards: self.forwards.status(),
            tun: self.tun.status(|node| {
                config
                    .peers
                    .iter()
                    .find(|p| p.node == node)
                    .map(|p| p.name.clone())
                    .or_else(|| self.cert_name(&node))
                    .unwrap_or_else(|| node.fmt_short().to_string())
            }),
            sign_in_due: self.sign_in_due(config.policy.follow),
            warnings: self.warnings(&config),
            tun_looped: self.tun.looped(),
        }
    }

    /// When the network requires sign-in and this node's certificate isn't from an auth
    /// service: the unix time it applies from.
    fn sign_in_due(&self, follow: bool) -> Option<u64> {
        let policy = self.membership.policy().filter(|_| follow)?;
        let from = policy.body().require_sign_in?;
        let Credential::Chain(chain) = self.membership.own()?.1;
        (!policy.signed_in(&chain)).then_some(from)
    }
}

/// Asks the peer for a sign of life on `conn` and waits until anything arrives. False when the
/// connection closes first.
async fn answers(conn: &Connection) -> bool {
    let arrived = || conn.stats().udp_rx.datagrams;
    let before = arrived();
    // Two packets, as the answer to a single one is held back for a while.
    let _ = conn.send_datagram(Default::default());
    let mut wait = Duration::from_millis(1);
    tokio::time::sleep(wait).await;
    let _ = conn.send_datagram(Default::default());
    loop {
        if conn.close_reason().is_some() {
            return false;
        }
        if arrived() != before {
            return true;
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(ANSWER_POLL);
    }
}

/// Logs the state of `conn` when a stream on it got no answer, to tell a lost request from a
/// dead path.
fn log_silence(conn: &Connection) {
    let paths = conn.paths();
    let stats = echo::current_path(&paths).map(|path| path.stats());
    tracing::warn!(
        peer = %conn.remote_id().fmt_short(),
        alpn = %String::from_utf8_lossy(conn.alpn()),
        path = %echo::selected_path(conn),
        rtt = ?stats.map(|s| s.rtt),
        sent = stats.map(|s| s.sent_packets),
        lost = stats.map(|s| s.lost_packets),
        black_holes = stats.map(|s| s.black_holes_detected),
        handshake_confirmed = conn.stats().frame_rx.handshake_done > 0,
        closed = ?conn.close_reason(),
        "no answer on a new stream after {}s",
        SILENCE.as_secs()
    );
}

/// Copies bytes between the Unix socket and a QUIC stream on `conn` until both directions
/// end. Logs it when the peer has sent nothing for [`SILENCE`].
async fn splice(
    stream: UnixStream,
    conn: &Connection,
    mut send: SendStream,
    mut recv: RecvStream,
) -> Result<()> {
    let (mut unix_read, mut unix_write) = stream.into_split();
    let outbound = async {
        tokio::io::copy(&mut unix_read, &mut send).await?;
        send.finish()?;
        anyhow::Ok(())
    };
    let inbound = async {
        let mut first = [0; 1024];
        let read = AsyncReadExt::read(&mut recv, &mut first);
        let n = match tokio::time::timeout(SILENCE, read).await {
            Ok(read) => read?,
            Err(_) => {
                log_silence(conn);
                AsyncReadExt::read(&mut recv, &mut first).await?
            }
        };
        unix_write.write_all(&first[..n]).await?;
        tokio::io::copy(&mut recv, &mut unix_write).await?;
        unix_write.shutdown().await?;
        anyhow::Ok(())
    };
    // The first failure ends both directions, so a refused or lost stream closes the
    // socket instead of waiting on a client that waits for a reply.
    tokio::try_join!(outbound, inbound)?;
    Ok(())
}

/// Binds the CLI socket, replacing a stale socket from a previous run. It's private to
/// the daemon's user, or, for a system daemon (one running as root, or one bound to
/// [`ipc::SYSTEM_SOCKET`] as a service user), open to every local user, who may each do
/// what their [`Rights`] allow.
pub async fn bind_socket(path: &Path) -> Result<UnixListener> {
    let shared = starmole_core::is_root() || path == Path::new(ipc::SYSTEM_SOCKET);
    // Only a directory made here gets a mode: an existing one, like a home directory someone
    // pointed the socket into, is left as its owner set it.
    if let Some(dir) = path.parent().filter(|dir| !dir.exists()) {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let mode = if shared { 0o755 } else { 0o700 };
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))?;
    }
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            anyhow::bail!("another daemon is already listening on {}", path.display());
        }
        std::fs::remove_file(path)?;
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    let mode = if shared { 0o666 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

/// Bytes of log lines in one [`Response::Log`], leaving room under [`MAX_FRAME`] for the
/// encoding.
const LOG_FRAME: usize = MAX_FRAME / 2;

/// Sends `entries` as [`Response::Log`] frames of up to [`LOG_FRAME`] bytes of lines, or nothing
/// if there are none.
async fn send_entries(stream: &mut UnixStream, entries: &[audit::Entry]) -> Result<()> {
    for lines in log_frames(entries) {
        write_frame(stream, &Response::Log(lines)).await?;
    }
    Ok(())
}

fn log_frames(entries: &[audit::Entry]) -> Vec<Vec<String>> {
    let mut frames = Vec::new();
    let mut lines = Vec::new();
    let mut size = 0;
    for line in entries.iter().map(audit::Entry::to_json) {
        if !lines.is_empty() && size + line.len() > LOG_FRAME {
            frames.push(std::mem::take(&mut lines));
            size = 0;
        }
        size += line.len();
        lines.push(line);
    }
    if !lines.is_empty() {
        frames.push(lines);
    }
    frames
}

/// What a local user may ask of the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Rights {
    /// Anything: root, the daemon's own user and `[daemon] operators`.
    All,
    /// Look, and open these services, from `[daemon.open]`.
    Open { user: String, services: Vec<String> },
    /// Only look.
    Look,
}

impl Rights {
    /// Those of a client running as `uid`, with the daemon running as `me`.
    fn of(uid: u32, me: u32, config: DaemonConfig) -> Self {
        let is_client = |name: &str| Account::by_name(name).is_ok_and(|account| account.uid == uid);
        if uid == 0 || uid == me || config.operators.iter().any(|name| is_client(name)) {
            return Self::All;
        }
        config
            .open
            .into_iter()
            .find(|(user, _)| is_client(user))
            .map_or(Self::Look, |(user, services)| Self::Open { user, services })
    }

    /// Whether they cover `request`. A stream for [`Rights::Open`] still has to ask for one
    /// of its services: see [`services::allowed_request`].
    fn permit(&self, request: &Request) -> bool {
        match request {
            Request::Status
            | Request::Ping { .. }
            | Request::WhyRelayed { .. }
            | Request::Policy
            | Request::Signed
            | Request::IssuedBy { .. }
            | Request::Resolve { .. }
            | Request::CertEnd { .. } => true,
            // Shell, exec and forwards are streams too, on other protocols.
            Request::OpenStream { alpn, .. } => match self {
                Self::All => true,
                Self::Open { .. } => alpn == services::ALPN,
                Self::Look => false,
            },
            // Asked after a stream failed.
            Request::WhyRefused { .. } => *self != Self::Look,
            Request::Reload
            | Request::TunUp
            | Request::TunDown
            | Request::Invite(_)
            | Request::Retag { .. }
            | Request::Join { .. }
            | Request::Log { .. }
            | Request::FollowLog { .. }
            | Request::Install { .. }
            | Request::Refresh
            | Request::Access
            | Request::Publish { .. } => *self == Self::All,
        }
    }
}

/// What a local user without the [`Rights`] for `request` is told.
fn refusal(request: &Request) -> &'static str {
    match request {
        Request::OpenStream { alpn, .. } if alpn == services::ALPN => {
            "only root, the daemon's own user, [daemon] operators and users with services under \
             [daemon.open] may do that"
        }
        _ => "only root, the daemon's own user and [daemon] operators may do that",
    }
}

/// The systemd credential with this node's key, for `LoadCredentialEncrypted=`.
const KEY_CREDENTIAL: &str = "starmole.identity";

/// Where this node's key is: the credential in `credentials`, systemd's
/// `$CREDENTIALS_DIRECTORY`, when the unit passes one, so the key can be sealed at rest;
/// or else `identity.key` in the config directory.
fn identity_key(dir: &ConfigDir, credentials: Option<&std::ffi::OsStr>) -> PathBuf {
    credentials
        .map(|credentials| Path::new(credentials).join(KEY_CREDENTIAL))
        .filter(|path| path.exists())
        .unwrap_or_else(|| dir.identity_key())
}

/// Runs the daemon until SIGINT or SIGTERM.
pub async fn run(dir: ConfigDir, socket: PathBuf) -> Result<()> {
    let key_path = identity_key(&dir, std::env::var_os("CREDENTIALS_DIRECTORY").as_deref());
    if !key_path.exists() {
        anyhow::bail!(
            "no identity at {}, run `starmole init` first",
            key_path.display()
        );
    }
    let config = dir.load_config()?;
    let listener = bind_socket(&socket).await?;
    let daemon = Builder::new(dir, config).start().await?;
    let node = daemon.endpoint().id();
    tracing::info!(%node, socket = %socket.display(), "daemon started");
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let result = tokio::select! {
        r = daemon.serve(listener) => r,
        _ = tokio::signal::ctrl_c() => Ok(()),
        _ = sigterm.recv() => Ok(()),
    };
    tracing::info!("shutting down");
    let _ = std::fs::remove_file(&socket);
    daemon.shutdown().await?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_entry_keeps_the_addresses_in_its_machines_certificate() {
        let id = || iroh::SecretKey::generate().public();
        let (me, bare, set, other) = (id(), id(), id(), id());
        let config = Config::parse(&format!(
            "[network]\nid = \"{}\"\n\
             [[peer]]\nname = \"bare\"\nnode = \"{bare}\"\n\
             [[peer]]\nname = \"set\"\nnode = \"{set}\"\nipv4 = \"100.64.0.9\"\n\
             routes = [\"10.9.0.0/16\"]\n",
            id()
        ))
        .unwrap();
        let member = |node, ipv4: &str| {
            let identity = Identity {
                name: "n".into(),
                tags: vec![],
                user: None,
                groups: vec![],
                ipv4: Some(ipv4.parse().unwrap()),
                routes: vec!["192.168.1.0/24".parse().unwrap()],
            };
            (node, identity)
        };
        let members = vec![
            member(me, "100.64.0.1"),
            member(bare, "100.64.0.2"),
            member(set, "100.64.0.3"),
            member(other, "100.64.0.4"),
        ];
        let peers = tun_peers(&config, me, members);
        let mut got: Vec<_> = peers
            .iter()
            .map(|p| (p.id, p.ipv4.unwrap().to_string(), p.routes[0].to_string()))
            .collect();
        let expected = |node, ipv4: &str, route: &str| (node, ipv4.into(), route.into());
        let mut want = vec![
            expected(bare, "100.64.0.2", "192.168.1.0/24"),
            expected(set, "100.64.0.9", "10.9.0.0/16"),
            expected(other, "100.64.0.4", "192.168.1.0/24"),
        ];
        got.sort();
        want.sort();
        assert_eq!(got, want);

        // Without a certificate an entry has what it says and nothing else.
        let alone = tun_peers(&config, me, vec![]);
        assert_eq!(alone.len(), 2);
        assert!(alone[0].ipv4.is_none() && alone[0].routes.is_empty());
    }

    #[test]
    fn log_frames_split_by_size_and_keep_order() {
        assert!(log_frames(&[]).is_empty());
        let entry = |n: usize| audit::Entry {
            time: 1,
            event: format!("e{n}"),
            peer: None,
            fields: [("detail".to_string(), "x".repeat(1_000))].into(),
        };
        let entries: Vec<_> = (0..1_000).map(entry).collect();
        let frames = log_frames(&entries);
        assert!(frames.len() > 1);
        for frame in &frames {
            let size: usize = frame.iter().map(String::len).sum();
            assert!(size <= LOG_FRAME);
        }
        assert_eq!(
            frames.concat(),
            entries
                .iter()
                .map(audit::Entry::to_json)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_key_comes_from_a_systemd_credential_when_there_is_one() {
        let (config, credentials) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let dir = ConfigDir::new(config.path());
        let own = dir.identity_key();
        assert_eq!(identity_key(&dir, None), own);
        // A credentials directory without it, as for a unit passing other credentials.
        assert_eq!(
            identity_key(&dir, Some(credentials.path().as_os_str())),
            own
        );
        let credential = credentials.path().join("starmole.identity");
        std::fs::write(&credential, "").unwrap();
        assert_eq!(
            identity_key(&dir, Some(credentials.path().as_os_str())),
            credential
        );
    }

    #[test]
    fn whose_rights_are_whose() {
        let me = Account::current().unwrap();
        let (daemon, stranger) = (me.uid + 1, me.uid + 2);
        let config = |operators: &[&str], open: &[&str]| DaemonConfig {
            operators: operators.iter().map(ToString::to_string).collect(),
            open: open
                .iter()
                .map(|user| (user.to_string(), vec!["grafana".to_string()]))
                .collect(),
        };
        let name = me.name.as_str();
        let of = |uid, config| Rights::of(uid, daemon, config);

        assert_eq!(of(0, config(&[], &[])), Rights::All, "root");
        assert_eq!(of(daemon, config(&[], &[])), Rights::All, "the daemon's");
        assert_eq!(of(me.uid, config(&[name], &[])), Rights::All, "operator");
        assert_eq!(of(me.uid, config(&[name], &[name])), Rights::All, "both");
        assert_eq!(
            of(me.uid, config(&[], &["no-such-user", name])),
            Rights::Open {
                user: me.name.clone(),
                services: vec!["grafana".into()]
            }
        );
        assert_eq!(of(me.uid, config(&[], &[])), Rights::Look, "not listed");
        assert_eq!(of(stranger, config(&[name], &[name])), Rights::Look);
        assert_eq!(
            of(stranger, config(&["no-such-user"], &["no-such-user"])),
            Rights::Look
        );
    }

    #[test]
    fn what_rights_permit() {
        let open = Rights::Open {
            user: "monitor".into(),
            services: vec!["grafana".into()],
        };
        let stream = |alpn: &[u8]| Request::OpenStream {
            peer: "home".into(),
            alpn: alpn.to_vec(),
        };
        let ping = Request::Ping {
            peer: "home".into(),
            seq: 1,
        };
        for looks in [&Request::Status, &ping] {
            for rights in [&Rights::All, &open, &Rights::Look] {
                assert!(rights.permit(looks), "{rights:?}: {looks:?}");
            }
        }
        let why = Request::WhyRefused {
            peer: "home".into(),
        };
        for opens in [&stream(services::ALPN), &why] {
            assert!(Rights::All.permit(opens));
            assert!(open.permit(opens), "{opens:?}");
            assert!(!Rights::Look.permit(opens), "{opens:?}");
        }
        for changes in [
            stream(starmole_proto_shell::ALPN),
            stream(starmole_proto_shell::exec::ALPN),
            stream(starmole_proto_fwd::ALPN),
            stream(membership::ALPN),
            Request::Reload,
            Request::Refresh,
            Request::Access,
            Request::TunUp,
            Request::TunDown,
            Request::Join {
                token: String::new(),
            },
            Request::Retag {
                node: String::new(),
                tags: Vec::new(),
            },
            // The connection log says who connected, so it's not for everyone either.
            Request::Log { limit: 10 },
            Request::FollowLog { limit: 10 },
            Request::Install {
                text: String::new(),
            },
        ] {
            assert!(Rights::All.permit(&changes));
            assert!(!open.permit(&changes), "{changes:?}");
            assert!(!Rights::Look.permit(&changes), "{changes:?}");
        }
    }

    #[test]
    fn a_refused_service_points_at_daemon_open() {
        let stream = |alpn: &[u8]| Request::OpenStream {
            peer: "home".into(),
            alpn: alpn.to_vec(),
        };
        assert!(refusal(&stream(services::ALPN)).contains("[daemon.open]"));
        for other in [stream(starmole_proto_shell::ALPN), Request::Reload] {
            assert!(!refusal(&other).contains("[daemon.open]"), "{other:?}");
        }
    }
}
