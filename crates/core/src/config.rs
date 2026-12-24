//! On-disk configuration: `config.toml` plus key files in one directory.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use iroh::RelayUrl;
use serde::{Deserialize, Deserializer};
use url::Url;

use crate::cert::Chain;
use crate::congestion::Congestion;
use crate::forward::{ExposeRule, LocalForward, SocksListen};
use crate::{EndpointId, keyfile, network::NetworkId};

/// The config directory of a daemon running as root.
pub const SYSTEM_CONFIG_DIR: &str = "/etc/starmole";

/// Directory holding `config.toml`, `identity.key` and optionally `network.key`.
#[derive(Debug, Clone)]
pub struct ConfigDir {
    path: PathBuf,
    /// Where the network key is, when it isn't kept in the directory.
    network_key: Option<PathBuf>,
}

impl ConfigDir {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            network_key: None,
        }
    }

    /// The same directory with the network key at `path`, as for a key kept on a stick
    /// that's only plugged in to sign.
    pub fn with_network_key(mut self, path: impl Into<PathBuf>) -> Self {
        self.network_key = Some(path.into());
        self
    }

    /// A system daemon's directory, `/etc/starmole`.
    pub fn system() -> Self {
        Self::new(SYSTEM_CONFIG_DIR)
    }

    /// `/etc/starmole` for root, which is where a system daemon keeps its identity. For anyone
    /// else `$XDG_CONFIG_HOME/starmole`, falling back to `~/.config/starmole`.
    pub fn default_location() -> Result<Self> {
        if crate::is_root() {
            return Ok(Self::system());
        }
        let base = match std::env::var_os("XDG_CONFIG_HOME") {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => {
                let home =
                    std::env::var_os("HOME").context("neither XDG_CONFIG_HOME nor HOME set")?;
                PathBuf::from(home).join(".config")
            }
        };
        Ok(Self::new(base.join("starmole")))
    }

    /// [`ConfigDir::default_location`], or the system daemon's directory when you have no
    /// directory of your own and it exists: commands then act on the daemon you'd talk to.
    pub fn your_daemons() -> Result<Self> {
        Ok(Self::own_or(Self::default_location()?, Self::system()))
    }

    fn own_or(own: Self, system: Self) -> Self {
        if !own.path.exists() && system.path.exists() {
            system
        } else {
            own
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn config_file(&self) -> PathBuf {
        self.path.join("config.toml")
    }

    pub fn identity_key(&self) -> PathBuf {
        self.path.join("identity.key")
    }

    /// This node's certificate chain, as installed by `starmole cert install`.
    pub fn cert_file(&self) -> PathBuf {
        self.path.join("cert")
    }

    pub fn network_key(&self) -> PathBuf {
        self.network_key
            .clone()
            .unwrap_or_else(|| self.path.join("network.key"))
    }

    /// The newest revocation list and policy signed with the network key here, by the CLI.
    pub fn network_state(&self) -> PathBuf {
        self.path.join("network.state")
    }

    /// Certificates and the revocation list learned from other members.
    pub fn known_peers(&self) -> PathBuf {
        self.path.join("peers")
    }

    /// The addresses the daemon listened on last, to listen there again.
    pub fn listen_addrs(&self) -> PathBuf {
        self.path.join("listen")
    }

    /// The network key's cert making this node an issuer, from `starmole cert install`.
    pub fn issuer_cert(&self) -> PathBuf {
        self.path.join("issuer.cert")
    }

    /// Invites and issued names, when this node issues certificates.
    pub fn issuer_state(&self) -> PathBuf {
        self.path.join("issuer")
    }

    /// Writes `chain` as this node's certificate.
    pub fn save_cert(&self, chain: &Chain) -> Result<()> {
        let path = self.cert_file();
        keyfile::replace(&path, format!("{}\n", chain.to_text()).as_bytes())
            .with_context(|| format!("writing {}", path.display()))
    }

    /// Sets `[network] id` and `issuer` in `config.toml`, keeping the rest of the file
    /// as it is. Fails if the file names another network. Leaves the file alone when it
    /// already says this, so a read-only config (from Nix, say) can name the network.
    pub fn join_network(&self, network: NetworkId, issuer: EndpointId) -> Result<()> {
        self.edit_config(|text| set_network(text, network, issuer))
    }

    /// Rewrites `config.toml` (empty if it doesn't exist) with `edit`. Leaves the file alone
    /// when nothing changes.
    pub fn edit_config(&self, edit: impl FnOnce(&str) -> Result<String>) -> Result<()> {
        let path = self.config_file();
        let current = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(file_error(e, "reading", &path)),
        };
        let text = edit(&current).with_context(|| format!("editing {}", path.display()))?;
        if text == current {
            return Ok(());
        }
        std::fs::create_dir_all(&self.path)?;
        keyfile::replace(&path, text.as_bytes()).map_err(|e| file_error(e, "writing", &path))
    }

    /// Loads `config.toml`, or the defaults if it doesn't exist.
    pub fn load_config(&self) -> Result<Config> {
        let path = self.config_file();
        match std::fs::read_to_string(&path) {
            Ok(text) => Config::parse(&text).with_context(|| format!("loading {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(file_error(e, "reading", &path)),
        }
    }
}

/// `reading /etc/starmole/config.toml`, with a hint when it's root that's missing.
fn file_error(e: std::io::Error, doing: &str, path: &Path) -> anyhow::Error {
    let hint = match e.kind() {
        std::io::ErrorKind::PermissionDenied => " (try sudo)",
        _ => "",
    };
    anyhow::Error::new(e).context(format!("{doing} {}{hint}", path.display()))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default, rename = "peer")]
    pub peers: Vec<PeerConfig>,
    #[serde(default)]
    pub expose: ExposeConfig,
    #[serde(default)]
    pub tun: TunConfig,
    /// Capabilities granted by certificate claims.
    #[serde(default)]
    pub allow: Vec<AllowRule>,
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub credential: CredentialConfig,
    /// What this machine offers peers by name, under `[services.<name>]`.
    #[serde(default)]
    pub services: BTreeMap<String, Service>,
    /// Services other machines offer, kept open on a local port, under `[open.<name>]`.
    #[serde(default)]
    pub open: BTreeMap<String, OpenService>,
    /// Signing machines in, when this machine is an auth service.
    #[serde(default)]
    pub exchange: ExchangeConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    /// The node to learn the other members from while this one knows none: the issuer that
    /// invited it, or else the auth service it signs in at.
    pub fn first_contact(&self) -> Option<EndpointId> {
        let service = self.credential.service.as_ref().map(|service| service.node);
        self.network.issuer.or(service)
    }

    fn validate(&self) -> Result<()> {
        let mut names = HashSet::new();
        let mut nodes = HashSet::new();
        for peer in &self.peers {
            if !is_name(&peer.name) {
                bail!(
                    "peer name {:?} may only contain letters, digits, -, _ and .",
                    peer.name
                );
            }
            if !names.insert(peer.name.as_str()) {
                bail!("duplicate peer name {:?}", peer.name);
            }
            if !nodes.insert(peer.node) {
                bail!(
                    "peer {:?}: node {} is listed twice",
                    peer.name,
                    peer.node.fmt_short()
                );
            }
            if peer.name.parse::<EndpointId>().is_ok() {
                bail!("peer name {:?} looks like a node id", peer.name);
            }
        }
        if let Some(service) = &self.credential.service
            && service.kinds.is_empty()
        {
            bail!("[credential.service]: `kinds` has to say which proofs it takes, like [\"ssh\"]");
        }
        for name in self.services.keys() {
            if !is_name(name) {
                bail!("service name {name:?} may only contain letters, digits, -, _ and .");
            }
        }
        for (name, open) in &self.open {
            if !is_name(name) {
                bail!("[open.{name}]: a service name may only contain letters, digits, -, _ and .");
            }
            if open.from.is_empty() {
                bail!(
                    "[open.{name}]: `from` has to say which machines may answer, like [\"tag:server\"]"
                );
            }
            if open.from.contains(&Selector::Member) {
                bail!(
                    "[open.{name}]: `from` can't be `member`: any machine in the network could then \
                     answer as {name}. Name the machines, or a tag only they have"
                );
            }
        }
        let mut listens = HashSet::new();
        let all_listens = self.peers.iter().flat_map(|p| {
            p.forward
                .iter()
                .map(|f| f.listen)
                .chain(p.socks.map(|s| s.0))
                .map(move |addr| (p.name.as_str(), addr))
        });
        for (peer, addr) in all_listens {
            if !listens.insert(addr) {
                bail!("peer {peer:?}: {addr} is used by more than one forward");
            }
        }
        for (name, open) in &self.open {
            if !listens.insert(open.listen.0) {
                bail!("[open.{name}]: {} is used by a forward too", open.listen.0);
            }
        }
        let user_lists = self
            .peers
            .iter()
            .map(|p| (format!("peer {:?}", p.name), &p.caps, &p.users))
            .chain(
                self.allow
                    .iter()
                    .map(|r| ("[[allow]]".to_string(), &r.caps, &r.users)),
            );
        for (what, caps, users) in user_lists {
            let runs_commands = caps
                .iter()
                .any(|c| matches!(c, CapName::Shell | CapName::Exec));
            if !users.is_empty() && !runs_commands {
                bail!("{what}: `as` only applies to the shell and exec caps");
            }
            for user in users {
                check_user_name(user).with_context(|| what.clone())?;
            }
        }
        for user in &self.daemon.operators {
            check_user_name(user).context("[daemon] operators")?;
        }
        for (user, services) in &self.daemon.open {
            check_user_name(user).context("[daemon.open]")?;
            for service in services {
                if !is_name(service) {
                    bail!(
                        "[daemon.open] {user}: {service:?} isn't a service name, like \"grafana\""
                    );
                }
            }
        }
        if !self.allow.is_empty() && self.network.id.is_none() {
            bail!("[[allow]] needs [network] id, which certificates are checked against");
        }
        if self.tun.enable && self.network.id.is_none() {
            bail!("[tun] enable needs [network] id, which overlay addresses are derived from");
        }
        let mut ipv4s: HashSet<Ipv4Addr> = self.tun.ipv4.into_iter().collect();
        for peer in &self.peers {
            if let Some(ip) = peer.ipv4
                && !ipv4s.insert(ip)
            {
                bail!("peer {:?}: ipv4 {ip} is used twice", peer.name);
            }
        }
        Ok(())
    }

    /// Resolves a peer alias or a literal node id.
    pub fn resolve_peer(&self, name_or_id: &str) -> Result<EndpointId> {
        if let Some(peer) = self.peers.iter().find(|p| p.name == name_or_id) {
            return Ok(peer.node);
        }
        name_or_id
            .parse()
            .with_context(|| format!("{name_or_id:?} is neither a known peer nor a node id"))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub id: Option<NetworkId>,
    /// Relays to use, in order. Empty disables relaying.
    #[serde(default = "default_relays")]
    pub relays: Vec<Relay>,
    /// Where to publish and resolve node addresses: `true` (n0's service, the default),
    /// `false`, or `{ pkarr = "https://…/pkarr", dns = "…" }` for a self-hosted
    /// iroh-dns-server.
    #[serde(default)]
    pub address_lookup: AddressLookup,
    /// UDP port to listen on, for peers that dial this node by address. Random if unset.
    pub port: Option<u16>,
    /// Let that port through the host firewall, so peers behind NATs that pick a new port
    /// for every destination can connect directly. Needs root or CAP_NET_ADMIN, and CAP_NET_RAW
    /// where the firewall's rules match ipsets.
    #[serde(default = "yes")]
    pub firewall: bool,
    /// The node that renews this node's certificate. `starmole join` sets it.
    pub issuer: Option<EndpointId>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            id: None,
            relays: default_relays(),
            address_lookup: AddressLookup::N0,
            port: None,
            firewall: true,
            issuer: None,
        }
    }
}

fn yes() -> bool {
    true
}

fn default_relays() -> Vec<Relay> {
    vec![Relay::Default]
}

/// Where nodes publish their addresses and look up each other's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AddressLookup {
    /// n0's public DNS/pkarr service.
    #[default]
    N0,
    /// None: peers are only reachable by explicit address.
    Off,
    /// A self-hosted iroh-dns-server.
    Custom {
        /// Its pkarr endpoint, for publishing and resolving over HTTPS.
        pkarr: Url,
        /// Its DNS zone, for resolving over plain DNS too.
        dns: Option<String>,
    },
}

impl<'de> Deserialize<'de> for AddressLookup {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Custom {
            pkarr: Url,
            dns: Option<String>,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Enabled(bool),
            Custom(Custom),
        }

        let raw = Raw::deserialize(deserializer).map_err(|_| {
            serde::de::Error::custom(
                r#"address_lookup must be true, false or { pkarr = "https://…", dns = "…" }"#,
            )
        })?;
        match raw {
            Raw::Enabled(true) => Ok(Self::N0),
            Raw::Enabled(false) => Ok(Self::Off),
            Raw::Custom(Custom { pkarr, dns }) => {
                if !matches!(pkarr.scheme(), "http" | "https") {
                    return Err(serde::de::Error::custom(format!(
                        "address_lookup pkarr must be an http(s) URL, got {pkarr}"
                    )));
                }
                Ok(Self::Custom { pkarr, dns })
            }
        }
    }
}

/// A relay entry: `"default"` for n0's public relays, or a relay URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Relay {
    Default,
    Url(RelayUrl),
}

impl FromStr for Relay {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        if s == "default" {
            return Ok(Relay::Default);
        }
        s.parse()
            .map(Relay::Url)
            .with_context(|| format!("invalid relay {s:?}, expected \"default\" or a URL"))
    }
}

impl fmt::Display for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Relay::Default => f.write_str("default"),
            Relay::Url(url) => url.fmt(f),
        }
    }
}

impl<'de> Deserialize<'de> for Relay {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(|e: anyhow::Error| serde::de::Error::custom(format!("{e:#}")))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub name: String,
    pub node: EndpointId,
    #[serde(default)]
    pub caps: Vec<CapName>,
    /// Local ports forwarded to this peer, `[BIND:]LPORT:HOST:RPORT`.
    #[serde(default)]
    pub forward: Vec<LocalForward>,
    /// Run a SOCKS5 proxy that connects through this peer.
    pub socks: Option<SocksListen>,
    /// The peer's IPv4 address on the tun device, if it has one (its `[tun] ipv4`).
    pub ipv4: Option<Ipv4Addr>,
    /// Subnets this machine routes to the peer when it advertises them (`accept_routes`).
    #[serde(default)]
    pub routes: Vec<IpNet>,
    /// Addresses to dial this peer at directly, e.g. on a LAN without address lookup.
    #[serde(default)]
    pub addrs: Vec<SocketAddr>,
    /// Local users this peer's shells and commands may run as, when the daemon runs as
    /// root. The first is the default.
    #[serde(default, rename = "as")]
    pub users: Vec<String>,
}

/// The daemon itself.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    /// Local users who may use and change the daemon, besides root and the user it runs
    /// as. Anyone else may only look, apart from what `open` lets them do.
    #[serde(default)]
    pub operators: Vec<String>,
    /// Local users who may open services on other machines, and which, but not change the
    /// daemon or open anything else.
    #[serde(default)]
    pub open: BTreeMap<String, Vec<String>>,
}

/// How this node gets its own credential.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialConfig {
    /// A command `starmole login` runs with this node's key as an OpenSSH public key on stdin,
    /// printing the proof for the auth service, or without one a certificate to install.
    pub helper: Option<String>,
    /// Whether the daemon runs the helper and signs in by itself, when it has no
    /// certificate and before the one it got that way runs out. For machines nobody signs
    /// in at, like servers proving themselves with a key of their own.
    #[serde(default)]
    pub renew: bool,
    /// The auth service to sign in at while this node has no network policy to find one in,
    /// as on its first boot.
    pub service: Option<ServiceHint>,
}

/// Where to sign in before the network policy says: `[credential.service]`. Nothing rests
/// on it being right: what comes back still has to verify against the network id.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceHint {
    pub node: EndpointId,
    /// The kinds of proof it takes, like `ssh` or `oidc`.
    pub kinds: Vec<String>,
    /// Addresses to dial it at directly, e.g. on a LAN without address lookup.
    #[serde(default)]
    pub addrs: Vec<SocketAddr>,
}

/// What this node lets peers with the `forward` cap reach.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposeConfig {
    #[serde(default)]
    pub forward: Vec<ExposeRule>,
    /// Subnets behind this node that peers with the `tun` cap may reach over the tun
    /// device. The node must forward (and usually masquerade) for them.
    #[serde(default)]
    pub routes: Vec<IpNet>,
}

/// Which of the subnets peers expose this machine routes to them. A peer only ever gets
/// subnets its certificate covers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AcceptRoutes {
    /// `false`: none.
    #[default]
    None,
    /// `true`: any, except a default route, anything in the overlay range and anything
    /// overlapping a network this machine is directly on. Those would take over traffic
    /// that has nothing to do with the peer.
    Safe,
    /// A list: subnets inside these, and nothing else. This is how a default route is
    /// taken from an exit node.
    Only(Vec<IpNet>),
}

impl From<bool> for AcceptRoutes {
    fn from(accept: bool) -> Self {
        if accept { Self::Safe } else { Self::None }
    }
}

impl<'de> Deserialize<'de> for AcceptRoutes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Flag(bool),
            Only(Vec<IpNet>),
        }
        Ok(match Raw::deserialize(deserializer)? {
            Raw::Flag(accept) => accept.into(),
            Raw::Only(nets) => Self::Only(nets),
        })
    }
}

/// The tun device (`starmole up`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunConfig {
    /// Bring the device up when the daemon starts.
    #[serde(default)]
    pub enable: bool,
    /// Route to subnets that peers expose.
    #[serde(default)]
    pub accept_routes: AcceptRoutes,
    /// An IPv4 address for this node on the device, for IPv4 subnet routes. Peers list it
    /// as `ipv4` on their entry for this node.
    pub ipv4: Option<Ipv4Addr>,
    /// Congestion control for tun connections.
    #[serde(default)]
    pub congestion: Congestion,
}

/// Capabilities a peer can be granted in `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub enum CapName {
    Shell,
    Exec,
    Forward,
    Tun,
    /// `service:<name>`, or `service:*` for every service.
    Service(String),
}

impl fmt::Display for CapName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shell => f.write_str("shell"),
            Self::Exec => f.write_str("exec"),
            Self::Forward => f.write_str("forward"),
            Self::Tun => f.write_str("tun"),
            Self::Service(name) => write!(f, "service:{name}"),
        }
    }
}

impl TryFrom<String> for CapName {
    type Error = String;

    fn try_from(cap: String) -> Result<Self, String> {
        Ok(match cap.as_str() {
            "shell" => Self::Shell,
            "exec" => Self::Exec,
            "forward" => Self::Forward,
            "tun" => Self::Tun,
            _ => match cap.strip_prefix("service:") {
                Some(name) if name == "*" || is_name(name) => Self::Service(name.to_string()),
                _ => {
                    return Err(format!(
                        "unknown cap {cap:?}: expected shell, exec, forward, tun or service:<name>"
                    ));
                }
            },
        })
    }
}

/// `30d`, `12h`, `15m`, `45s` or plain seconds.
pub fn parse_duration(text: &str) -> Result<u64, String> {
    let (number, unit) = match text.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&text[..i], Some(c)),
        _ => (text, None),
    };
    let n: u64 = number
        .parse()
        .map_err(|_| format!("not a duration: {text:?} (try 30d, 12h, 15m)"))?;
    let scale = match unit {
        None | Some('s') => 1,
        Some('m') => 60,
        Some('h') => 3_600,
        Some('d') => 86_400,
        Some(other) => return Err(format!("unknown unit {other:?} (use d, h, m or s)")),
    };
    n.checked_mul(scale)
        .filter(|&secs| secs > 0)
        .ok_or_else(|| format!("duration out of range: {text:?}"))
}

/// How this machine treats the network policy: `[policy]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    /// Whether to act on it, such as requiring sign-in. `false` leaves only this machine's
    /// own rules.
    pub follow: bool,
    /// Whether to take the rules signed into the network policy for this machine, after its
    /// own. Off unless set, since they let whoever holds the network key grant access here.
    pub signed_rules: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            follow: true,
            signed_rules: false,
        }
    }
}

/// Signing machines in, on an auth service: `[exchange]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeConfig {
    /// Longest certificate a sign-in gets, in seconds.
    #[serde(default = "default_exchange_ttl", deserialize_with = "duration")]
    pub ttl: u64,
    /// The command that checks each kind of proof, by kind.
    #[serde(default)]
    pub verifiers: BTreeMap<String, String>,
}

impl Default for ExchangeConfig {
    fn default() -> Self {
        Self {
            ttl: default_exchange_ttl(),
            verifiers: BTreeMap::new(),
        }
    }
}

fn default_exchange_ttl() -> u64 {
    12 * 3_600
}

fn duration<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_duration(&text).map_err(serde::de::Error::custom)
}

/// Whether `name` works as a peer or service name: letters, digits, -, _ and ..
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Something this machine offers peers by name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// Where its connections go.
    pub connect: ServiceAddr,
    /// Whether to send who's connecting, as one line of JSON, before their data.
    #[serde(default)]
    pub identity: bool,
}

/// A service other machines offer, kept open on a local port: `[open.<name>]`. Each
/// connection goes to one of the machines `from` matches, the one that answered last if it
/// still does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenService {
    /// `PORT` on loopback, or `ADDR:PORT`.
    pub listen: SocksListen,
    /// The machines that may answer. Never `member`, so no other machine can step in.
    pub from: Vec<Selector>,
}

/// `HOST:PORT`, or the path of a Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum ServiceAddr {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl TryFrom<String> for ServiceAddr {
    type Error = String;

    fn try_from(addr: String) -> Result<Self, String> {
        if addr.starts_with('/') {
            return Ok(Self::Unix(addr.into()));
        }
        addr.parse().map(Self::Tcp).map_err(|_| {
            format!("connect = {addr:?} should be IP:PORT, like 127.0.0.1:3000, or a socket path")
        })
    }
}

/// An `[[allow]]` rule: peers whose certificate matches any selector in `from` get
/// `caps`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowRule {
    pub from: Vec<Selector>,
    pub caps: Vec<CapName>,
    /// Local users shells and commands may run as, when the daemon runs as root. The
    /// first is the default.
    #[serde(default, rename = "as")]
    pub users: Vec<String>,
    /// Unix time the rule stops granting anything. Only rules signed into the network
    /// policy have one.
    #[serde(skip)]
    pub until: Option<u64>,
}

impl AllowRule {
    /// Whether the rule still grants what it says at `now`.
    pub fn in_force(&self, now: u64) -> bool {
        self.until.is_none_or(|until| now < until)
    }
}

/// Matches certificate claims: `tag:server`, `group:ops`, `user:alice@corp`,
/// `name:laptop`, `node:<id>`, or `member` for anyone with a certificate this node accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    Tag(String),
    Group(String),
    User(String),
    Name(String),
    Node(EndpointId),
    /// Any member: a peer with a certificate this node accepts.
    Member,
}

impl FromStr for Selector {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "member" {
            return Ok(Self::Member);
        }
        let (kind, value) = s
            .split_once(':')
            .filter(|(_, value)| !value.is_empty())
            .ok_or_else(|| format!("selector {s:?} should look like tag:server"))?;
        let value = value.to_string();
        Ok(match kind {
            "tag" => Self::Tag(value),
            "group" => Self::Group(value),
            "user" => Self::User(value),
            "name" => Self::Name(value),
            "node" => Self::Node(
                value
                    .parse()
                    .map_err(|_| format!("selector {s:?}: not a node id"))?,
            ),
            other => {
                return Err(format!(
                    "selector {s:?}: unknown kind {other:?} (use tag, group, user, name, node, or member alone)"
                ));
            }
        })
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tag(v) => write!(f, "tag:{v}"),
            Self::Group(v) => write!(f, "group:{v}"),
            Self::User(v) => write!(f, "user:{v}"),
            Self::Name(v) => write!(f, "name:{v}"),
            Self::Node(id) => write!(f, "node:{id}"),
            Self::Member => f.write_str("member"),
        }
    }
}

impl<'de> Deserialize<'de> for Selector {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Fails unless `name` looks like a local user name.
pub(crate) fn check_user_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        bail!("{name:?} isn't a user name");
    }
    Ok(())
}

/// `config` with `[network] id` and `issuer` set, other content untouched. Fails if it
/// names another network.
fn set_network(config: &str, network: NetworkId, issuer: EndpointId) -> Result<String> {
    let mut doc: toml_edit::DocumentMut = config.parse().context("parsing config.toml")?;
    let table = doc
        .entry("network")
        .or_insert_with(toml_edit::table)
        .as_table_mut()
        .context("[network] in config.toml isn't a table")?;
    if let Some(current) = table.get("id").and_then(|id| id.as_str())
        && current != network.to_string()
    {
        bail!("config.toml is for network {current}; remove [network] id to join another");
    }
    table["id"] = toml_edit::value(network.to_string());
    table["issuer"] = toml_edit::value(issuer.to_string());
    let text = doc.to_string();
    Config::parse(&text)?;
    Ok(text)
}

/// `config` with an `[[allow]]` rule added at the end, other content untouched. Fails if
/// the result isn't a valid config, such as for an unknown cap.
pub fn add_allow(
    config: &str,
    from: &[String],
    caps: &[String],
    users: &[String],
) -> Result<String> {
    let list = |items: &[String]| {
        toml_edit::value(
            items
                .iter()
                .map(String::as_str)
                .collect::<toml_edit::Array>(),
        )
    };
    let mut rule = toml_edit::Table::new();
    rule["from"] = list(from);
    rule["caps"] = list(caps);
    if !users.is_empty() {
        rule["as"] = list(users);
    }
    edit_allow(config, |rules| {
        rules.push(rule);
        Ok(())
    })
}

/// `config` without its `number`th `[[allow]]` rule, counting from 1 as `starmole allow list`
/// does.
pub fn remove_allow(config: &str, number: usize) -> Result<String> {
    edit_allow(config, |rules| {
        if number == 0 || number > rules.len() {
            bail!("there's no rule {number}; `starmole allow list` shows them");
        }
        rules.remove(number - 1);
        Ok(())
    })
}

/// `config` with `edit` applied to its `[[allow]]` tables. Fails if the result isn't a
/// valid config.
fn edit_allow(
    config: &str,
    edit: impl FnOnce(&mut toml_edit::ArrayOfTables) -> Result<()>,
) -> Result<String> {
    let mut doc: toml_edit::DocumentMut = config.parse().context("parsing config.toml")?;
    let rules = doc
        .entry("allow")
        .or_insert_with(|| toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new()))
        .as_array_of_tables_mut()
        .context("allow in config.toml isn't written as [[allow]] tables")?;
    edit(rules)?;
    let text = doc.to_string();
    Config::parse(&text)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    #[test]
    fn allow_rules_parse() {
        let n = node();
        let c = Config::parse(&format!(
            "[network]\nid = \"{}\"\n\n\
             [[allow]]\nfrom = [\"tag:server\", \"group:ops\", \"user:alice@corp\", \"name:laptop\", \"node:{n}\"]\ncaps = [\"shell\", \"exec\"]\n",
            node()
        ))
        .unwrap();
        assert_eq!(c.allow.len(), 1);
        assert_eq!(
            c.allow[0].from,
            vec![
                Selector::Tag("server".into()),
                Selector::Group("ops".into()),
                Selector::User("alice@corp".into()),
                Selector::Name("laptop".into()),
                Selector::Node(n),
            ]
        );
        assert_eq!(c.allow[0].caps, vec![CapName::Shell, CapName::Exec]);
    }

    #[test]
    fn open_services_say_which_machines_may_answer() {
        let c =
            Config::parse("[open.kubernetes]\nlisten = \"6443\"\nfrom = [\"tag:control-plane\"]\n")
                .unwrap();
        let open = &c.open["kubernetes"];
        assert_eq!(open.listen.0, "127.0.0.1:6443".parse().unwrap());
        assert_eq!(open.from, vec![Selector::Tag("control-plane".into())]);

        let refused = |toml: &str| format!("{:#}", Config::parse(toml).unwrap_err());
        let none = refused("[open.k]\nlisten = \"6443\"\nfrom = []\n");
        assert!(none.contains("which machines may answer"), "{none}");
        let anyone = refused("[open.k]\nlisten = \"6443\"\nfrom = [\"tag:cp\", \"member\"]\n");
        assert!(anyone.contains("can't be `member`"), "{anyone}");
        let missing = refused("[open.k]\nlisten = \"6443\"\n");
        assert!(missing.contains("from"), "{missing}");
        let bad_name = refused("[open.\"a b\"]\nlisten = \"6443\"\nfrom = [\"tag:cp\"]\n");
        assert!(bad_name.contains("service name"), "{bad_name}");
        let twice = refused(&format!(
            "[[peer]]\nname = \"vega\"\nnode = \"{}\"\nforward = [\"6443:127.0.0.1:6443\"]\n\
             [open.k]\nlisten = \"6443\"\nfrom = [\"tag:cp\"]\n",
            node()
        ));
        assert!(twice.contains("used by a forward too"), "{twice}");
    }

    #[test]
    fn ssh_cas_and_principals_are_refused_since_they_count_for_nothing() {
        let err = Config::parse("[network]\nssh_ca = [\"ssh-ed25519 AAAA\"]\n").unwrap_err();
        assert!(format!("{err:#}").contains("ssh_ca"), "{err:#}");
        let err = "principal:dev".parse::<Selector>().unwrap_err();
        assert!(err.contains("principal"), "{err}");
    }

    #[test]
    fn the_firewall_is_opened_unless_turned_off() {
        assert!(Config::parse("").unwrap().network.firewall);
        assert!(
            Config::parse("[network]\nport = 41641\n")
                .unwrap()
                .network
                .firewall
        );
        assert!(
            !Config::parse("[network]\nfirewall = false\n")
                .unwrap()
                .network
                .firewall
        );
    }

    #[test]
    fn bad_selectors_are_rejected() {
        let net = node();
        for (selector, expected) in [
            ("server", "should look like"),
            ("tag:", "should look like"),
            ("role:admin", "unknown kind"),
            ("node:nope", "not a node id"),
        ] {
            let err = Config::parse(&format!(
                "[network]\nid = \"{net}\"\n[[allow]]\nfrom = [\"{selector}\"]\ncaps = []\n"
            ))
            .unwrap_err();
            assert!(format!("{err:#}").contains(expected), "{selector}: {err:#}");
        }
    }

    #[test]
    fn allow_rules_need_a_network() {
        let err =
            Config::parse("[[allow]]\nfrom = [\"tag:server\"]\ncaps = [\"shell\"]\n").unwrap_err();
        assert!(err.to_string().contains("[network] id"), "{err}");
    }

    fn node() -> EndpointId {
        SecretKey::generate().public()
    }

    #[test]
    fn users_and_operators() {
        let c = Config::parse(&format!(
            r#"
            [network]
            id = "{}"

            [daemon]
            operators = ["alice"]

            [daemon.open]
            monitor = ["grafana", "ssh"]

            [[allow]]
            from = ["tag:admin"]
            caps = ["shell"]
            as = ["alice", "root"]

            [[allow]]
            from = ["tag:server"]
            caps = ["tun"]

            [[peer]]
            name = "ci"
            node = "{}"
            caps = ["exec"]
            as = ["ci"]
            "#,
            node(),
            node()
        ))
        .unwrap();
        assert_eq!(c.daemon.operators, ["alice"]);
        assert_eq!(c.daemon.open["monitor"], ["grafana", "ssh"]);
        assert_eq!(c.allow[0].users, ["alice", "root"]);
        assert!(c.allow[1].users.is_empty());
        assert_eq!(c.peers[0].users, ["ci"]);
    }

    #[test]
    fn rejects_bad_users() {
        let net = node();
        for (toml, expected) in [
            (
                r#"[[allow]]
                from = ["tag:a"]
                caps = ["tun"]
                as = ["alice"]"#,
                "only applies",
            ),
            (
                r#"[[allow]]
                from = ["tag:a"]
                caps = ["exec"]
                as = [""]"#,
                "isn't a user name",
            ),
            (
                r#"[[allow]]
                from = ["tag:a"]
                caps = ["shell"]
                as = ["-oops"]"#,
                "isn't a user name",
            ),
            (
                r#"[daemon]
                operators = ["a b"]"#,
                "operators",
            ),
            (
                r#"[daemon.open]
                "a b" = ["grafana"]"#,
                "[daemon.open]",
            ),
            (
                r#"[daemon.open]
                monitor = ["*"]"#,
                "isn't a service name",
            ),
            (
                r#"[daemon.open]
                monitor = ["service:grafana"]"#,
                "isn't a service name",
            ),
        ] {
            let err = Config::parse(&format!("[network]\nid = \"{net}\"\n{toml}\n")).unwrap_err();
            assert!(format!("{err:#}").contains(expected), "{toml}: {err:#}");
        }
    }

    #[test]
    fn empty_config_uses_defaults() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.network.relays, vec![Relay::Default]);
        assert_eq!(c.network.address_lookup, AddressLookup::N0);
        assert!(c.network.id.is_none());
        assert!(c.peers.is_empty());
    }

    #[test]
    fn full_config() {
        let (net, laptop) = (node(), node());
        let c = Config::parse(&format!(
            r#"
            [network]
            id = "{net}"
            relays = ["https://relay.example.com", "default"]
            address_lookup = false

            [[peer]]
            name = "laptop"
            node = "{laptop}"
            caps = ["shell", "forward"]
            "#
        ))
        .unwrap();
        assert_eq!(c.network.id, Some(NetworkId::new(net)));
        assert_eq!(
            c.network.relays,
            vec![
                Relay::Url("https://relay.example.com".parse().unwrap()),
                Relay::Default
            ]
        );
        assert_eq!(c.network.address_lookup, AddressLookup::Off);
        assert_eq!(c.peers[0].node, laptop);
        assert_eq!(c.peers[0].caps, vec![CapName::Shell, CapName::Forward]);
    }

    #[test]
    fn self_hosted_address_lookup() {
        let c = Config::parse(
            r#"
            [network]
            address_lookup = { pkarr = "https://dns.example.com/pkarr", dns = "dns.example.com" }
            "#,
        )
        .unwrap();
        assert_eq!(
            c.network.address_lookup,
            AddressLookup::Custom {
                pkarr: "https://dns.example.com/pkarr".parse().unwrap(),
                dns: Some("dns.example.com".into()),
            }
        );
        let c = Config::parse(
            r#"
            [network]
            address_lookup = { pkarr = "http://10.0.0.1:8080/pkarr" }
            "#,
        )
        .unwrap();
        assert!(matches!(
            c.network.address_lookup,
            AddressLookup::Custom { dns: None, .. }
        ));
        for bad in [
            r#"address_lookup = "yes""#,
            r#"address_lookup = { pkarr = "ftp://x/pkarr" }"#,
            r#"address_lookup = { pkarr = "not a url" }"#,
            r#"address_lookup = { pkarr = "https://x/pkarr", typo = 1 }"#,
        ] {
            let config = format!("[network]\n{bad}\n");
            assert!(Config::parse(&config).is_err(), "{bad}");
        }
    }

    #[test]
    fn empty_relays_is_allowed() {
        let c = Config::parse("[network]\nrelays = []").unwrap();
        assert!(c.network.relays.is_empty());
    }

    #[test]
    fn rejects_bad_relay() {
        assert!(Config::parse("[network]\nrelays = [\"not a url\"]").is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        assert!(Config::parse("[network]\nrelay = []").is_err());
        assert!(Config::parse("[nope]").is_err());
    }

    #[test]
    fn rejects_unknown_cap() {
        let err = Config::parse(&format!(
            "[[peer]]\nname = \"a\"\nnode = \"{}\"\ncaps = [\"root\"]",
            node()
        ));
        assert!(err.is_err());
    }

    #[test]
    fn rejects_duplicate_peer_names() {
        let toml = format!(
            "[[peer]]\nname = \"a\"\nnode = \"{}\"\n[[peer]]\nname = \"a\"\nnode = \"{}\"",
            node(),
            node()
        );
        assert!(
            Config::parse(&toml)
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
    }

    #[test]
    fn rejects_duplicate_peer_nodes() {
        let n = node();
        let toml = format!(
            "[[peer]]\nname = \"a\"\nnode = \"{n}\"\n[[peer]]\nname = \"b\"\nnode = \"{n}\""
        );
        assert!(
            Config::parse(&toml)
                .unwrap_err()
                .to_string()
                .contains("twice")
        );
    }

    #[test]
    fn rejects_peer_name_that_is_a_node_id() {
        let toml = format!("[[peer]]\nname = \"{}\"\nnode = \"{}\"", node(), node());
        assert!(Config::parse(&toml).is_err());
    }

    #[test]
    fn rejects_bad_peer_names() {
        for name in ["", "has space", "quo\\\"te", "sl/ash"] {
            let toml = format!("[[peer]]\nname = {name:?}\nnode = \"{}\"", node());
            assert!(Config::parse(&toml).is_err(), "{name:?}");
        }
        let toml = format!("[[peer]]\nname = \"work-pc_2.lan\"\nnode = \"{}\"", node());
        assert!(Config::parse(&toml).is_ok());
    }

    #[test]
    fn resolve_peer_by_alias_and_id() {
        let (laptop, other) = (node(), node());
        let c =
            Config::parse(&format!("[[peer]]\nname = \"laptop\"\nnode = \"{laptop}\"")).unwrap();
        assert_eq!(c.resolve_peer("laptop").unwrap(), laptop);
        assert_eq!(c.resolve_peer(&other.to_string()).unwrap(), other);
        assert!(c.resolve_peer("unknown").is_err());
    }

    #[test]
    fn forwards_socks_and_expose() {
        let c = Config::parse(&format!(
            r#"
            [[peer]]
            name = "work"
            node = "{}"
            forward = ["8250:localhost:8250", "12222:127.0.0.1:22"]
            socks = "1080"

            [expose]
            forward = ["127.0.0.1:22", "10.0.0.0/8"]
            "#,
            node()
        ))
        .unwrap();
        let work = &c.peers[0];
        assert_eq!(work.forward.len(), 2);
        assert_eq!(work.forward[1].listen, "127.0.0.1:12222".parse().unwrap());
        assert_eq!(work.socks.unwrap().0, "127.0.0.1:1080".parse().unwrap());
        assert_eq!(c.expose.forward.len(), 2);
    }

    #[test]
    fn rejects_bad_forward_and_expose_entries() {
        let peer = format!("[[peer]]\nname = \"a\"\nnode = \"{}\"\n", node());
        assert!(Config::parse(&format!("{peer}forward = [\"nope\"]")).is_err());
        assert!(Config::parse(&format!("{peer}socks = \"x\"")).is_err());
        assert!(Config::parse("[expose]\nforward = [\"localhost:22\"]").is_err());
        assert!(Config::parse("[expose]\nnope = []").is_err());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30d"), Ok(30 * 86_400));
        assert_eq!(parse_duration("12h"), Ok(12 * 3_600));
        assert_eq!(parse_duration("15m"), Ok(900));
        assert_eq!(parse_duration("45s"), Ok(45));
        assert_eq!(parse_duration("3600"), Ok(3600));
        for bad in [
            "",
            "d",
            "0",
            "0d",
            "1w",
            "-1d",
            "1.5h",
            "99999999999999999999d",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn exchange_settings_parse() {
        assert_eq!(Config::parse("").unwrap().exchange.ttl, 12 * 3_600);
        let c = Config::parse(
            "[exchange]\nttl = \"4h\"\n[exchange.verifiers]\nssh = \"verify --ca x\"",
        )
        .unwrap();
        assert_eq!(c.exchange.ttl, 4 * 3_600);
        assert_eq!(c.exchange.verifiers["ssh"], "verify --ca x");
        assert!(Config::parse("[exchange]\nttl = \"soon\"").is_err());
    }

    #[test]
    fn services_and_their_caps_parse() {
        let net = format!("[network]\nid = \"{}\"\n", NetworkId::new(node()));
        let c = Config::parse(&format!(
            "{net}[[allow]]\nfrom = [\"tag:a\"]\ncaps = [\"service:grafana\", \"service:*\"]\n\
             [services.grafana]\nconnect = \"127.0.0.1:3000\"\n\
             [services.app]\nconnect = \"/run/app.sock\"\nidentity = true\n",
        ))
        .unwrap();
        assert_eq!(
            c.allow[0].caps,
            [
                CapName::Service("grafana".into()),
                CapName::Service("*".into())
            ]
        );
        assert_eq!(
            c.services["grafana"].connect,
            ServiceAddr::Tcp("127.0.0.1:3000".parse().unwrap())
        );
        assert!(!c.services["grafana"].identity);
        assert_eq!(
            c.services["app"].connect,
            ServiceAddr::Unix("/run/app.sock".into())
        );
        assert!(c.services["app"].identity);

        let allow = |cap: &str| format!("{net}[[allow]]\nfrom = [\"tag:a\"]\ncaps = [\"{cap}\"]");
        for bad in ["service:", "service:a b", "services:x", "teleport"] {
            assert!(Config::parse(&allow(bad)).is_err(), "{bad}");
        }
        for bad in [
            "[services.grafana]\nconnect = \"localhost:3000\"",
            "[services.grafana]\nconnect = \"3000\"",
            "[services.\"a b\"]\nconnect = \"127.0.0.1:1\"",
            "[services.grafana]\nconnect = \"127.0.0.1:1\"\nnope = 1",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_listen_address_used_twice() {
        let toml = format!(
            "[[peer]]\nname = \"a\"\nnode = \"{}\"\nforward = [\"1080:h:80\"]\n\
             [[peer]]\nname = \"b\"\nnode = \"{}\"\nsocks = \"1080\"",
            node(),
            node()
        );
        let err = Config::parse(&toml).unwrap_err().to_string();
        assert!(err.contains("more than one forward"), "{err}");
    }

    #[test]
    fn tun_section_and_peer_ipv4() {
        let (net, peer) = (node(), node());
        let c = Config::parse(&format!(
            r#"
            [network]
            id = "{net}"

            [tun]
            enable = true
            accept_routes = true
            ipv4 = "100.64.7.2"

            [expose]
            routes = ["192.168.1.0/24"]

            [[peer]]
            name = "work"
            node = "{peer}"
            caps = ["tun"]
            ipv4 = "100.64.7.1"
            "#
        ))
        .unwrap();
        assert!(c.tun.enable && c.tun.accept_routes == AcceptRoutes::Safe);
        let listed = Config::parse("[tun]\naccept_routes = [\"0.0.0.0/0\"]").unwrap();
        assert_eq!(
            listed.tun.accept_routes,
            AcceptRoutes::Only(vec!["0.0.0.0/0".parse().unwrap()])
        );
        assert_eq!(
            Config::parse("").unwrap().tun.accept_routes,
            AcceptRoutes::None
        );
        assert!(Config::parse("[tun]\naccept_routes = \"yes\"").is_err());
        assert_eq!(c.tun.ipv4, Some("100.64.7.2".parse().unwrap()));
        assert_eq!(
            c.expose.routes,
            vec!["192.168.1.0/24".parse::<IpNet>().unwrap()]
        );
        assert_eq!(c.peers[0].ipv4, Some("100.64.7.1".parse().unwrap()));
        assert_eq!(c.peers[0].caps, vec![CapName::Tun]);
    }

    #[test]
    fn tun_needs_a_network_id() {
        let err = Config::parse("[tun]\nenable = true")
            .unwrap_err()
            .to_string();
        assert!(err.contains("[network] id"), "{err}");
        assert!(Config::parse("[tun]\nenable = false").is_ok());
    }

    #[test]
    fn rejects_duplicate_tun_ipv4() {
        let toml = format!(
            "[tun]\nipv4 = \"100.64.0.1\"\n[[peer]]\nname = \"a\"\nnode = \"{}\"\nipv4 = \"100.64.0.1\"",
            node()
        );
        assert!(
            Config::parse(&toml)
                .unwrap_err()
                .to_string()
                .contains("used twice")
        );
    }

    #[test]
    fn port_and_peer_addrs() {
        let c = Config::parse(&format!(
            "[network]\nport = 4433\n[[peer]]\nname = \"lan\"\nnode = \"{}\"\naddrs = [\"10.0.0.2:4433\", \"[fd00::2]:4433\"]",
            node()
        ))
        .unwrap();
        assert_eq!(c.network.port, Some(4433));
        assert_eq!(c.peers[0].addrs.len(), 2);
        assert!(Config::parse("[network]\nport = 70000").is_err());
        let bad = format!(
            "[[peer]]\nname = \"a\"\nnode = \"{}\"\naddrs = [\"host:1\"]",
            node()
        );
        assert!(Config::parse(&bad).is_err());
    }

    #[test]
    fn credential_service() {
        let parse = |rest: &str| {
            Config::parse(&format!(
                "[credential.service]\nnode = \"{}\"\n{rest}",
                node()
            ))
        };
        let c = parse("kinds = [\"ssh\"]\naddrs = [\"10.0.0.2:4433\"]").unwrap();
        let service = c.credential.service.unwrap();
        assert_eq!(service.kinds, ["ssh"]);
        assert_eq!(service.addrs.len(), 1);
        let c = parse("kinds = [\"ssh\"]").unwrap();
        assert!(c.credential.service.unwrap().addrs.is_empty());
        assert!(parse("").is_err(), "kinds left out");
        assert!(parse("kinds = []").is_err(), "no kinds");
        assert!(Config::parse("").unwrap().credential.service.is_none());
    }

    #[test]
    fn first_contact_is_the_issuer_or_else_the_auth_service() {
        let (issuer, service) = (node(), node());
        let network = format!("[network]\nissuer = \"{issuer}\"\n");
        let credential = format!("[credential.service]\nnode = \"{service}\"\nkinds = [\"ssh\"]\n");
        let contact = |text: &str| Config::parse(text).unwrap().first_contact();
        assert_eq!(contact(""), None);
        assert_eq!(contact(&credential), Some(service));
        assert_eq!(contact(&network), Some(issuer));
        assert_eq!(contact(&format!("{network}{credential}")), Some(issuer));
    }

    #[test]
    fn load_missing_config_gives_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let c = ConfigDir::new(dir.path()).load_config().unwrap();
        assert_eq!(c.network.relays, vec![Relay::Default]);
    }

    #[test]
    fn load_invalid_config_names_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let cd = ConfigDir::new(dir.path());
        std::fs::write(cd.config_file(), "[nope]").unwrap();
        let err = format!("{:#}", cd.load_config().unwrap_err());
        assert!(err.contains("config.toml"), "{err}");
    }

    #[test]
    fn set_network_keeps_the_rest_of_the_file() {
        let (net, issuer) = (NetworkId::new(node()), node());
        let before = "# my laptop\n[network]\nport = 4242 # fixed\n\n[[peer]]\nname = \"a\"\nnode = \"NODE\"\n"
            .replace("NODE", &node().to_string());
        let after = set_network(&before, net, issuer).unwrap();
        assert!(after.contains("# my laptop"), "{after}");
        assert!(after.contains("port = 4242 # fixed"), "{after}");
        let c = Config::parse(&after).unwrap();
        assert_eq!(c.network.id, Some(net));
        assert_eq!(c.network.issuer, Some(issuer));
        assert_eq!(c.peers.len(), 1);
    }

    #[test]
    fn join_network_leaves_a_config_naming_it_alone() {
        use std::os::unix::fs::PermissionsExt;

        let (net, issuer) = (NetworkId::new(node()), node());
        let dir = tempfile::tempdir().unwrap();
        let cd = ConfigDir::new(dir.path());
        let text = format!("[network]\nid = \"{net}\"\nissuer = \"{issuer}\"\n");
        std::fs::write(cd.config_file(), &text).unwrap();
        let readonly = std::fs::Permissions::from_mode(0o444);
        std::fs::set_permissions(cd.config_file(), readonly).unwrap();
        cd.join_network(net, issuer).unwrap();
        assert_eq!(std::fs::read_to_string(cd.config_file()).unwrap(), text);
        // A different issuer still means a write, which fails on the read-only file.
        let other = node();
        assert!(cd.join_network(net, other).is_err());
    }

    #[test]
    fn set_network_on_an_empty_file() {
        let (net, issuer) = (NetworkId::new(node()), node());
        let c = Config::parse(&set_network("", net, issuer).unwrap()).unwrap();
        assert_eq!(c.network.id, Some(net));
    }

    #[test]
    fn set_network_refuses_another_network() {
        let (net, other) = (NetworkId::new(node()), NetworkId::new(node()));
        let config = format!("[network]\nid = \"{other}\"\n");
        assert!(set_network(&config, net, node()).is_err());
        // The same network again is fine, for rejoining.
        let config = format!("[network]\nid = \"{net}\"\n");
        assert!(set_network(&config, net, node()).is_ok());
    }

    #[test]
    fn commands_use_the_system_directory_only_without_one_of_their_own() {
        let root = tempfile::tempdir().unwrap();
        let (own, system) = (root.path().join("own"), root.path().join("system"));
        let pick = || ConfigDir::own_or(ConfigDir::new(&own), ConfigDir::new(&system));
        assert_eq!(pick().path(), own, "neither exists");
        std::fs::create_dir(&system).unwrap();
        assert_eq!(pick().path(), system);
        std::fs::create_dir(&own).unwrap();
        assert_eq!(pick().path(), own);
    }

    #[test]
    fn config_errors_name_the_file_and_suggest_sudo() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let cd = ConfigDir::new(dir.path());
        let rule =
            |text: &str| add_allow(text, &strings(&["tag:admin"]), &strings(&["shell"]), &[]);
        let err = format!("{:#}", cd.edit_config(rule).unwrap_err());
        assert!(
            err.contains("editing") && err.contains("config.toml"),
            "{err}"
        );
        assert!(err.contains("[network] id"), "{err}");

        std::fs::write(cd.config_file(), "").unwrap();
        std::fs::set_permissions(cd.config_file(), std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(cd.config_file()).is_err() {
            let err = format!("{:#}", cd.load_config().unwrap_err());
            assert!(err.contains("(try sudo)"), "{err}");
        }
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn allow_rules_are_added_and_removed_keeping_the_rest() {
        let net = NetworkId::new(node());
        let before = format!(
            "# home\n[network]\nid = \"{net}\"\n\n[[allow]]\nfrom = [\"tag:admin\"] # me\ncaps = [\"shell\"]\n"
        );
        let after = add_allow(
            &before,
            &strings(&["group:ops", "user:bob"]),
            &strings(&["exec", "service:grafana"]),
            &strings(&["bob"]),
        )
        .unwrap();
        assert!(
            after.contains("# home") && after.contains("# me"),
            "{after}"
        );
        let rules = Config::parse(&after).unwrap().allow;
        assert_eq!(rules.len(), 2);
        let added: Vec<String> = rules[1].from.iter().map(ToString::to_string).collect();
        assert_eq!(added, ["group:ops", "user:bob"]);
        let caps: Vec<String> = rules[1].caps.iter().map(ToString::to_string).collect();
        assert_eq!(caps, ["exec", "service:grafana"]);
        assert_eq!(rules[1].users, ["bob"]);

        let removed = remove_allow(&after, 1).unwrap();
        assert!(removed.contains("# home"), "{removed}");
        let rules = Config::parse(&removed).unwrap().allow;
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0].from,
            [Selector::Group("ops".into()), Selector::User("bob".into())]
        );
    }

    #[test]
    fn bad_allow_edits_are_refused() {
        let net = NetworkId::new(node());
        let config = format!("[network]\nid = \"{net}\"\n");
        let (from, caps) = (strings(&["tag:admin"]), strings(&["shell"]));
        let err = add_allow(&config, &from, &strings(&["root"]), &[]).unwrap_err();
        assert!(format!("{err:#}").contains("unknown cap"), "{err:#}");
        let err = add_allow(&config, &strings(&["admin"]), &caps, &[]).unwrap_err();
        assert!(format!("{err:#}").contains("tag:server"), "{err:#}");
        // Rules need a network to check certificates against.
        let err = add_allow("", &from, &caps, &[]).unwrap_err();
        assert!(format!("{err:#}").contains("[network] id"), "{err:#}");
        for number in [0, 1] {
            let err = remove_allow(&config, number).unwrap_err();
            assert!(err.to_string().contains("allow list"), "{err}");
        }
    }

    #[test]
    fn selectors_and_caps_print_as_written() {
        for text in ["tag:a", "group:b", "user:c@d", "name:f", "member"] {
            assert_eq!(text.parse::<Selector>().unwrap().to_string(), text);
        }
        for text in [
            "shell",
            "exec",
            "forward",
            "tun",
            "service:grafana",
            "service:*",
        ] {
            assert_eq!(
                CapName::try_from(text.to_string()).unwrap().to_string(),
                text
            );
        }
    }
}
