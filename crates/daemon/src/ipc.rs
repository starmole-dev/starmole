//! Messages between the CLI and the daemon over the Unix socket.
//!
//! Each socket connection carries one [`Request`]. For [`Request::OpenStream`], once the
//! daemon replies [`Response::StreamOpened`], the socket becomes a raw byte pipe to a
//! QUIC bi-stream on the peer.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use starmole_core::cert::RevocationList;
use starmole_core::enroll::InviteSpec;
use starmole_core::framing::{read_frame, write_frame};
use starmole_core::network::NetworkId;
use starmole_core::network_policy::NetworkPolicy;
use starmole_proto_tun::engine::LinkPath;
use tokio::net::UnixStream;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// Open a bi-stream to `peer` (alias or node id) on `alpn`.
    OpenStream {
        peer: String,
        alpn: Vec<u8>,
    },
    Ping {
        peer: String,
        seq: u64,
    },
    Status,
    /// Re-read `config.toml` (peers and their capabilities).
    Reload,
    /// Bring the tun device up, or restart it.
    TunUp,
    TunDown,
    /// Create an invite, as the network's issuer.
    Invite(InviteSpec),
    /// Give a member this node invited new tags, as its issuer.
    Retag {
        node: String,
        tags: Vec<String>,
    },
    /// Redeem an invite and start using its network.
    Join {
        token: String,
    },
    /// The last `limit` entries of the connection log, as [`Response::Log`] frames and then
    /// [`Response::Done`].
    Log {
        limit: usize,
    },
    /// Install a credential for this node, as `starmole cert install` would, and use it.
    Install {
        text: String,
    },
    /// Why `peer` turned this node away, if it did: asked after a stream to it failed.
    WhyRefused {
        peer: String,
    },
    /// The newest network policy this node has.
    Policy,
    /// The newest revocation list and network policy this node has, for signing the next.
    Signed,
    /// Spread a revocation list or network policy signed with the network key.
    Publish {
        revocations: Option<RevocationList>,
        policy: Option<NetworkPolicy>,
    },
    /// The node id behind a name, as `starmole shell` would resolve it.
    Resolve {
        peer: String,
    },
    /// What each known machine may do on this node.
    Access,
    /// How many machines this node knows hold a certificate `node` issued.
    IssuedBy {
        node: EndpointId,
    },
    /// Like [`Request::Log`], then each new entry as it's written, as [`Response::Log`] frames
    /// until the client goes away.
    FollowLog {
        limit: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    StreamOpened,
    Pong {
        rtt_micros: u64,
        path: String,
    },
    Status(Box<Status>),
    Reloaded,
    Done,
    Invite(String),
    Joined {
        network: NetworkId,
        name: String,
    },
    Retagged {
        node: EndpointId,
        name: String,
        tags: Vec<String>,
    },
    /// Connection log entries as JSON ([`crate::audit::Entry::from_json`]), since this
    /// encoding can't carry their open-ended fields.
    Log(Vec<String>),
    /// Where the credential was installed.
    Installed {
        path: String,
    },
    /// What to tell the user about being turned away.
    Refused(String),
    Policy(Option<NetworkPolicy>),
    Signed {
        revocations: Option<RevocationList>,
        policy: Option<NetworkPolicy>,
    },
    Resolved {
        node: EndpointId,
    },
    Access(Vec<Access>),
    IssuedBy {
        machines: usize,
    },
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub node: EndpointId,
    pub network: Option<NetworkId>,
    pub peers: Vec<PeerStatus>,
    pub forwards: Vec<ForwardStatus>,
    pub tun: Option<TunStatus>,
    /// When the network requires sign-in and this node hasn't: the unix time it applies from.
    pub sign_in_due: Option<u64>,
    /// What will stop this node working if left alone, one sentence each.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Packets for a peer's tun address that the tun device handed back to it: starmole's own
    /// QUIC packets, trying a path through the tunnel, which can't work. Not in `dropped`.
    #[serde(default)]
    pub tun_looped: u64,
}

/// What one machine may do on this node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    /// From its certificate or `[[peer]]` entry.
    pub name: String,
    pub node: EndpointId,
    pub tags: Vec<String>,
    /// The person signed in on it, if any.
    pub user: Option<String>,
    /// `shell as alice`, `forward`, `service:backup` and so on.
    pub caps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerStatus {
    /// From `[[peer]]` or the peer's certificate. `None` for connected peers with neither.
    pub name: Option<String>,
    pub node: EndpointId,
    /// Selected path of an open connection, if any.
    pub path: Option<String>,
    pub rtt_micros: Option<u64>,
    /// Unix time a connection to it was last open, if one was since the daemon started.
    pub last_seen: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardStatus {
    pub listen: SocketAddr,
    pub peer: String,
    /// `HOST:PORT`, or `socks`.
    pub target: String,
    /// Why it isn't listening, if it isn't.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunStatus {
    pub device: String,
    pub overlay: Ipv6Addr,
    pub ipv4: Option<Ipv4Addr>,
    pub routes: Vec<TunRoute>,
    /// Peers with a live tun connection.
    pub links: Vec<TunLink>,
    pub tx_packets: u64,
    /// Datagrams sent; more than `tx_packets` when packets fragment.
    pub tx_datagrams: u64,
    /// Packets too large for one datagram.
    pub tx_fragmented: u64,
    pub rx_packets: u64,
    pub dropped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunLink {
    pub peer: String,
    pub max_datagram: Option<usize>,
    /// DATAGRAM frames transmitted on the connection.
    pub quic_datagrams: u64,
    pub path: Option<LinkPath>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunRoute {
    pub net: IpNet,
    pub peer: String,
}

/// The socket of a daemon running as root, open to every local user.
pub const SYSTEM_SOCKET: &str = "/var/run/starmole/daemon.sock";

/// [`SYSTEM_SOCKET`] for root. For anyone else their own daemon's socket, or the system
/// daemon's when they don't run one.
pub fn default_socket_path() -> Result<PathBuf> {
    if starmole_core::is_root() {
        return Ok(SYSTEM_SOCKET.into());
    }
    let mut own = user_socket_paths()?;
    if let Some(found) = own.iter().position(|path| path.exists()) {
        return Ok(own.swap_remove(found));
    }
    if Path::new(SYSTEM_SOCKET).exists() {
        return Ok(SYSTEM_SOCKET.into());
    }
    Ok(own.swap_remove(0))
}

/// Where a daemon running as you may have its socket, preferred first:
/// `$XDG_RUNTIME_DIR/starmole/daemon.sock`, then `~/.local/state/starmole/daemon.sock`. A
/// daemon without `XDG_RUNTIME_DIR` uses the second: on macOS, where launchd doesn't always
/// give it the terminal's temporary directory, and in a system service running as you.
fn user_socket_paths() -> Result<Vec<PathBuf>> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|dir| !dir.is_empty())
        .map(|dir| PathBuf::from(dir).join("starmole/daemon.sock"));
    let state = std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".local/state/starmole/daemon.sock"));
    let paths: Vec<PathBuf> = runtime.into_iter().chain(state).collect();
    anyhow::ensure!(!paths.is_empty(), "neither XDG_RUNTIME_DIR nor HOME is set");
    Ok(paths)
}

/// Sends `request` and returns the daemon's response along with the socket, which is
/// a raw pipe after [`Response::StreamOpened`].
pub async fn call(socket: &Path, request: &Request) -> Result<(Response, UnixStream)> {
    let mut stream = UnixStream::connect(socket).await.with_context(|| {
        format!(
            "connecting to daemon at {} (is `starmole daemon` running?)",
            socket.display()
        )
    })?;
    write_frame(&mut stream, request).await?;
    let response = read_frame(&mut stream)
        .await?
        .context("daemon closed the connection without replying")?;
    Ok((response, stream))
}

/// Sends a [`Request::Log`] or [`Request::FollowLog`] and gathers the entries the daemon has,
/// which may take several frames. For [`Request::FollowLog`], new entries follow on the socket
/// as [`Response::Log`] frames.
pub async fn log(socket: &Path, request: &Request) -> Result<(Vec<String>, UnixStream)> {
    let (mut response, mut stream) = call(socket, request).await?;
    let mut lines = Vec::new();
    loop {
        match response {
            Response::Log(more) => lines.extend(more),
            Response::Done => return Ok((lines, stream)),
            Response::Error(e) => bail!("{e}"),
            other => bail!("unexpected response from daemon: {other:?}"),
        }
        response = match read_frame(&mut stream).await? {
            Some(next) => next,
            // A daemon from before logs came in parts sends one frame and hangs up.
            None => return Ok((lines, stream)),
        };
    }
}

/// Like [`call`], but turns [`Response::Error`] into an error and drops the socket.
pub async fn request(socket: &Path, request: &Request) -> Result<Response> {
    match call(socket, request).await?.0 {
        Response::Error(e) => bail!("{e}"),
        response => Ok(response),
    }
}
