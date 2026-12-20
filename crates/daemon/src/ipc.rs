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
    /// Spread a revocation list or network policy signed with the network key. Refused when
    /// this node no longer holds what `on` names, the [`signed_digest`] of what it answered
    /// to [`Request::Signed`].
    ///
    /// [`signed_digest`]: starmole_core::membership::signed_digest
    Publish {
        on: Box<[u8; 32]>,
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
    /// Why the connection to `peer` goes through a relay.
    WhyRelayed {
        peer: String,
    },
    /// When the newest certificate known for `node` ends, from what this node holds and
    /// its issuer's records.
    CertEnd {
        node: EndpointId,
    },
    /// Look at the config and certificate files now, as the daemon does every few seconds by
    /// itself, after the CLI wrote one.
    Refresh,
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
    /// One sentence each.
    WhyRelayed(Vec<String>),
    /// Unix seconds; `None` when nothing is known of the node.
    CertEnd {
        not_after: Option<u64>,
    },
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
    /// From its certificate, while it holds a valid one.
    pub tags: Vec<String>,
    /// Unix time its certificate was last issued or renewed.
    pub issued: Option<u64>,
    /// Unix time its certificate stops being valid.
    pub expires: Option<u64>,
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
    // Both go at once, so the check costs no round trip.
    write_frame(&mut stream, &Hello::ours()).await?;
    write_frame(&mut stream, request).await?;
    let daemon: Option<Hello> = read_frame(&mut stream).await.ok().flatten();
    if let Some(problem) = Hello::ours().mismatch(daemon.as_ref(), "the daemon", "this client") {
        bail!("{problem}");
    }
    let response = read_frame(&mut stream)
        .await?
        .context("daemon closed the connection without replying")?;
    Ok((response, stream))
}

/// Which messages this build speaks. Each [`Request`] and [`Response`] is postcard, which is
/// positional, so a changed message reads as garbage on the other side; a test fails when they
/// change, to say this may need bumping. A message added at the end of its enum doesn't need it:
/// the others read the same, and an older build only fails on that one.
pub const IPC_VERSION: u32 = 4;

/// What each side sends first on a socket connection, the client before its [`Request`] and
/// the daemon before its [`Response`]. Its shape never changes, so two builds can always read
/// each other's, and neither reads further when they differ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    magic: [u8; 8],
    ipc: u32,
    version: String,
}

const MAGIC: [u8; 8] = *b"starmole";

impl Hello {
    pub fn ours() -> Self {
        Self {
            magic: MAGIC,
            ipc: IPC_VERSION,
            version: env!("CARGO_PKG_VERSION").into(),
        }
    }

    /// What to tell the user when `theirs`, from `them`, isn't what `us` speaks: `None` when
    /// it is. A missing or unreadable one is a build from before these checks.
    pub fn mismatch(&self, theirs: Option<&Hello>, them: &str, us: &str) -> Option<String> {
        let advice = "they come from different builds: restart the daemon after upgrading, or \
                      use the starmole that came with it";
        match theirs.filter(|hello| hello.magic == MAGIC) {
            None => Some(format!(
                "{them} is from an older starmole than {us} (starmole {}, IPC {}); {advice}",
                self.version, self.ipc
            )),
            Some(hello) if hello.ipc != self.ipc => Some(format!(
                "{them} speaks IPC {} (starmole {}) and {us} IPC {} (starmole {}); {advice}",
                hello.ipc, hello.version, self.ipc, self.version
            )),
            Some(_) => None,
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn speaking(ipc: u32, version: &str) -> Hello {
        Hello {
            magic: MAGIC,
            ipc,
            version: version.into(),
        }
    }

    #[test]
    fn hellos_that_match_say_nothing_and_others_say_how_they_differ() {
        let ours = speaking(4, "0.3.0");
        assert_eq!(ours.mismatch(Some(&speaking(4, "0.3.1")), "a", "b"), None);

        let other = ours
            .mismatch(Some(&speaking(3, "0.2.9")), "the daemon", "this client")
            .unwrap();
        assert!(
            other.starts_with("the daemon speaks IPC 3 (starmole 0.2.9)"),
            "{other}"
        );
        assert!(
            other.contains("this client IPC 4 (starmole 0.3.0)"),
            "{other}"
        );

        let older = ours.mismatch(None, "the daemon", "this client").unwrap();
        assert!(
            older.starts_with("the daemon is from an older starmole"),
            "{older}"
        );
        let garbled = Hello {
            magic: *b"notmagic",
            ..speaking(4, "0.3.0")
        };
        assert_eq!(
            ours.mismatch(Some(&garbled), "the daemon", "this client"),
            Some(older)
        );
    }

    /// One of every request and response, to see when the bytes on the socket change. A
    /// match with no wildcard stops a new variant from being left out.
    fn every_message() -> (Vec<Request>, Vec<Response>) {
        let node = iroh::SecretKey::from_bytes(&[7; 32]).public();
        let requests = vec![
            Request::OpenStream {
                peer: "vega".into(),
                alpn: b"svc/1".to_vec(),
            },
            Request::Ping {
                peer: "vega".into(),
                seq: 1,
            },
            Request::Status,
            Request::Reload,
            Request::TunUp,
            Request::TunDown,
            Request::Invite(InviteSpec {
                member: starmole_core::cert::Member {
                    name: "vega".into(),
                    tags: vec!["server".into()],
                    user: Some("alice".into()),
                    groups: vec!["ops".into()],
                    ipv4: Some(Ipv4Addr::new(100, 64, 0, 2)),
                    routes: vec!["10.0.0.0/24".parse().unwrap()],
                },
                cert_ttl: 3600,
                token_ttl: 60,
                replace: false,
                uses: 1,
                prefix: None,
                renew_for: None,
            }),
            Request::Retag {
                node: "vega".into(),
                tags: vec!["db".into()],
            },
            Request::Join {
                token: "token".into(),
            },
            Request::Log { limit: 5 },
            Request::Install {
                text: "cert".into(),
            },
            Request::WhyRefused {
                peer: "vega".into(),
            },
            Request::WhyRelayed {
                peer: "vega".into(),
            },
            Request::Policy,
            Request::Signed,
            Request::Publish {
                on: Box::new([4; 32]),
                revocations: None,
                policy: None,
            },
            Request::Resolve {
                peer: "vega".into(),
            },
            Request::Access,
            Request::IssuedBy { node },
            Request::FollowLog { limit: 5 },
            Request::CertEnd { node },
            Request::Refresh,
        ];
        let status = Status {
            node,
            network: None,
            peers: vec![PeerStatus {
                name: Some("vega".into()),
                node,
                path: Some("direct".into()),
                rtt_micros: Some(5400),
                last_seen: Some(1),
                tags: vec!["server".into()],
                issued: Some(2),
                expires: Some(3),
            }],
            forwards: vec![ForwardStatus {
                listen: "127.0.0.1:8080".parse().unwrap(),
                peer: "vega".into(),
                target: "localhost:80".into(),
                error: None,
            }],
            tun: Some(TunStatus {
                device: "starmole0".into(),
                overlay: Ipv6Addr::LOCALHOST,
                ipv4: Some(Ipv4Addr::new(100, 64, 0, 1)),
                routes: vec![TunRoute {
                    net: "10.0.0.0/24".parse().unwrap(),
                    peer: "vega".into(),
                }],
                links: vec![TunLink {
                    peer: "vega".into(),
                    max_datagram: Some(1200),
                    quic_datagrams: 3,
                    path: Some(LinkPath {
                        relay: false,
                        rtt: std::time::Duration::from_millis(5),
                        mtu: 1452,
                        cwnd: 1,
                        lost_packets: 2,
                        congestion_events: 3,
                    }),
                }],
                tx_packets: 1,
                tx_datagrams: 2,
                tx_fragmented: 3,
                rx_packets: 4,
                dropped: 5,
            }),
            sign_in_due: Some(9),
            warnings: vec!["warning".into()],
            tun_looped: 6,
        };
        let responses = vec![
            Response::StreamOpened,
            Response::Pong {
                rtt_micros: 1,
                path: "direct".into(),
            },
            Response::Status(Box::new(status)),
            Response::Reloaded,
            Response::Done,
            Response::Invite("invite".into()),
            Response::Joined {
                network: NetworkId::new(iroh::SecretKey::from_bytes(&[3; 32]).public()),
                name: "vega".into(),
            },
            Response::Retagged {
                node,
                name: "vega".into(),
                tags: vec!["db".into()],
            },
            Response::Log(vec!["{}".into()]),
            Response::Installed {
                path: "/etc/starmole/cert".into(),
            },
            Response::Refused("no".into()),
            Response::Policy(None),
            Response::Signed {
                revocations: None,
                policy: None,
            },
            Response::Resolved { node },
            Response::Access(vec![Access {
                name: "vega".into(),
                node,
                tags: vec!["server".into()],
                user: None,
                caps: vec!["tun".into()],
            }]),
            Response::IssuedBy { machines: 2 },
            Response::Error("error".into()),
            Response::WhyRelayed(vec!["why".into()]),
            Response::CertEnd { not_after: Some(5) },
        ];
        for request in &requests {
            match request {
                Request::OpenStream { .. }
                | Request::Ping { .. }
                | Request::Status
                | Request::Reload
                | Request::TunUp
                | Request::TunDown
                | Request::Invite(_)
                | Request::Retag { .. }
                | Request::Join { .. }
                | Request::Log { .. }
                | Request::Install { .. }
                | Request::WhyRefused { .. }
                | Request::Policy
                | Request::Signed
                | Request::Publish { .. }
                | Request::Resolve { .. }
                | Request::Access
                | Request::IssuedBy { .. }
                | Request::FollowLog { .. }
                | Request::WhyRelayed { .. }
                | Request::CertEnd { .. }
                | Request::Refresh => {}
            }
        }
        for response in &responses {
            match response {
                Response::StreamOpened
                | Response::Pong { .. }
                | Response::Status(_)
                | Response::Reloaded
                | Response::Done
                | Response::Invite(_)
                | Response::Joined { .. }
                | Response::Retagged { .. }
                | Response::Log(_)
                | Response::Installed { .. }
                | Response::Refused(_)
                | Response::Policy(_)
                | Response::Signed { .. }
                | Response::Resolved { .. }
                | Response::Access(_)
                | Response::IssuedBy { .. }
                | Response::Error(_)
                | Response::WhyRelayed(_)
                | Response::CertEnd { .. } => {}
            }
        }
        (requests, responses)
    }

    /// The messages' bytes, as of [`IPC_VERSION`]. When this fails, the other side of an older
    /// build may misread them: bump [`IPC_VERSION`] if it says to, and put the new digest here.
    const WIRE: (u32, &str) = (
        4,
        "e48a4fd28b87d31a77197fef96431d9d73897f6c0687db41e9fb451ee6ae3d8b",
    );

    #[test]
    fn the_messages_on_the_socket_are_what_ipc_version_says() {
        let (requests, responses) = every_message();
        let mut hasher = blake3::Hasher::new();
        for request in &requests {
            hasher.update(&postcard::to_stdvec(request).unwrap());
        }
        for response in &responses {
            hasher.update(&postcard::to_stdvec(response).unwrap());
        }
        let digest = hasher.finalize().to_hex().to_string();
        assert_eq!(
            (IPC_VERSION, digest.as_str()),
            WIRE,
            "the IPC messages changed: see IPC_VERSION for when to bump it, and set WIRE"
        );
    }
}
