//! `starmole/shell/1`: PTY sessions over a single framed QUIC stream. See [`exec`] for
//! `starmole/exec/1`, which runs commands without a PTY.
//!
//! The client opens a bi-stream and sends a [`ShellRequest`]; the server answers with a
//! [`ShellReply`]. After `Ok`, the client sends [`ClientFrame`]s and the server sends
//! [`ServerFrame`]s, ending with [`ServerFrame::Exit`].

pub mod account;
pub mod channels;
pub mod client;
mod drain;
pub mod exec;
mod pty;
pub mod server;

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use starmole_core::audit;
use starmole_core::framing::{read_frame, read_frame_within};
use starmole_core::policy::{self, Capability, Policy};

use crate::account::{Account, Runner};
use crate::channels::{ChannelMsg, Forward};

pub const ALPN: &[u8] = b"starmole/shell/1";

/// Shells and commands one peer may have running at once. Each holds a process, a pty or
/// pipes and a thread, so a member could otherwise wear the machine down.
const MAX_SESSIONS: usize = 32;

static SESSIONS: LazyLock<Mutex<HashMap<EndpointId, usize>>> = LazyLock::new(Mutex::default);
static OVER_LIMIT: LazyLock<audit::Throttle> = LazyLock::new(audit::Throttle::default);

/// One of a peer's running sessions. Dropping it frees the place.
#[derive(Debug)]
struct Slot(EndpointId);

impl Slot {
    /// A place for another session of `peer`'s, unless it has [`MAX_SESSIONS`] running. A
    /// refusal goes in the connection log.
    fn take(peer: EndpointId) -> Option<Self> {
        let mut sessions = SESSIONS.lock().expect("sessions lock poisoned");
        let running = sessions.entry(peer).or_default();
        if *running >= MAX_SESSIONS {
            if OVER_LIMIT.allow(&peer) {
                tracing::warn!(
                    target: audit::TARGET,
                    event = "session.limit",
                    %peer,
                    limit = MAX_SESSIONS,
                    "refused a session: too many running"
                );
            }
            return None;
        }
        *running += 1;
        Some(Self(peer))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut sessions = SESSIONS.lock().expect("sessions lock poisoned");
        if let Entry::Occupied(mut running) = sessions.entry(self.0) {
            *running.get_mut() -= 1;
            if *running.get() == 0 {
                running.remove();
            }
        }
    }
}

/// Environment variables a client passes on and a server accepts.
fn is_forwarded_env(key: &str) -> bool {
    key == "LANG" || key == "COLORTERM" || key.starts_with("LC_")
}

/// This process's environment variables that pass [`is_forwarded_env`].
fn forwarded_env() -> Vec<(String, String)> {
    std::env::vars()
        .filter(|(k, _)| is_forwarded_env(k))
        .collect()
}

/// Whom `peer`'s session runs as, given the user it asked for, and that user's name, or why
/// it can't run. A refused user goes in the connection log.
fn runner(
    policy: &dyn Policy,
    peer: &EndpointId,
    cap: &Capability,
    requested: Option<&str>,
) -> Result<(Runner, String), String> {
    let uid = starmole_core::euid();
    let me = Account::current().map_or_else(|_| uid.to_string(), |a| a.name);
    let user = match account::choose(requested, &policy.users(peer, cap), &me, uid == 0) {
        Ok(user) => user,
        Err(reason) => {
            let event = match cap {
                Capability::Shell => "shell.denied",
                _ => "exec.denied",
            };
            tracing::warn!(
                target: audit::TARGET,
                event,
                %peer,
                user = requested,
                reason,
                "user refused"
            );
            return Err(reason);
        }
    };
    let name = user.clone().unwrap_or(me);
    let runner = Runner::for_user(user).map_err(|e| format!("{e:#}"))?;
    Ok((runner, name))
}

/// Why a session ended before its process did.
const NO_LONGER_ALLOWED: &str = "ended: no longer allowed";

/// Waits until `peer` may no longer use `cap` as `user`, whom [`runner`] picked.
async fn refused(policy: &dyn Policy, peer: &EndpointId, cap: &Capability, user: &str) {
    let root = starmole_core::euid() == 0;
    policy::refused(|| may_run_as(policy, peer, cap, user, root)).await;
}

/// Whether `peer` may still use `cap` as `user`. A daemon that isn't root only has its own
/// user to run anything as.
fn may_run_as(
    policy: &dyn Policy,
    peer: &EndpointId,
    cap: &Capability,
    user: &str,
    root: bool,
) -> bool {
    policy.authorize(peer, cap)
        && account::choose(Some(user), &policy.users(peer, cap), user, root).is_ok()
}

/// How long a client waits for the server's [`ShellReply`]. The server answers as soon as
/// the process has started, so a longer silence means the request or the reply got lost.
const REPLY_TIMEOUT: Duration = Duration::from_secs(15);

/// Reads the server's answer to a request, giving up after `limit`.
async fn read_reply<R>(recv: &mut R, limit: Duration) -> Result<ShellReply>
where
    R: tokio::io::AsyncRead + Unpin,
{
    tokio::time::timeout(limit, read_frame(recv))
        .await
        .map_err(|_| {
            anyhow!(
                "connected, but the other machine didn't answer within {}s. Try again; if it \
                 keeps happening, the daemon logs on both machines may say why",
                limit.as_secs()
            )
        })??
        .context("server closed the stream before replying")
}

/// The largest request for a session. Linux takes no longer command than half of this.
const MAX_REQUEST: usize = 256 * 1024;
/// The largest frame a client sends during one, twice what it reads at a time.
const MAX_CLIENT_FRAME: usize = 128 * 1024;
/// Frames read ahead of what the session has taken. With their size this is what a client can
/// have waiting here, beyond what QUIC holds back.
const FRAMES_AHEAD: usize = 8;

/// Decodes a client's frames on a separate task, since reading one isn't cancel-safe and can't
/// sit directly in a `select!`. The channel closes when the stream ends or a frame is bad.
fn spawn_frame_reader<R, T>(mut recv: R) -> tokio::sync::mpsc::Receiver<T>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    T: serde::de::DeserializeOwned + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel(FRAMES_AHEAD);
    tokio::spawn(async move {
        loop {
            match read_frame_within(&mut recv, MAX_CLIENT_FRAME).await {
                Ok(Some(frame)) => {
                    if tx.send(frame).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!("bad frame: {e:#}");
                    break;
                }
            }
        }
    });
    rx
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellRequest {
    pub term: String,
    pub cols: u16,
    pub rows: u16,
    /// Client environment to pass on. The server only accepts `LANG`, `LC_*` and
    /// `COLORTERM`.
    pub env: Vec<(String, String)>,
    /// Run this through the login shell's `-c` instead of an interactive shell. Arguments
    /// are joined with spaces, as ssh does.
    pub command: Option<Vec<String>>,
    /// Local things to make reachable from the session, like the ssh agent.
    pub forwards: Vec<Forward>,
    /// The local user to run as. `None` for the default: the daemon's own user, or the
    /// first `as` entry granting access when it runs as root.
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShellReply {
    Ok,
    Denied,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientFrame {
    Data(#[serde(with = "serde_bytes")] Vec<u8>),
    Resize {
        cols: u16,
        rows: u16,
    },
    /// Client input ended. Delivered to the PTY as `^D`.
    Eof,
    Channel(ChannelMsg),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerFrame {
    Data(#[serde(with = "serde_bytes")] Vec<u8>),
    Channel(ChannelMsg),
    Exit(i32),
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;
    use starmole_core::config::Config;
    use starmole_core::framing::write_frame;
    use starmole_core::policy::AllowlistPolicy;

    use super::*;

    #[test]
    fn a_session_needs_a_rule_for_the_user_it_runs_as() {
        let peer = SecretKey::generate().public();
        let policy = |caps: &str, users: &str| {
            let config = format!(
                "[[peer]]\nname = \"vega\"\nnode = \"{peer}\"\ncaps = {caps}\nas = {users}\n"
            );
            AllowlistPolicy::from_config(&Config::parse(&config).unwrap())
        };
        let may = |policy: &AllowlistPolicy, user, root| {
            may_run_as(policy, &peer, &Capability::Shell, user, root)
        };
        let both = policy("[\"shell\"]", "[\"alice\", \"root\"]");
        assert!(may(&both, "root", true) && may(&both, "alice", true));
        let alice = policy("[\"shell\"]", "[\"alice\"]");
        assert!(may(&alice, "alice", true));
        assert!(!may(&alice, "root", true));
        assert!(may(&alice, "me", false), "there is only one user to be");
        let exec = policy("[\"exec\"]", "[\"alice\"]");
        assert!(!may(&exec, "alice", true) && !may(&exec, "me", false));
    }

    #[tokio::test]
    async fn a_silent_server_is_given_up_on() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let limit = Duration::from_millis(50);
        let err = read_reply(&mut client, limit).await.unwrap_err();
        assert!(err.to_string().contains("didn't answer"), "{err}");

        write_frame(&mut server, &ShellReply::Ok).await.unwrap();
        let reply = read_reply(&mut client, limit).await.unwrap();
        assert_eq!(reply, ShellReply::Ok);

        drop(server);
        let err = read_reply(&mut client, limit).await.unwrap_err();
        assert!(err.to_string().contains("closed the stream"), "{err}");
    }

    #[test]
    fn a_peer_gets_a_limited_number_of_sessions_and_others_are_unaffected() {
        let (peer, other) = (
            SecretKey::generate().public(),
            SecretKey::generate().public(),
        );
        let slots: Vec<Slot> = (0..MAX_SESSIONS)
            .map(|_| Slot::take(peer).unwrap())
            .collect();
        assert!(Slot::take(peer).is_none());
        assert!(Slot::take(other).is_some());
        drop(slots);
        assert!(Slot::take(peer).is_some());
        assert!(!SESSIONS.lock().unwrap().contains_key(&peer));
    }
}
