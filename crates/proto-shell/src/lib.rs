//! `starmole/shell/1`: PTY sessions over a single framed QUIC stream. See [`exec`] for
//! `starmole/exec/1`, which runs commands without a PTY.
//!
//! The client opens a bi-stream and sends a [`ShellRequest`]; the server answers with a
//! [`ShellReply`]. After `Ok`, the client sends [`ClientFrame`]s and the server sends
//! [`ServerFrame`]s, ending with [`ServerFrame::Exit`].

pub mod account;
pub mod channels;
pub mod client;
pub mod exec;
mod pty;
pub mod server;

use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use starmole_core::audit;
use starmole_core::policy::{Capability, Policy};

use crate::account::{Account, Runner};
use crate::channels::{ChannelMsg, Forward};

pub const ALPN: &[u8] = b"starmole/shell/1";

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

/// Decodes frames on a separate task, since `read_frame` isn't cancel-safe and can't sit
/// directly in a `select!`. The channel closes when the stream ends or a frame is bad.
fn spawn_frame_reader<R, T>(mut recv: R) -> tokio::sync::mpsc::Receiver<T>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    T: serde::de::DeserializeOwned + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel(32);
    tokio::spawn(async move {
        loop {
            match starmole_core::framing::read_frame(&mut recv).await {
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
