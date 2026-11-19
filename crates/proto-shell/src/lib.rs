//! `x/shell/1`: PTY sessions over a single framed QUIC stream.
//!
//! The client opens a bi-stream and sends a [`ShellRequest`]; the server answers with a
//! [`ShellReply`]. After `Ok`, the client sends [`ClientFrame`]s and the server sends
//! [`ServerFrame`]s, ending with [`ServerFrame::Exit`].

pub mod client;
pub mod server;

use serde::{Deserialize, Serialize};

pub const ALPN: &[u8] = b"x/shell/1";

/// Environment variables a client passes on and a server accepts.
fn is_forwarded_env(key: &str) -> bool {
    key == "LANG" || key == "COLORTERM" || key.starts_with("LC_")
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerFrame {
    Data(#[serde(with = "serde_bytes")] Vec<u8>),
    Exit(i32),
}
