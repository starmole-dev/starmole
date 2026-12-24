//! Reverse channels multiplexed inside a shell or exec session stream.
//!
//! The client asks for [`Forward`]s in its request. For each, the server listens
//! locally (a Unix socket for the ssh agent) and announces every accepted connection
//! with [`ChannelMsg::Open`]. The client connects the channel to its local target, and
//! both sides then exchange [`ChannelMsg::Data`] until either sends [`ChannelMsg::Close`].
//!
//! Everything shares the session stream, so a slow channel delays the others. That is
//! fine for agent traffic; bulk forwards would want their own streams.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;

const CHUNK: usize = 16 * 1024;

/// Something the client wants reachable from the remote session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Forward {
    /// The client's ssh agent, exposed remotely through `SSH_AUTH_SOCK`.
    Agent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelMsg {
    /// Server to client: a connection arrived for `request.forwards[forward]`.
    Open {
        id: u32,
        forward: u16,
    },
    Data {
        id: u32,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    Close {
        id: u32,
    },
}

type Writers = HashMap<u32, mpsc::Sender<Waiting>>;

/// Data for a channel's local end, with its share of the session's [`MAX_WAITING`].
type Waiting = (Vec<u8>, OwnedSemaphorePermit);

/// Chunks held for a channel whose local end isn't reading. Past that the channel closes,
/// so a stalled connection can't make the other side buffer without limit.
const BACKLOG: usize = 64;
/// Bytes held for all of a session's channels together.
const MAX_WAITING: usize = 2 * 1024 * 1024;
/// Channels a session may have open. An agent needs one per program that's asking it something.
const MAX_CHANNELS: usize = 64;

/// Open channels on one side of a session. Cloneable so any task reading session frames
/// can hand channel messages to it.
#[derive(Debug, Clone)]
pub struct Channels {
    writers: Arc<Mutex<Writers>>,
    out: mpsc::Sender<ChannelMsg>,
    waiting: Arc<Semaphore>,
}

impl Channels {
    /// Returns the channels and the messages they produce for the other side.
    pub fn new() -> (Self, mpsc::Receiver<ChannelMsg>) {
        let (out, rx) = mpsc::channel(32);
        let channels = Self {
            writers: Arc::default(),
            out,
            waiting: Arc::new(Semaphore::new(MAX_WAITING)),
        };
        (channels, rx)
    }

    /// Handles `Data` and `Close` from the other side. Returns `Open` messages, which
    /// only the client acts on, for the caller to handle.
    pub fn handle(&self, msg: ChannelMsg) -> Option<(u32, u16)> {
        match msg {
            ChannelMsg::Open { id, forward } => return Some((id, forward)),
            ChannelMsg::Data { id, data } => {
                let mut writers = self.lock();
                let full = writers.get(&id).is_some_and(|writer| {
                    let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
                    let Ok(share) = self.waiting.clone().try_acquire_many_owned(size) else {
                        return true;
                    };
                    matches!(writer.try_send((data, share)), Err(TrySendError::Full(_)))
                });
                if full {
                    tracing::debug!(id, "channel closed: its local end stopped reading");
                    writers.remove(&id);
                }
            }
            ChannelMsg::Close { id } => {
                // Dropping the writer shuts down the local connection.
                self.lock().remove(&id);
            }
        }
        None
    }

    /// Reserves `id`; data for it is buffered until [`Channels::attach`].
    fn register(&self, id: u32) -> mpsc::Receiver<Waiting> {
        let (tx, rx) = mpsc::channel(BACKLOG);
        self.lock().insert(id, tx);
        rx
    }

    /// Pumps `stream` both ways for channel `id` until either side closes.
    fn attach<S>(&self, id: u32, stream: S, mut incoming: mpsc::Receiver<Waiting>)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (mut read, mut write) = tokio::io::split(stream);
        tokio::spawn(async move {
            while let Some((data, _share)) = incoming.recv().await {
                if write.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = write.shutdown().await;
        });
        let this = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; CHUNK];
            while let Ok(n @ 1..) = read.read(&mut buf).await {
                let data = buf[..n].to_vec();
                if this.out.send(ChannelMsg::Data { id, data }).await.is_err() {
                    return;
                }
            }
            if this.lock().remove(&id).is_some() {
                let _ = this.out.send(ChannelMsg::Close { id }).await;
            }
        });
    }

    fn close(&self, id: u32) {
        self.lock().remove(&id);
        let out = self.out.clone();
        tokio::spawn(async move { out.send(ChannelMsg::Close { id }).await });
    }

    fn lock(&self) -> MutexGuard<'_, Writers> {
        self.writers.lock().expect("channels lock poisoned")
    }
}

/// The server's listeners for a session. Stops listening and removes sockets on drop.
pub struct ServerForwards {
    /// Variables to set for the session's process, e.g. `SSH_AUTH_SOCK`.
    pub env: Vec<(String, String)>,
    dir: Option<tempfile::TempDir>,
    accept_tasks: Vec<JoinHandle<()>>,
}

impl ServerForwards {
    /// Listens for `forwards`. Sockets belong to `owner` when given, for a session
    /// running as another user.
    pub fn start(
        forwards: &[Forward],
        channels: &Channels,
        owner: Option<(libc::uid_t, libc::gid_t)>,
    ) -> Result<Self> {
        let mut this = Self {
            env: Vec::new(),
            dir: None,
            accept_tasks: Vec::new(),
        };
        let next_id = Arc::new(AtomicU32::new(0));
        for (index, forward) in forwards.iter().enumerate() {
            let index = u16::try_from(index).context("too many forwards")?;
            match forward {
                Forward::Agent => {
                    // One directory and socket per session. After the first, the directory
                    // is the session user's, and root must not act on paths in it.
                    ensure!(this.dir.is_none(), "agent forwarding asked for twice");
                    let dir = agent_socket_dir(owner.is_some())?;
                    let path = this.dir.insert(dir).path().join("agent.sock");
                    let listener = UnixListener::bind(&path)
                        .with_context(|| format!("binding {}", path.display()))?;
                    if let Some((uid, gid)) = owner {
                        // The directory last, so nobody can swap the socket before that.
                        for path in [path.as_path(), path.parent().expect("socket is in a dir")] {
                            std::os::unix::fs::lchown(path, Some(uid), Some(gid))
                                .with_context(|| format!("handing over {}", path.display()))?;
                        }
                    }
                    this.env
                        .push(("SSH_AUTH_SOCK".into(), path.to_string_lossy().into_owned()));
                    this.accept_tasks.push(spawn_accept(
                        listener,
                        index,
                        channels.clone(),
                        next_id.clone(),
                    ));
                }
            }
        }
        Ok(this)
    }
}

impl Drop for ServerForwards {
    fn drop(&mut self) {
        for task in &self.accept_tasks {
            task.abort();
        }
    }
}

/// A private directory for agent sockets: in the daemon's runtime directory, or the
/// temporary directory for a session running as another user, who can't enter the
/// daemon's.
fn agent_socket_dir(other_user: bool) -> Result<tempfile::TempDir> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|_| !other_user)
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    tempfile::Builder::new()
        .prefix("starmole-agent-")
        .tempdir_in(base)
        .context("creating agent socket directory")
}

fn spawn_accept(
    listener: UnixListener,
    forward: u16,
    channels: Channels,
    next_id: Arc<AtomicU32>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            if channels.lock().len() >= MAX_CHANNELS {
                continue;
            }
            let id = next_id.fetch_add(1, Ordering::Relaxed);
            let incoming = channels.register(id);
            if channels
                .out
                .send(ChannelMsg::Open { id, forward })
                .await
                .is_err()
            {
                return;
            }
            channels.attach(id, stream, incoming);
        }
    })
}

/// The client's targets for the forwards it asked for.
#[derive(Debug, Clone)]
pub struct ClientForwards {
    forwards: Vec<Forward>,
    agent: Option<PathBuf>,
}

impl ClientForwards {
    /// No forwards.
    pub fn none() -> Self {
        Self {
            forwards: Vec::new(),
            agent: None,
        }
    }

    /// Forwards the agent listening on `socket`.
    pub fn agent(socket: PathBuf) -> Self {
        Self {
            forwards: vec![Forward::Agent],
            agent: Some(socket),
        }
    }

    /// Forwards the agent from `SSH_AUTH_SOCK`.
    pub fn agent_from_env() -> Result<Self> {
        let path = std::env::var_os("SSH_AUTH_SOCK")
            .filter(|p| !p.is_empty())
            .context("agent forwarding asked for, but SSH_AUTH_SOCK is not set")?;
        Ok(Self::agent(PathBuf::from(path)))
    }

    pub fn forwards(&self) -> &[Forward] {
        &self.forwards
    }

    /// Connects a channel the server opened to its local target.
    pub fn open(&self, channels: &Channels, id: u32, forward: u16) {
        let target = match self.forwards.get(usize::from(forward)) {
            Some(Forward::Agent) => self.agent.clone(),
            None => None,
        };
        let Some(path) = target else {
            channels.close(id);
            return;
        };
        let incoming = channels.register(id);
        let channels = channels.clone();
        tokio::spawn(async move {
            match UnixStream::connect(&path).await {
                Ok(stream) => channels.attach(id, stream, incoming),
                Err(e) => {
                    tracing::debug!("connecting to {}: {e}", path.display());
                    channels.close(id);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start(forwards: &[Forward]) -> Result<ServerForwards> {
        let (channels, _out) = Channels::new();
        // SAFETY: these only return ids.
        let own = unsafe { (libc::getuid(), libc::getgid()) };
        ServerForwards::start(forwards, &channels, Some(own))
    }

    #[tokio::test]
    async fn the_agent_is_forwarded_once_per_session() {
        let forwards = start(&[Forward::Agent]).unwrap();
        let [(name, socket)] = &forwards.env[..] else {
            panic!("one variable: {:?}", forwards.env);
        };
        assert_eq!(name, "SSH_AUTH_SOCK");
        assert!(UnixStream::connect(socket).await.is_ok());

        let error = start(&[Forward::Agent, Forward::Agent]).err().unwrap();
        assert!(error.to_string().contains("asked for twice"), "{error:#}");
    }

    #[tokio::test]
    async fn a_session_without_forwards_gets_no_socket() {
        assert!(start(&[]).unwrap().env.is_empty());
    }

    #[tokio::test]
    async fn a_channel_nobody_reads_closes_instead_of_buffering() {
        let (channels, _out) = Channels::new();
        let _incoming = channels.register(7);
        for _ in 0..BACKLOG {
            channels.handle(ChannelMsg::Data {
                id: 7,
                data: vec![0; 8],
            });
        }
        assert!(channels.lock().contains_key(&7));
        channels.handle(ChannelMsg::Data {
            id: 7,
            data: vec![0; 8],
        });
        assert!(!channels.lock().contains_key(&7));
    }

    #[tokio::test]
    async fn channels_share_what_may_wait() {
        let (channels, _out) = Channels::new();
        let half = || vec![0; MAX_WAITING / 2];
        let mut incoming: Vec<_> = (0..3).map(|id| channels.register(id)).collect();
        for id in 0..3 {
            channels.handle(ChannelMsg::Data { id, data: half() });
        }
        assert_eq!(channels.lock().len(), 2, "the last had no room");
        // What's been written makes room again.
        drop(incoming[0].recv().await);
        channels.handle(ChannelMsg::Data {
            id: 0,
            data: half(),
        });
        assert!(channels.lock().contains_key(&0));
    }
}
