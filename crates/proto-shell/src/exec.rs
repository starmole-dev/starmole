//! `starmole/exec/1`: runs a command without a PTY, with stdin, stdout and stderr kept apart
//! and binary-safe, like ssh's exec mode. One framed bi-stream per command.
//!
//! The client sends an [`ExecRequest`], the server answers with a [`ShellReply`]. After
//! `Ok`, the client sends [`ExecClientFrame`]s and the server sends [`ExecServerFrame`]s,
//! ending with [`ExecServerFrame::Exit`]. The client keeps its side open until then;
//! closing it early counts as a hangup and kills the command.

use std::os::unix::process::ExitStatusExt;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use iroh::EndpointId;
use iroh::endpoint::{Connection, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use serde::{Deserialize, Serialize};
use starmole_core::audit;
use starmole_core::framing::{read_frame, read_frame_within, write_frame};
use starmole_core::policy::{Capability, Policy};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{ChildStdin, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::channels::{ChannelMsg, Channels, ClientForwards, Forward, ServerForwards};
use crate::drain::Drain;
use crate::{
    MAX_REQUEST, NO_LONGER_ALLOWED, REPLY_TIMEOUT, ShellReply, Slot, forwarded_env,
    is_forwarded_env, read_reply, refused, runner, spawn_frame_reader,
};

pub const ALPN: &[u8] = b"starmole/exec/1";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for more output after the command exits, for background processes that
/// inherited its stdout or stderr.
const DRAIN_AFTER_EXIT: Duration = Duration::from_secs(2);
const CHUNK: usize = 64 * 1024;
/// More than a command can have written that's still here when it exits: 2 MB in the queue,
/// and at most 1 MB in each of two pipes.
const LEFT_AT_EXIT: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    /// Run through the user's shell with `-c`, arguments joined with spaces, as ssh does.
    pub command: Vec<String>,
    /// Client environment to pass on. The server only accepts `LANG`, `LC_*` and
    /// `COLORTERM`.
    pub env: Vec<(String, String)>,
    /// Local things to make reachable from the command, like the ssh agent.
    pub forwards: Vec<Forward>,
    /// The local user to run as, as in [`crate::ShellRequest::user`].
    pub user: Option<String>,
}

impl ExecRequest {
    /// A request to run `command` as `user`, with the locale variables of this process.
    pub fn new(command: Vec<String>, forwards: &[Forward], user: Option<String>) -> Self {
        Self {
            command,
            env: forwarded_env(),
            forwards: forwards.to_vec(),
            user,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecClientFrame {
    Stdin(#[serde(with = "serde_bytes")] Vec<u8>),
    /// Closes the command's stdin.
    StdinEof,
    Channel(ChannelMsg),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecServerFrame {
    Stdout(#[serde(with = "serde_bytes")] Vec<u8>),
    Stderr(#[serde(with = "serde_bytes")] Vec<u8>),
    Channel(ChannelMsg),
    /// Exit code, or 128 + signal number if the command was killed.
    Exit(i32),
}

#[derive(Debug, Clone)]
pub struct ExecServer {
    policy: Arc<dyn Policy>,
}

impl ExecServer {
    pub fn new(policy: Arc<dyn Policy>) -> Self {
        Self { policy }
    }
}

impl ProtocolHandler for ExecServer {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let peer = conn.remote_id();
        while let Ok((mut send, recv)) = conn.accept_bi().await {
            let Some(slot) = Slot::take(peer) else {
                let _ = send.reset(0u32.into());
                continue;
            };
            let policy = self.policy.clone();
            tokio::spawn(async move {
                let _slot = slot;
                if let Err(e) = serve(peer, policy.as_ref(), recv, send).await {
                    tracing::warn!(peer = %peer.fmt_short(), "exec failed: {e:#}");
                }
            });
        }
        Ok(())
    }
}

/// Runs one command over a stream pair. Requires [`Capability::Exec`].
///
/// The command is killed if the client stops reading or the connection goes, even
/// while its stdin is blocked on a command that doesn't read it.
pub async fn serve<R>(
    peer: EndpointId,
    policy: &dyn Policy,
    mut recv: R,
    mut send: SendStream,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let request: ExecRequest =
        tokio::time::timeout(REQUEST_TIMEOUT, read_frame_within(&mut recv, MAX_REQUEST))
            .await
            .context("timed out waiting for exec request")??
            .context("stream closed before exec request")?;

    if !policy.authorize(&peer, &Capability::Exec) {
        tracing::warn!(target: audit::TARGET, event = "exec.denied", %peer, "exec denied");
        write_frame(&mut send, &ShellReply::Denied).await?;
        return Ok(());
    }

    let (channels, mut channel_out) = Channels::new();
    let prepared = runner(policy, &peer, &Capability::Exec, request.user.as_deref())
        .map_err(|e| anyhow!(e))
        .and_then(|(runner, user)| {
            let forwards = ServerForwards::start(&request.forwards, &channels, runner.owner())?;
            Ok((runner.shell_command(false)?, forwards, user))
        });
    let (cmd, forwards, user) = match prepared {
        Ok(prepared) => prepared,
        Err(e) => {
            write_frame(&mut send, &ShellReply::Error(format!("{e:#}"))).await?;
            return Err(e);
        }
    };

    let mut cmd = Command::from(cmd);
    cmd.arg("-c")
        .arg(request.command.join(" "))
        .envs(
            request
                .env
                .iter()
                .filter(|(k, _)| is_forwarded_env(k))
                .cloned(),
        )
        .envs(forwards.env.iter().cloned())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let spawned = {
        let _spawning = crate::pty::spawning();
        cmd.spawn()
    };
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            write_frame(&mut send, &ShellReply::Error(e.to_string())).await?;
            return Err(e.into());
        }
    };
    let mut group = ProcessGroup(child.id());
    let command = request.command.join(" ");
    // It can be large, and the session long.
    drop(request);
    write_frame(&mut send, &ShellReply::Ok).await?;
    tracing::info!(
        target: audit::TARGET,
        event = "exec.start",
        %peer,
        user = user.as_str(),
        command = command.as_str(),
        "exec started"
    );

    let stdin = child.stdin.take().expect("stdin is piped");
    let stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");

    let mut hangup = spawn_stdin_writer(recv, stdin, channels);
    let (out_tx, mut output) = mpsc::channel(32);
    spawn_pipe_reader(stdout, out_tx.clone(), ExecServerFrame::Stdout);
    spawn_pipe_reader(stderr, out_tx, ExecServerFrame::Stderr);

    let mut exit_code = None;
    let mut output_done = false;
    let mut drain = Drain::new(DRAIN_AFTER_EXIT, LEFT_AT_EXIT);

    let pump = async {
        while exit_code.is_none() || !output_done {
            tokio::select! {
                _ = &mut hangup => bail!("client disconnected"),
                _ = send.stopped() => bail!("client stopped reading"),
                Some(msg) = channel_out.recv() => {
                    write_frame(&mut send, &ExecServerFrame::Channel(msg)).await?;
                }
                frame = output.recv(), if !output_done && drain.open() => match frame {
                    Some(frame) => {
                        let since = Instant::now();
                        let bytes = match &frame {
                            ExecServerFrame::Stdout(data) | ExecServerFrame::Stderr(data) => data.len(),
                            ExecServerFrame::Channel(_) | ExecServerFrame::Exit(_) => 0,
                        };
                        write_frame(&mut send, &frame).await?;
                        drain.sent(bytes, since);
                    }
                    None => output_done = true,
                },
                status = child.wait(), if exit_code.is_none() => {
                    let status = status?;
                    // Reaped: its id may be reused, and what it left running may keep going.
                    group.disarm();
                    exit_code = Some(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)));
                    drain.start();
                }
                () = drain.done(), if output.is_empty() || !drain.open() => break,
            }
        }

        let code = exit_code.expect("loop only ends after exit");
        write_frame(&mut send, &ExecServerFrame::Exit(code)).await?;
        Ok(code)
    };
    // Next to all of it, so a client that stops reading doesn't put it off.
    let code = tokio::select! {
        code = pump => code?,
        () = refused(policy, &peer, &Capability::Exec, &user) => bail!(NO_LONGER_ALLOWED),
    };
    tracing::info!(target: audit::TARGET, event = "exec.end", %peer, code, "exec ended");
    Ok(())
}

/// The process group a command runs in, killed when this is dropped, so what it started goes
/// when the client does.
struct ProcessGroup(Option<u32>);

impl ProcessGroup {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if let Some(Ok(pgid)) = self.0.map(libc::pid_t::try_from) {
            // SAFETY: kill has no memory effects; a negative pid names the group.
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
        }
    }
}

/// Feeds client frames into the command's stdin. Writing here, rather than in the main
/// loop, means a command that doesn't read stdin only stalls the client's input, not
/// the output. Channel messages go to `channels`; they wait behind a blocked stdin.
/// The returned receiver resolves when the client stream ends.
fn spawn_stdin_writer<R>(recv: R, stdin: ChildStdin, channels: Channels) -> oneshot::Receiver<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut frames = spawn_frame_reader(recv);
    let (gone_tx, gone_rx) = oneshot::channel();
    tokio::spawn(async move {
        let mut stdin = Some(stdin);
        while let Some(frame) = frames.recv().await {
            match frame {
                ExecClientFrame::Stdin(data) => {
                    if let Some(pipe) = stdin.as_mut()
                        && pipe.write_all(&data).await.is_err()
                    {
                        stdin = None;
                    }
                }
                ExecClientFrame::StdinEof => stdin = None,
                ExecClientFrame::Channel(msg) => {
                    channels.handle(msg);
                }
            }
        }
        let _ = gone_tx.send(());
    });
    gone_rx
}

fn spawn_pipe_reader<P>(
    mut pipe: P,
    tx: mpsc::Sender<ExecServerFrame>,
    frame: fn(Vec<u8>) -> ExecServerFrame,
) where
    P: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = vec![0u8; CHUNK];
        loop {
            // The session ending closes the channel, also while something the command left
            // behind keeps the pipe open and says nothing.
            let read = tokio::select! {
                read = pipe.read(&mut buf) => read,
                () = tx.closed() => break,
            };
            let Ok(n @ 1..) = read else { break };
            if tx.send(frame(buf[..n].to_vec())).await.is_err() {
                break;
            }
        }
    });
}

/// Runs `request` against the server on `recv`/`send`, copying `stdin` to the command
/// and its output to `stdout`/`stderr`. `forwards` connects the channels the server
/// opens (`request.forwards` must match). Returns the remote exit code.
pub async fn run<R, W, I, O, E>(
    mut recv: R,
    mut send: W,
    request: &ExecRequest,
    forwards: &ClientForwards,
    stdin: I,
    mut stdout: O,
    mut stderr: E,
) -> Result<i32>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
    I: AsyncRead + Unpin + Send + 'static,
    O: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    debug_assert_eq!(request.forwards, forwards.forwards());
    write_frame(&mut send, request).await?;
    match read_reply(&mut recv, REPLY_TIMEOUT).await? {
        ShellReply::Ok => {}
        ShellReply::Denied => bail!("exec denied"),
        ShellReply::Error(e) => bail!("server failed to run command: {e}"),
    }

    let (channels, channel_out) = Channels::new();
    let writer = tokio::spawn(forward_stdin(send, stdin, channel_out));
    let result = loop {
        match read_frame(&mut recv).await? {
            Some(ExecServerFrame::Stdout(data)) => {
                stdout.write_all(&data).await?;
                stdout.flush().await?;
            }
            Some(ExecServerFrame::Stderr(data)) => {
                stderr.write_all(&data).await?;
                stderr.flush().await?;
            }
            Some(ExecServerFrame::Channel(msg)) => {
                if let Some((id, forward)) = channels.handle(msg) {
                    forwards.open(&channels, id, forward);
                }
            }
            Some(ExecServerFrame::Exit(code)) => break Ok(code),
            None => break Err(anyhow!("connection closed without exit status")),
        }
    };
    writer.abort();
    result
}

async fn forward_stdin<W, I>(
    mut send: W,
    mut stdin: I,
    mut channel_out: mpsc::Receiver<ChannelMsg>,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
    I: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; CHUNK];
    let mut stdin_open = true;
    loop {
        let frame = tokio::select! {
            n = stdin.read(&mut buf), if stdin_open => match n? {
                0 => {
                    stdin_open = false;
                    ExecClientFrame::StdinEof
                }
                n => ExecClientFrame::Stdin(buf[..n].to_vec()),
            },
            Some(msg) = channel_out.recv() => ExecClientFrame::Channel(msg),
            // Keep `send` open: the server treats a closed stream as a hangup. The task
            // is aborted once the exit status arrives.
            else => std::future::pending().await,
        };
        write_frame(&mut send, &frame).await?;
    }
}
