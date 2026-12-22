use std::fs::File;
use std::io::{Read, Write};
use std::process::{Child, ExitStatus};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use iroh::EndpointId;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use starmole_core::audit;
use starmole_core::framing::{read_frame_within, write_frame};
use starmole_core::policy::{Capability, Policy};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::account::Runner;
use crate::channels::{ChannelMsg, Channels, ServerForwards};
use crate::drain::Drain;
use crate::pty::{self, Pty};
use crate::{
    ClientFrame, FRAMES_AHEAD, MAX_REQUEST, NO_LONGER_ALLOWED, ServerFrame, ShellReply,
    ShellRequest, Slot, is_forwarded_env, refused, runner, spawn_frame_reader,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for more output after the child exits, for processes that inherited the
/// PTY and keep it open.
const DRAIN_AFTER_EXIT: Duration = Duration::from_millis(500);
/// More than a shell can have written that's still here when it exits: 512 KB in the queue
/// and a little in the PTY.
const LEFT_AT_EXIT: usize = 1024 * 1024;
const EOF_CHAR: u8 = 0x04;
/// How long a shell gets to exit after a hangup before its process group is killed.
const KILL_AFTER_HANGUP: Duration = Duration::from_secs(2);
/// How often the output reader looks whether anyone still wants the output.
const READER_POLL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone)]
pub struct ShellServer {
    policy: Arc<dyn Policy>,
}

impl ShellServer {
    pub fn new(policy: Arc<dyn Policy>) -> Self {
        Self { policy }
    }
}

impl ProtocolHandler for ShellServer {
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
                if let Err(e) = serve_session(peer, policy.as_ref(), recv, send).await {
                    tracing::warn!(peer = %peer.fmt_short(), "shell session failed: {e:#}");
                }
            });
        }
        Ok(())
    }
}

/// Runs one shell session over a stream pair.
pub async fn serve_session<R, W>(
    peer: EndpointId,
    policy: &dyn Policy,
    mut recv: R,
    mut send: W,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    let request: ShellRequest =
        tokio::time::timeout(REQUEST_TIMEOUT, read_frame_within(&mut recv, MAX_REQUEST))
            .await
            .context("timed out waiting for shell request")??
            .context("stream closed before shell request")?;

    if !policy.authorize(&peer, &Capability::Shell) {
        tracing::warn!(target: audit::TARGET, event = "shell.denied", %peer, "shell denied");
        write_frame(&mut send, &ShellReply::Denied).await?;
        return Ok(());
    }

    let (channels, channel_out) = Channels::new();
    let started = runner(policy, &peer, &Capability::Shell, request.user.as_deref())
        .map_err(|e| anyhow!(e))
        .and_then(|(runner, user)| {
            let forwards = ServerForwards::start(&request.forwards, &channels, runner.owner())?;
            Ok((
                Session::spawn(&request, &runner, &forwards.env)?,
                forwards,
                user,
            ))
        });
    let (session, _forwards, user) = match started {
        Ok(started) => started,
        Err(e) => {
            write_frame(&mut send, &ShellReply::Error(format!("{e:#}"))).await?;
            return Err(e);
        }
    };
    let command = request.command.as_ref().map(|c| c.join(" "));
    if let Err(e) = write_frame(&mut send, &ShellReply::Ok).await {
        session.end().await;
        return Err(e.into());
    }
    tracing::info!(
        target: audit::TARGET,
        event = "shell.start",
        %peer,
        user = user.as_str(),
        command = command.as_deref(),
        "shell session started"
    );

    let refused = refused(policy, &peer, &Capability::Shell, &user);
    let code = session
        .run(recv, &mut send, &channels, channel_out, refused)
        .await?;
    tracing::info!(target: audit::TARGET, event = "shell.end", %peer, code, "shell session ended");
    Ok(())
}

struct Session {
    pty: Pty,
    child: Child,
}

impl Session {
    fn spawn(
        request: &ShellRequest,
        runner: &Runner,
        extra_env: &[(String, String)],
    ) -> Result<Self> {
        let mut cmd = runner.shell_command(request.command.is_none())?;
        if let Some(command) = &request.command {
            cmd.args(["-c", &command.join(" ")]);
        }
        cmd.env("TERM", &request.term);
        for (key, value) in request.env.iter().filter(|(k, _)| is_forwarded_env(k)) {
            cmd.env(key, value);
        }
        cmd.envs(extra_env.iter().map(|(k, v)| (k, v)));
        let (pty, child) = Pty::spawn(cmd, request.cols, request.rows, runner.owner())?;
        Ok(Self { pty, child })
    }

    /// Pumps data until the child exits and returns its exit code. Hangs up when `refused`
    /// is done first.
    async fn run<R, W>(
        self,
        recv: R,
        send: &mut W,
        channels: &Channels,
        mut channel_out: mpsc::Receiver<ChannelMsg>,
        refused: impl Future<Output = ()>,
    ) -> Result<i32>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin,
    {
        let files = self
            .pty
            .file()
            .and_then(|output| Ok((output, self.pty.file()?)));
        let (output, input) = match files {
            Ok(files) => files,
            Err(e) => {
                self.end().await;
                return Err(e);
            }
        };
        let Session { pty, mut child } = self;
        let mut output = spawn_reader(output);
        let input = spawn_writer(input);
        let mut frames = spawn_frame_reader(recv);
        let mut exited = tokio::task::spawn_blocking(move || child.wait());
        let mut exit_code = None;

        let pump = async {
            let mut output_done = false;
            let mut drain = Drain::new(DRAIN_AFTER_EXIT, LEFT_AT_EXIT);

            while exit_code.is_none() || !output_done {
                tokio::select! {
                    // Stops reading while the shell isn't taking input, holding the client back.
                    frame = frames.recv(), if input.capacity() > 0 => match frame {
                        Some(ClientFrame::Data(data)) => {
                            let _ = input.try_send(data);
                        }
                        Some(ClientFrame::Resize { cols, rows }) => {
                            if let Err(e) = pty.resize(cols, rows) {
                                tracing::debug!("resize failed: {e:#}");
                            }
                        }
                        Some(ClientFrame::Eof) => {
                            let _ = input.try_send(vec![EOF_CHAR]);
                        }
                        Some(ClientFrame::Channel(msg)) => {
                            channels.handle(msg);
                        }
                        None => return Err(anyhow!("client disconnected")),
                    },
                    Some(msg) = channel_out.recv() => {
                        write_frame(send, &ServerFrame::Channel(msg)).await?
                    }
                    chunk = output.recv(), if !output_done && drain.open() => match chunk {
                        Some(data) => {
                            let (bytes, since) = (data.len(), Instant::now());
                            write_frame(send, &ServerFrame::Data(data)).await?;
                            drain.sent(bytes, since);
                        }
                        None => output_done = true,
                    },
                    status = &mut exited, if exit_code.is_none() => {
                        let status = status?.context("waiting for shell")?;
                        exit_code = Some(pty::exit_code(status));
                        drain.start();
                    }
                    () = drain.done(), if output.is_empty() || !drain.open() => break,
                }
            }

            let code = exit_code.expect("loop only ends after exit");
            write_frame(send, &ServerFrame::Exit(code)).await?;
            Ok(code)
        };
        let result = tokio::select! {
            result = pump => result,
            () = refused => Err(anyhow!(NO_LONGER_ALLOWED)),
        };
        // It may no longer run, or the client went away or can't be written to before the shell
        // was done: hang up on it, and stay until it's gone, so the session's place isn't free
        // before then.
        if exit_code.is_none() {
            reap(&pty, exited).await;
        }
        result
    }

    /// Ends a session that never got going.
    async fn end(self) {
        let Session { pty, mut child } = self;
        reap(&pty, tokio::task::spawn_blocking(move || child.wait())).await;
    }
}

/// Hangs up on the shell and waits for it to exit, killing whatever is left of its
/// process group if it hasn't after [`KILL_AFTER_HANGUP`].
async fn reap(pty: &Pty, mut exited: JoinHandle<std::io::Result<ExitStatus>>) {
    pty.hang_up();
    if tokio::time::timeout(KILL_AFTER_HANGUP, &mut exited)
        .await
        .is_err()
    {
        pty.kill();
        let _ = exited.await;
    }
}

/// Reads PTY output on a blocking thread. The channel closes on EOF or error, and the
/// thread ends soon after the receiver is dropped, also while something the session left
/// behind keeps the terminal open and says nothing.
fn spawn_reader(mut reader: File) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel(32);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 16 * 1024];
        while !tx.is_closed() {
            if !pty::readable(&reader, READER_POLL) {
                continue;
            }
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

/// Writes PTY input on a blocking thread.
fn spawn_writer(mut writer: File) -> mpsc::Sender<Vec<u8>> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(FRAMES_AHEAD);
    std::thread::spawn(move || {
        while let Some(data) = rx.blocking_recv() {
            if writer
                .write_all(&data)
                .and_then(|()| writer.flush())
                .is_err()
            {
                break;
            }
        }
    });
    tx
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::process::Command;

    use super::*;

    #[tokio::test]
    async fn a_client_that_cant_be_written_to_hangs_up_the_shell() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo hi; sleep 30"]);
        let (pty, child) = Pty::spawn(cmd, 80, 24, None).unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        let (_client_send, recv) = tokio::io::duplex(64);
        let (mut send, gone) = tokio::io::duplex(64);
        drop(gone);
        let (channels, channel_out) = Channels::new();
        let session = Session { pty, child };
        assert!(
            session
                .run(recv, &mut send, &channels, channel_out, pending())
                .await
                .is_err()
        );
        // SAFETY: signal 0 only checks that the process exists.
        let alive = || unsafe { libc::kill(pid, 0) } == 0;
        for _ in 0..50 {
            if !alive() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the shell is still running");
    }

    #[tokio::test]
    async fn a_shell_that_is_no_longer_allowed_is_hung_up() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30"]);
        let (pty, child) = Pty::spawn(cmd, 80, 24, None).unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        let (_client_send, recv) = tokio::io::duplex(64);
        let (mut send, _client_recv) = tokio::io::duplex(64);
        let (channels, channel_out) = Channels::new();
        let session = Session { pty, child };
        let refused = tokio::time::sleep(Duration::from_millis(100));
        let ended = session.run(recv, &mut send, &channels, channel_out, refused);
        assert_eq!(ended.await.unwrap_err().to_string(), NO_LONGER_ALLOWED);
        // SAFETY: signal 0 only checks that the process exists.
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "still running");
    }

    #[tokio::test]
    async fn a_shell_that_ignores_the_hangup_is_killed_before_the_session_ends() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "trap '' HUP; echo hi; sleep 30"]);
        let (pty, child) = Pty::spawn(cmd, 80, 24, None).unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        let (_client_send, recv) = tokio::io::duplex(64);
        let (mut send, gone) = tokio::io::duplex(64);
        drop(gone);
        let (channels, channel_out) = Channels::new();
        let session = Session { pty, child };
        let ended = session
            .run(recv, &mut send, &channels, channel_out, pending())
            .await;
        assert!(ended.is_err());
        // SAFETY: signal 0 only checks that the process exists.
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "still running");
    }
}
