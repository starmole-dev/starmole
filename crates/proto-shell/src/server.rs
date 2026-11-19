use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use iroh::EndpointId;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};
use tailormesh_core::framing::{read_frame, write_frame};
use tailormesh_core::policy::{Capability, Policy};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use crate::{ClientFrame, ServerFrame, ShellReply, ShellRequest, is_forwarded_env};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to keep forwarding output after the child exits, for processes that
/// inherited the PTY and keep it open.
const DRAIN_AFTER_EXIT: Duration = Duration::from_millis(500);
const EOF_CHAR: u8 = 0x04;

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
        while let Ok((send, recv)) = conn.accept_bi().await {
            let policy = self.policy.clone();
            tokio::spawn(async move {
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
    let request: ShellRequest = tokio::time::timeout(REQUEST_TIMEOUT, read_frame(&mut recv))
        .await
        .context("timed out waiting for shell request")??
        .context("stream closed before shell request")?;

    if !policy.authorize(&peer, &Capability::Shell) {
        tracing::warn!(peer = %peer.fmt_short(), "shell denied");
        write_frame(&mut send, &ShellReply::Denied).await?;
        return Ok(());
    }

    let pty = match Pty::spawn(&request) {
        Ok(pty) => pty,
        Err(e) => {
            write_frame(&mut send, &ShellReply::Error(format!("{e:#}"))).await?;
            return Err(e);
        }
    };
    write_frame(&mut send, &ShellReply::Ok).await?;
    tracing::info!(peer = %peer.fmt_short(), command = ?request.command, "shell session started");

    let code = pty.run(recv, &mut send).await?;
    tracing::info!(peer = %peer.fmt_short(), code, "shell session ended");
    Ok(())
}

struct Pty {
    master: Box<dyn MasterPty + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
}

impl Pty {
    fn spawn(request: &ShellRequest) -> Result<Self> {
        let pair = native_pty_system()
            .openpty(size(request.cols, request.rows))
            .map_err(|e| anyhow!("opening pty: {e:#}"))?;

        let mut cmd = CommandBuilder::new_default_prog();
        if let Some(command) = &request.command {
            let shell = cmd.get_shell();
            cmd = CommandBuilder::new(shell);
            cmd.args(["-c", &command.join(" ")]);
            if let Some(home) = std::env::var_os("HOME") {
                cmd.cwd(home);
            }
        }
        cmd.env("TERM", &request.term);
        for (key, value) in request.env.iter().filter(|(k, _)| is_forwarded_env(k)) {
            cmd.env(key, value);
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| anyhow!("spawning shell: {e:#}"))?;
        // Drop our copy of the slave so reads return EOF once the child side closes.
        drop(pair.slave);
        Ok(Self {
            master: pair.master,
            child,
        })
    }

    /// Pumps data until the child exits and returns its exit code.
    async fn run<R, W>(self, recv: R, send: &mut W) -> Result<i32>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin,
    {
        let Pty { master, mut child } = self;
        let mut killer = child.clone_killer();

        let mut output = spawn_reader(master.try_clone_reader().map_err(|e| anyhow!("{e:#}"))?);
        let input = spawn_writer(master.take_writer().map_err(|e| anyhow!("{e:#}"))?);
        let mut frames = spawn_frame_reader(recv);
        let mut exited = tokio::task::spawn_blocking(move || child.wait());

        let mut exit_code = None;
        let mut output_done = false;
        let drain = tokio::time::sleep(Duration::MAX);
        tokio::pin!(drain);

        while exit_code.is_none() || !output_done {
            tokio::select! {
                frame = frames.recv() => match frame {
                    Some(ClientFrame::Data(data)) => {
                        let _ = input.send(data);
                    }
                    Some(ClientFrame::Resize { cols, rows }) => {
                        if let Err(e) = master.resize(size(cols, rows)) {
                            tracing::debug!("resize failed: {e:#}");
                        }
                    }
                    Some(ClientFrame::Eof) => {
                        let _ = input.send(vec![EOF_CHAR]);
                    }
                    None => {
                        // Client went away: hang up on the shell.
                        let _ = killer.kill();
                        return Err(anyhow!("client disconnected"));
                    }
                },
                chunk = output.recv(), if !output_done => match chunk {
                    Some(data) => write_frame(send, &ServerFrame::Data(data)).await?,
                    None => output_done = true,
                },
                status = &mut exited, if exit_code.is_none() => {
                    let status = status?.context("waiting for shell")?;
                    exit_code = Some(status.exit_code() as i32);
                    drain.as_mut().reset(tokio::time::Instant::now() + DRAIN_AFTER_EXIT);
                }
                () = &mut drain => break,
            }
        }

        let code = exit_code.expect("loop only ends after exit");
        write_frame(send, &ServerFrame::Exit(code)).await?;
        Ok(code)
    }
}

fn size(cols: u16, rows: u16) -> PtySize {
    PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    }
}

/// Reads PTY output on a blocking thread. The channel closes on EOF or error.
fn spawn_reader(mut reader: Box<dyn Read + Send>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel(32);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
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
fn spawn_writer(mut writer: Box<dyn Write + Send>) -> mpsc::UnboundedSender<Vec<u8>> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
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

/// Decodes client frames on a separate task, since `read_frame` isn't cancel-safe and
/// can't sit directly in a `select!`. The channel closes when the client stream ends.
fn spawn_frame_reader<R>(mut recv: R) -> mpsc::Receiver<ClientFrame>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let (tx, rx) = mpsc::channel(32);
    tokio::spawn(async move {
        loop {
            match read_frame(&mut recv).await {
                Ok(Some(frame)) => {
                    if tx.send(frame).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!("bad client frame: {e:#}");
                    break;
                }
            }
        }
    });
    rx
}
