use std::io::IsTerminal;

use anyhow::{Context, Result, bail};
use tailormesh_core::framing::{read_frame, write_frame};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::channels::{ChannelMsg, Channels, ClientForwards, Forward};
use crate::{ClientFrame, ServerFrame, ShellReply, ShellRequest, forwarded_env};

/// Runs a session against the server on `recv`/`send`, copying `input` to the remote
/// PTY and remote output to `output`. `resizes` delivers terminal size changes, and
/// `forwards` connects the channels the server opens (`request.forwards` must match).
/// Returns the remote exit code.
pub async fn session<R, W, I, O>(
    mut recv: R,
    mut send: W,
    request: &ShellRequest,
    forwards: &ClientForwards,
    input: I,
    mut output: O,
    resizes: mpsc::Receiver<(u16, u16)>,
) -> Result<i32>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
    I: AsyncRead + Unpin + Send + 'static,
    O: AsyncWrite + Unpin,
{
    debug_assert_eq!(request.forwards, forwards.forwards());
    write_frame(&mut send, request).await?;
    let reply: ShellReply = read_frame(&mut recv)
        .await?
        .context("server closed the stream before replying")?;
    match reply {
        ShellReply::Ok => {}
        ShellReply::Denied => bail!("shell access denied"),
        ShellReply::Error(e) => bail!("server failed to start shell: {e}"),
    }

    let (channels, channel_out) = Channels::new();
    let writer = tokio::spawn(forward_input(send, input, resizes, channel_out));

    let result = loop {
        match read_frame(&mut recv).await? {
            Some(ServerFrame::Data(data)) => {
                output.write_all(&data).await?;
                output.flush().await?;
            }
            Some(ServerFrame::Channel(msg)) => {
                if let Some((id, forward)) = channels.handle(msg) {
                    forwards.open(&channels, id, forward);
                }
            }
            Some(ServerFrame::Exit(code)) => break Ok(code),
            None => break Err(anyhow::anyhow!("connection closed without exit status")),
        }
    };
    writer.abort();
    result
}

async fn forward_input<W, I>(
    mut send: W,
    mut input: I,
    mut resizes: mpsc::Receiver<(u16, u16)>,
    mut channel_out: mpsc::Receiver<ChannelMsg>,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
    I: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    let mut input_open = true;
    loop {
        let frame = tokio::select! {
            n = input.read(&mut buf), if input_open => match n? {
                0 => {
                    input_open = false;
                    ClientFrame::Eof
                }
                n => ClientFrame::Data(buf[..n].to_vec()),
            },
            Some((cols, rows)) = resizes.recv() => ClientFrame::Resize { cols, rows },
            Some(msg) = channel_out.recv() => ClientFrame::Channel(msg),
            // Keep `send` open: the server treats a closed stream as a hangup. The task
            // is aborted once the exit status arrives.
            else => std::future::pending().await,
        };
        write_frame(&mut send, &frame).await?;
    }
}

/// Builds a request for the current terminal: `$TERM`, size, and locale variables.
pub fn request_for_terminal(
    command: Option<Vec<String>>,
    forwards: &[Forward],
    user: Option<String>,
) -> ShellRequest {
    let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
    ShellRequest {
        term: std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into()),
        cols,
        rows,
        env: forwarded_env(),
        command,
        forwards: forwards.to_vec(),
        user,
    }
}

/// Runs a session on the local terminal: raw mode while connected, stdin/stdout
/// forwarded, window size changes sent along. Returns the remote exit code.
pub async fn run_terminal<R, W>(
    recv: R,
    send: W,
    command: Option<Vec<String>>,
    forwards: &ClientForwards,
    user: Option<String>,
) -> Result<i32>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let request = request_for_terminal(command, forwards.forwards(), user);
    let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();

    let (resize_tx, resize_rx) = mpsc::channel(4);
    if tty {
        tokio::spawn(async move {
            let Ok(mut winch) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
            else {
                return;
            };
            while winch.recv().await.is_some() {
                if let Ok(size) = crossterm::terminal::size()
                    && resize_tx.send(size).await.is_err()
                {
                    break;
                }
            }
        });
    } else {
        drop(resize_tx);
    }

    let _raw = tty.then(RawMode::enable).transpose()?;
    session(
        recv,
        send,
        &request,
        forwards,
        tokio::io::stdin(),
        tokio::io::stdout(),
        resize_rx,
    )
    .await
}

/// Puts the terminal in raw mode and restores it on drop.
struct RawMode;

impl RawMode {
    fn enable() -> Result<Self> {
        crossterm::terminal::enable_raw_mode().context("enabling raw mode")?;
        Ok(Self)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = crossterm::terminal::disable_raw_mode();
    }
}
