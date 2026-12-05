//! Pseudo-terminals for shell sessions, with the child started by our own `Command` so
//! it can switch users before it runs.

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};

/// Held while a new pty's fds lack close-on-exec, and while a child starts, so no child
/// inherits another session's terminal. openpty can't set close-on-exec itself.
static SPAWNING: Mutex<()> = Mutex::new(());

pub(crate) fn spawning() -> MutexGuard<'static, ()> {
    SPAWNING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The terminal side of a running session.
pub struct Pty {
    master: OwnedFd,
    pid: libc::pid_t,
}

impl Pty {
    /// Opens a terminal of `cols` x `rows` and starts `cmd` on it as a session leader
    /// with the terminal as its controlling tty. `owner` gets the terminal device, for a
    /// session running as another user.
    pub fn spawn(
        mut cmd: Command,
        cols: u16,
        rows: u16,
        owner: Option<(libc::uid_t, libc::gid_t)>,
    ) -> Result<(Self, Child)> {
        let (master, slave) = open(cols, rows)?;
        if let Some((uid, _)) = owner {
            // SAFETY: plain calls on an fd we own. Like sshd: the user's, mode 0620.
            let rc = unsafe {
                libc::fchown(slave.as_raw_fd(), uid, libc::gid_t::MAX)
                    | libc::fchmod(slave.as_raw_fd(), 0o620)
            };
            // The session works without it, since it gets the open terminal. Root in a
            // user namespace can't change the host's terminal devices.
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                tracing::warn!("terminal stays root's: {err}");
            }
        }
        cmd.stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        // SAFETY: setsid and ioctl are async-signal-safe. Both work after a user switch
        // the caller may have set up, since the terminal is fresh.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = {
            let _spawning = spawning();
            cmd.spawn().context("starting the shell")?
        };
        let pid = libc::pid_t::try_from(child.id())?;
        Ok((Self { master, pid }, child))
    }

    /// A handle on the terminal for reading the session's output or writing its input.
    pub fn file(&self) -> Result<File> {
        Ok(File::from(self.master.try_clone()?))
    }

    pub fn resize(&self, cols: u16, rows: u16) -> std::io::Result<()> {
        let size = winsize(cols, rows);
        // SAFETY: TIOCSWINSZ reads a winsize from the pointer.
        let rc = unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ as _, &size) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Hangs up on the session, as closing a terminal does.
    pub fn hang_up(&self) {
        // SAFETY: signals the child's process group, which setsid made it lead.
        unsafe { libc::kill(-self.pid, libc::SIGHUP) };
    }

    /// Kills the session's process group, for a shell that ignored the hangup.
    pub fn kill(&self) {
        // SAFETY: as in `hang_up`.
        unsafe { libc::kill(-self.pid, libc::SIGKILL) };
    }
}

/// Waits up to `timeout` for `file` to have something to read, or to have ended.
pub(crate) fn readable(file: &File, timeout: Duration) -> bool {
    let mut fd = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: poll reads and writes the one pollfd it's given.
    unsafe { libc::poll(&raw mut fd, 1, millis) > 0 }
}

/// The exit code, or 128 + the signal that ended the process.
pub fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

fn open(cols: u16, rows: u16) -> Result<(OwnedFd, OwnedFd)> {
    let (mut master, mut slave) = (-1, -1);
    let mut size = winsize(cols, rows);
    let _spawning = spawning();
    // SAFETY: openpty writes two fds; the name and termios pointers may be null.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut size,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error()).context("opening a pty");
    }
    // SAFETY: openpty succeeded, so both fds are open and ours.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    for fd in [&master, &slave] {
        // SAFETY: plain fcntl on an fd we own. Children get the slave through stdio
        // only, never the master.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error()).context("configuring the pty");
        }
    }
    Ok((master, slave))
}

fn winsize(cols: u16, rows: u16) -> libc::winsize {
    libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}
