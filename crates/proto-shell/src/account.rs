//! Whom sessions run as. A daemon running as a normal user starts sessions as itself,
//! as it always has. A daemon running as root starts them as a local user picked from
//! the `as` lists that granted the session, and never as root unless one lists it.

use std::ffi::{CStr, CString, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};

const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// A local user from the password database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: libc::uid_t,
    pub gid: libc::gid_t,
    pub home: PathBuf,
    pub shell: PathBuf,
}

impl Account {
    /// The user this process runs as.
    pub fn current() -> Result<Self> {
        let uid = tailormesh_core::euid();
        lookup(|pwd, buf, result| {
            // SAFETY: the pointers are valid for the call, `buf` for its length.
            unsafe { libc::getpwuid_r(uid, pwd, buf.as_mut_ptr(), buf.len(), result) }
        })?
        .with_context(|| format!("no password entry for uid {uid}"))
    }

    /// The user called `name`.
    pub fn by_name(name: &str) -> Result<Self> {
        let c_name = CString::new(name).context("user name contains a NUL")?;
        lookup(|pwd, buf, result| {
            // SAFETY: the pointers are valid for the call, `buf` for its length.
            unsafe { libc::getpwnam_r(c_name.as_ptr(), pwd, buf.as_mut_ptr(), buf.len(), result) }
        })?
        .with_context(|| format!("no local user {name:?}"))
    }

    /// The groups the user belongs to, primary group included.
    fn groups(&self) -> Result<Vec<libc::gid_t>> {
        let name = CString::new(self.name.as_str())?;
        let mut groups: Vec<libc::gid_t> = vec![0; 64];
        loop {
            let mut count = libc::c_int::try_from(groups.len())?;
            // SAFETY: `groups` holds `count` entries; macOS takes c_int, the same size.
            let found = unsafe {
                libc::getgrouplist(
                    name.as_ptr(),
                    self.gid as _,
                    groups.as_mut_ptr().cast(),
                    &mut count,
                )
            };
            let count = usize::try_from(count)?;
            if found >= 0 {
                groups.truncate(count);
                return Ok(groups);
            }
            if groups.len() >= 65_536 {
                bail!("{} is in too many groups", self.name);
            }
            groups.resize(count.max(groups.len() * 2), 0);
        }
    }
}

/// Calls a `getpw*_r` function with a growing buffer.
fn lookup(
    call: impl Fn(&mut libc::passwd, &mut [libc::c_char], &mut *mut libc::passwd) -> libc::c_int,
) -> Result<Option<Account>> {
    let mut buf = vec![0 as libc::c_char; 1024];
    loop {
        // SAFETY: passwd is plain data; zeroed is a valid value to be overwritten.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result = std::ptr::null_mut();
        match call(&mut pwd, &mut buf, &mut result) {
            0 if result.is_null() => return Ok(None),
            0 => {}
            libc::ERANGE if buf.len() < 1 << 20 => {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            err => return Err(std::io::Error::from_raw_os_error(err).into()),
        }
        // SAFETY: on success the fields point into `buf`, which outlives this.
        let field = |ptr: *const libc::c_char| unsafe { CStr::from_ptr(ptr) }.to_bytes().to_vec();
        let shell = match field(pwd.pw_shell) {
            shell if shell.is_empty() => b"/bin/sh".to_vec(),
            shell => shell,
        };
        return Ok(Some(Account {
            name: String::from_utf8_lossy(&field(pwd.pw_name)).into_owned(),
            uid: pwd.pw_uid,
            gid: pwd.pw_gid,
            home: OsString::from_vec(field(pwd.pw_dir)).into(),
            shell: OsString::from_vec(shell).into(),
        }));
    }
}

/// Picks whom a session runs as. `requested` is the user the client asked for, `allowed`
/// the `as` lists that granted the session, `me` the user the daemon runs as. Returns
/// `None` to run as the daemon's own user, or the user to switch to.
pub fn choose(
    requested: Option<&str>,
    allowed: &[String],
    me: &str,
    root: bool,
) -> Result<Option<String>, String> {
    if !root {
        return match requested {
            None => Ok(None),
            Some(user) if user == me => Ok(None),
            Some(user) => Err(format!(
                "the daemon here runs as {me} and can't start sessions as {user}"
            )),
        };
    }
    match requested {
        Some(user) if allowed.iter().any(|a| a == user) => Ok(Some(user.to_string())),
        Some(user) => Err(format!("you may not run as {user} here")),
        None => allowed.first().cloned().map(Some).ok_or_else(|| {
            "no local user to run as here; the rule granting access needs `as = [...]`".into()
        }),
    }
}

/// How to start a session's processes.
#[derive(Debug, Clone)]
pub enum Runner {
    /// As the daemon's own user, with its environment.
    Inherit,
    /// As another user, from a daemon running as root, with a fresh environment.
    Switch(Account),
}

impl Runner {
    /// The runner for a session that `choose` resolved to `user`.
    pub fn for_user(user: Option<String>) -> Result<Self> {
        match user {
            None => Ok(Self::Inherit),
            Some(name) => Ok(Self::Switch(Account::by_name(&name)?)),
        }
    }

    /// The user's shell: for the daemon's own user `$SHELL` if set, else the password
    /// database entry.
    pub fn shell(&self) -> PathBuf {
        match self {
            Self::Inherit => std::env::var_os("SHELL")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(|| Account::current().ok().map(|a| a.shell))
                .unwrap_or_else(|| "/bin/sh".into()),
            Self::Switch(account) => account.shell.clone(),
        }
    }

    /// A command for the user's shell, in their home directory, running as them.
    /// `login` starts it as a login shell (`-sh`), as for an interactive session.
    pub fn shell_command(&self, login: bool) -> Result<Command> {
        let shell = self.shell();
        let mut cmd = Command::new(&shell);
        if login {
            let name = shell.file_name().unwrap_or(shell.as_os_str());
            let mut arg0 = OsString::from("-");
            arg0.push(name);
            cmd.arg0(arg0);
        }
        match self {
            Self::Inherit => {
                if let Some(home) = std::env::var_os("HOME") {
                    cmd.current_dir(home);
                }
            }
            Self::Switch(account) => switch_user(&mut cmd, account)?,
        }
        Ok(cmd)
    }

    /// The uid and gid files made for the session should belong to, if not the daemon's.
    pub fn owner(&self) -> Option<(libc::uid_t, libc::gid_t)> {
        match self {
            Self::Inherit => None,
            Self::Switch(account) => Some((account.uid, account.gid)),
        }
    }
}

/// Makes `cmd` run as `account` with a fresh environment, in their home directory, or in
/// `/` when they can't enter it (as sshd does).
fn switch_user(cmd: &mut Command, account: &Account) -> Result<()> {
    let groups = account.groups()?;
    let path = std::env::var_os("PATH")
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| DEFAULT_PATH.into());
    cmd.env_clear()
        .env("HOME", &account.home)
        .env("USER", &account.name)
        .env("LOGNAME", &account.name)
        .env("SHELL", &account.shell)
        .env("PATH", path);
    // systemd-logind's per-user directory, which `systemctl --user` and friends need.
    let runtime = PathBuf::from(format!("/run/user/{}", account.uid));
    if runtime.is_dir() {
        cmd.env("XDG_RUNTIME_DIR", runtime);
    }
    let (uid, gid) = (account.uid, account.gid);
    let home = CString::new(account.home.as_os_str().as_bytes())?;
    // SAFETY: only async-signal-safe calls, on data prepared before the fork.
    unsafe {
        cmd.pre_exec(move || {
            #[cfg(target_os = "macos")]
            let count = groups.len() as libc::c_int;
            #[cfg(not(target_os = "macos"))]
            let count = groups.len();
            if libc::setgroups(count, groups.as_ptr()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            // After switching, so it's the user's access that counts.
            if libc::chdir(home.as_ptr()) != 0 && libc::chdir(c"/".as_ptr()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn users(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_normal_daemon_runs_sessions_as_itself() {
        let allowed = users(&["alice"]);
        assert_eq!(choose(None, &allowed, "bob", false), Ok(None));
        assert_eq!(choose(Some("bob"), &allowed, "bob", false), Ok(None));
        assert_eq!(
            choose(None, &[], "bob", false),
            Ok(None),
            "as lists don't matter"
        );
        let err = choose(Some("alice"), &allowed, "bob", false).unwrap_err();
        assert!(err.contains("runs as bob"), "{err}");
    }

    #[test]
    fn a_root_daemon_runs_sessions_as_a_listed_user() {
        let allowed = users(&["alice", "deploy"]);
        assert_eq!(
            choose(None, &allowed, "root", true),
            Ok(Some("alice".into())),
            "the first is the default"
        );
        assert_eq!(
            choose(Some("deploy"), &allowed, "root", true),
            Ok(Some("deploy".into()))
        );
        let err = choose(Some("mallory"), &allowed, "root", true).unwrap_err();
        assert!(err.contains("may not run as mallory"), "{err}");
        let err = choose(None, &[], "root", true).unwrap_err();
        assert!(err.contains("as = ["), "{err}");
    }

    #[test]
    fn root_only_when_listed() {
        let err = choose(Some("root"), &users(&["alice"]), "root", true).unwrap_err();
        assert!(err.contains("may not run as root"), "{err}");
        assert_eq!(
            choose(Some("root"), &users(&["alice", "root"]), "root", true),
            Ok(Some("root".into()))
        );
    }

    #[test]
    fn looks_up_users() {
        let me = Account::current().unwrap();
        assert_eq!(Account::by_name(&me.name).unwrap(), me);
        assert!(me.groups().unwrap().contains(&me.gid));
        let root = Account::by_name("root").unwrap();
        assert_eq!(root.uid, 0);
        let err = Account::by_name("no-such-user-here").unwrap_err();
        assert!(err.to_string().contains("no local user"), "{err}");
    }

    #[test]
    fn inherit_runs_the_shell_at_home() {
        let cmd = Runner::Inherit.shell_command(false).unwrap();
        assert_eq!(cmd.get_program(), Runner::Inherit.shell());
        assert_eq!(
            cmd.get_current_dir().map(PathBuf::from),
            std::env::var_os("HOME").map(PathBuf::from)
        );
        assert_eq!(Runner::Inherit.owner(), None);
    }
}
