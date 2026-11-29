//! `starmole-ssh`: `starmole exec` and `starmole shell` behind ssh's command line, for programs that run
//! `ssh [options] host [command]` themselves: `GREED_SSH=starmole-ssh`, `rsync -e starmole-ssh`,
//! `GIT_SSH=starmole-ssh`. Install by linking `starmole-ssh` to `starmole`.
//!
//! Options that only tune ssh's own connection (ports, keys, ciphers, timeouts) are
//! accepted and ignored. Port forwarding options are refused: forwards come from the
//! daemon's config or `starmole forward`.

use anyhow::{Result, bail};

/// What an ssh command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Invocation {
    /// Run `command` on `host`, or open a shell there if it is empty.
    Run {
        host: String,
        /// From `user@host` or `-l user`.
        user: Option<String>,
        command: Vec<String>,
        forward_agent: bool,
        /// `-n`: don't read stdin.
        null_stdin: bool,
    },
    /// `-G`: print the resolved ssh config, which `ssh -G` answers from `~/.ssh/config`.
    Config,
}

/// ssh options that take a value, from OpenSSH's `ssh(1)`.
const WITH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";
/// ssh options that forward ports, which starmole-ssh can't do per invocation.
const FORWARDS: &str = "DLRW";
const USAGE: &str = "usage: starmole-ssh [ssh options] host [command]";

/// Parses ssh's arguments (without the program name).
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Invocation> {
    let mut args = args.into_iter();
    let mut forward_agent = false;
    let mut null_stdin = false;
    let mut login = None;
    let mut config = false;
    let host = loop {
        let Some(arg) = args.next() else {
            bail!(USAGE);
        };
        if arg == "--" {
            match args.next() {
                Some(host) => break host,
                None => bail!(USAGE),
            }
        }
        let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty()) else {
            break arg;
        };
        for (i, flag) in flags.char_indices() {
            if FORWARDS.contains(flag) {
                bail!(
                    "starmole-ssh doesn't forward ports (-{flag}); use `starmole forward`, `starmole socks` or \
                     forward = [...] on the peer in config.toml"
                );
            }
            if WITH_VALUE.contains(flag) {
                let rest = &flags[i + flag.len_utf8()..];
                let value = if rest.is_empty() {
                    match args.next() {
                        Some(value) => value,
                        None => bail!("ssh option -{flag} needs a value"),
                    }
                } else {
                    rest.to_string()
                };
                match flag {
                    'o' => apply_option(&value, &mut forward_agent),
                    'l' => login = Some(value),
                    _ => {}
                }
                break;
            }
            match flag {
                'A' => forward_agent = true,
                'a' => forward_agent = false,
                'n' => null_stdin = true,
                'G' => config = true,
                't' => {
                    bail!("starmole-ssh has no terminal for commands (-t); use `starmole shell`")
                }
                'f' | 'N' => bail!("starmole-ssh can't run in the background (-{flag})"),
                // Verbosity, compression, address family, X11, no-tty and the like only
                // matter to ssh itself.
                _ => {}
            }
        }
    };
    if config {
        return Ok(Invocation::Config);
    }
    // As in ssh, `user@host` wins over `-l`.
    let (user, host) = match host.rsplit_once('@') {
        Some((user, host)) => (Some(user.to_string()), host.to_string()),
        None => (login, host),
    };
    Ok(Invocation::Run {
        host,
        user,
        command: args.collect(),
        forward_agent,
        null_stdin,
    })
}

/// Applies the `-o Key=value` (or `Key value`) options starmole-ssh understands.
fn apply_option(option: &str, forward_agent: &mut bool) {
    let (key, value) = option
        .split_once('=')
        .or_else(|| option.split_once(' '))
        .unwrap_or((option, ""));
    if key.eq_ignore_ascii_case("ForwardAgent") {
        *forward_agent = matches!(value.trim().to_ascii_lowercase().as_str(), "yes" | "true");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Invocation {
        parse(args.iter().map(|a| a.to_string())).unwrap()
    }

    fn err(args: &[&str]) -> String {
        parse(args.iter().map(|a| a.to_string()))
            .unwrap_err()
            .to_string()
    }

    fn command(host: &str, command: &[&str]) -> Invocation {
        as_user(None, host, command)
    }

    fn as_user(user: Option<&str>, host: &str, command: &[&str]) -> Invocation {
        Invocation::Run {
            host: host.into(),
            user: user.map(String::from),
            command: command.iter().map(|c| c.to_string()).collect(),
            forward_agent: false,
            null_stdin: false,
        }
    }

    #[test]
    fn greed_command_line() {
        let args = [
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=15",
            "-T",
            "workstation",
            "sh",
            "-s",
        ];
        assert_eq!(run(&args), command("workstation", &["sh", "-s"]));
    }

    #[test]
    fn rsync_and_git_command_lines() {
        assert_eq!(
            run(&[
                "-l",
                "john",
                "workstation",
                "rsync",
                "--server",
                "-vlogDtpre.iLsfxCIvu",
                "."
            ]),
            as_user(
                Some("john"),
                "workstation",
                &["rsync", "--server", "-vlogDtpre.iLsfxCIvu", "."]
            )
        );
        assert_eq!(
            run(&["-p22", "git@workstation", "git-upload-pack 'repo.git'"]),
            as_user(Some("git"), "workstation", &["git-upload-pack 'repo.git'"])
        );
        assert_eq!(
            run(&["-ljohn", "git@workstation", "true"]),
            as_user(Some("git"), "workstation", &["true"]),
            "user@host wins over -l"
        );
    }

    #[test]
    fn options_after_the_host_belong_to_the_command() {
        assert_eq!(
            run(&["workstation", "ls", "-la"]),
            command("workstation", &["ls", "-la"])
        );
        assert_eq!(run(&["--", "-odd"]), command("-odd", &[]));
    }

    #[test]
    fn agent_and_stdin_flags() {
        let Invocation::Run {
            forward_agent,
            null_stdin,
            ..
        } = run(&["-nqA4", "workstation", "true"])
        else {
            panic!("expected a run")
        };
        assert!(forward_agent && null_stdin);
        let agent = |args: &[&str]| match run(args) {
            Invocation::Run { forward_agent, .. } => forward_agent,
            Invocation::Config => panic!("expected a run"),
        };
        assert!(agent(&["-oForwardAgent=yes", "h"]));
        assert!(agent(&["-o", "forwardagent yes", "h"]));
        assert!(!agent(&["-A", "-o", "ForwardAgent=no", "h"]));
        assert!(!agent(&["-A", "-a", "h"]));
    }

    #[test]
    fn no_command_means_a_shell() {
        assert_eq!(run(&["-T", "workstation"]), command("workstation", &[]));
    }

    #[test]
    fn config_query() {
        assert_eq!(run(&["-G", "workstation"]), Invocation::Config);
    }

    #[test]
    fn refuses_what_it_cant_do() {
        assert!(err(&["-L", "8080:localhost:80", "h"]).contains("starmole forward"));
        assert!(err(&["-D1080", "h"]).contains("starmole socks"));
        assert!(err(&["-t", "h", "top"]).contains("starmole shell"));
        assert!(err(&["-N", "h"]).contains("background"));
        assert!(err(&["-o"]).contains("needs a value"));
        assert!(err(&["-T"]).contains("usage"));
    }
}
