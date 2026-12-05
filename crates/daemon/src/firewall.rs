//! Lets this node's UDP ports through the host firewall.
//!
//! A peer behind a NAT that picks a new port for every destination can only connect directly
//! to a node that takes packets it didn't ask for. The router forwards those through the port
//! mapping, and a host firewall then drops them. On Linux this adds one iptables rule per
//! address family that accepts UDP to the endpoint's own port, checks it every few minutes in
//! case the firewall was reloaded, and removes it on shutdown. On macOS, as root, it allows
//! the starmole binary in the application firewall, which otherwise asks again after every
//! upgrade. Tailscale does the same on both.

use iroh::Endpoint;

use crate::Task;

/// Keeps the firewall open for this node until [`Firewall::close`].
pub(crate) struct Firewall {
    #[cfg(target_os = "linux")]
    rules: Vec<linux::Rule>,
    _task: Option<Task>,
}

impl Firewall {
    /// Starts letting `endpoint`'s ports through, in the background. Sockets bound to
    /// loopback, as in tests, are left alone.
    pub(crate) fn open(endpoint: &Endpoint) -> Self {
        let public = endpoint
            .bound_sockets()
            .into_iter()
            .filter(|addr| !addr.ip().is_loopback());
        #[cfg(target_os = "linux")]
        {
            let rules: Vec<_> = public.map(linux::Rule::new).collect();
            let task = (!rules.is_empty()).then(|| Task(tokio::spawn(linux::keep(rules.clone()))));
            Self { rules, _task: task }
        }
        #[cfg(target_os = "macos")]
        {
            let task = (public.count() > 0).then(|| Task(tokio::spawn(macos::allow_app())));
            Self { _task: task }
        }
    }

    /// Removes what [`Firewall::open`] added.
    pub(crate) async fn close(self) {
        #[cfg(target_os = "linux")]
        for rule in &self.rules {
            rule.remove().await;
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::net::SocketAddr;
    use std::time::Duration;

    use anyhow::{Result, bail};
    use tokio::process::Command;

    /// Marks the rules this adds, so leftovers from a crash can be found.
    const COMMENT: &str = "starmole-udp";
    /// How often to check the rule is still there.
    const RECHECK: Duration = Duration::from_secs(5 * 60);

    #[derive(Clone)]
    pub(super) struct Rule {
        tool: &'static str,
        port: String,
    }

    impl Rule {
        pub(super) fn new(addr: SocketAddr) -> Self {
            let tool = if addr.is_ipv6() {
                "ip6tables"
            } else {
                "iptables"
            };
            Self {
                tool,
                port: addr.port().to_string(),
            }
        }

        /// The arguments for `iptables -w <op...> <this rule>`.
        fn args<'a>(&'a self, op: &[&'a str]) -> Vec<&'a str> {
            let rule = [
                "-p",
                "udp",
                "--dport",
                &self.port,
                "-m",
                "comment",
                "--comment",
                COMMENT,
                "-j",
                "ACCEPT",
            ];
            ["-w"].iter().chain(op).chain(&rule).copied().collect()
        }

        async fn present(&self) -> bool {
            run(self.tool, &self.args(&["-C", "INPUT"])).await.is_ok()
        }

        async fn insert(&self) -> Result<()> {
            run(self.tool, &self.args(&["-I", "INPUT", "1"])).await
        }

        pub(super) async fn remove(&self) {
            if let Err(e) = run(self.tool, &self.args(&["-D", "INPUT"])).await {
                tracing::debug!(tool = self.tool, "firewall rule not removed: {e:#}");
            }
        }

        /// Removes rules a previous run left, then adds this one.
        async fn add(&self) -> Result<()> {
            let listing = run_output(self.tool, &["-w", "-S", "INPUT"]).await?;
            for leftover in leftovers(&listing) {
                if let Err(e) = run(self.tool, &leftover).await {
                    tracing::debug!(
                        tool = self.tool,
                        "leftover firewall rule not removed: {e:#}"
                    );
                }
            }
            self.insert().await
        }
    }

    /// Adds `rules`, then puts back any that go missing.
    pub(super) async fn keep(rules: Vec<Rule>) {
        for rule in &rules {
            match rule.add().await {
                Ok(()) => tracing::info!(tool = rule.tool, port = rule.port, "firewall opened"),
                Err(e) => tracing::info!(
                    tool = rule.tool,
                    "firewall not opened, direct connections may suffer: {e:#}"
                ),
            }
        }
        loop {
            tokio::time::sleep(RECHECK).await;
            for rule in &rules {
                if !rule.present().await && rule.insert().await.is_ok() {
                    tracing::info!(tool = rule.tool, port = rule.port, "firewall opened again");
                }
            }
        }
    }

    /// Delete commands for the rules in an `iptables -S INPUT` listing that a previous run
    /// added: the rule [`Rule`] makes, for any port. Other rules with the comment are left.
    pub(super) fn leftovers(listing: &str) -> Vec<Vec<&str>> {
        listing
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|words| match words.as_slice() {
                [
                    "-A",
                    "INPUT",
                    "-p",
                    "udp",
                    "-m",
                    "udp",
                    "--dport",
                    port,
                    "-m",
                    "comment",
                    "--comment",
                    COMMENT,
                    "-j",
                    "ACCEPT",
                ] => port.parse::<u16>().is_ok_and(|port| port != 0),
                _ => false,
            })
            .map(|words| {
                ["-w", "-D"]
                    .into_iter()
                    .chain(words.into_iter().skip(1))
                    .collect()
            })
            .collect()
    }

    async fn run(tool: &str, args: &[&str]) -> Result<()> {
        run_output(tool, args).await.map(drop)
    }

    /// Where tools are looked up. The tool runs with network capabilities the caller may
    /// lack, so neither the caller's PATH nor its environment (LD_PRELOAD) may reach it.
    pub(super) const SAFE_PATH: &str = "/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin";

    pub(super) async fn run_output(tool: &str, args: &[&str]) -> Result<String> {
        let mut command = Command::new(tool);
        command.args(args).env_clear().env("PATH", SAFE_PATH);
        // The daemon may hold CAP_NET_ADMIN and CAP_NET_RAW without being root; the tool needs them.
        // SAFETY: pass_network_caps is fit for pre_exec.
        unsafe { command.pre_exec(crate::caps::pass_network_caps) };
        let out = command.output().await?;
        if !out.status.success() {
            bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use tokio::process::Command;

    const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

    /// Allows this binary in the application firewall, if that's on and the daemon runs as
    /// root. As a user the daemon can't, and macOS asks instead.
    pub(super) async fn allow_app() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let on = Command::new(SOCKETFILTERFW)
            .arg("--getglobalstate")
            .output()
            .await
            .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).contains("is enabled"));
        if !on {
            return;
        }
        for flag in ["--add", "--unblockapp"] {
            match Command::new(SOCKETFILTERFW)
                .arg(flag)
                .arg(&exe)
                .output()
                .await
            {
                Ok(out) if out.status.success() => {}
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr);
                    tracing::info!("application firewall not updated: {}", err.trim());
                    return;
                }
                Err(e) => {
                    tracing::info!("application firewall not updated: {e}");
                    return;
                }
            }
        }
        tracing::info!(exe = %exe.display(), "allowed in the application firewall");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux::{SAFE_PATH, leftovers, run_output};

    #[test]
    fn finds_only_rules_it_would_have_added() {
        let listing = "\
-P INPUT ACCEPT
-A INPUT -p udp -m udp --dport 39099 -m comment --comment starmole-udp -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -m comment --comment starmole -j ACCEPT
-A INPUT -s 10.0.0.0/8 -p udp -m udp --dport 39099 -m comment --comment starmole-udp -j ACCEPT
-A INPUT -p udp -m udp --dport 39099 -m comment --comment starmole-udp -j DROP
-A INPUT -p udp -m udp --dport 0 -m comment --comment starmole-udp -j ACCEPT
-A INPUT -j nixos-fw
";
        assert_eq!(
            leftovers(listing),
            [[
                "-w",
                "-D",
                "INPUT",
                "-p",
                "udp",
                "-m",
                "udp",
                "--dport",
                "39099",
                "-m",
                "comment",
                "--comment",
                "starmole-udp",
                "-j",
                "ACCEPT"
            ]]
        );
        assert!(leftovers("-P INPUT ACCEPT\n").is_empty());
    }

    #[tokio::test]
    async fn tools_get_only_a_fixed_path() {
        let env = run_output("env", &[]).await.unwrap();
        assert_eq!(env, format!("PATH={SAFE_PATH}\n"));
    }
}
