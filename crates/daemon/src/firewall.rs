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
    const CAP_NET_ADMIN: u32 = 12;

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

    /// Delete commands for the rules in an `iptables -S INPUT` listing that carry [`COMMENT`].
    pub(super) fn leftovers(listing: &str) -> Vec<Vec<&str>> {
        listing
            .lines()
            .filter(|line| line.split_whitespace().any(|word| word == COMMENT))
            .filter_map(|line| line.strip_prefix("-A "))
            .map(|rule| {
                ["-w", "-D"]
                    .into_iter()
                    .chain(rule.split_whitespace())
                    .collect()
            })
            .collect()
    }

    async fn run(tool: &str, args: &[&str]) -> Result<()> {
        run_output(tool, args).await.map(drop)
    }

    async fn run_output(tool: &str, args: &[&str]) -> Result<String> {
        let mut command = Command::new(tool);
        command.args(args);
        // SAFETY: runs in the child between fork and exec and only makes raw syscalls.
        unsafe { command.pre_exec(pass_net_admin) };
        let out = command.output().await?;
        if !out.status.success() {
            bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Lets the firewall tool have CAP_NET_ADMIN when the daemon has it without being root,
    /// as a file capability or from systemd. This runs in the child only, so shells and other
    /// programs the daemon starts never get it.
    fn pass_net_admin() -> std::io::Result<()> {
        #[repr(C)]
        struct Header {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct Data {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let bit = 1 << CAP_NET_ADMIN;
        let header = Header {
            version: 0x2008_0522, // _LINUX_CAPABILITY_VERSION_3
            pid: 0,
        };
        let mut data = [Data::default(); 2];
        // SAFETY: header and data are laid out as the kernel expects for version 3. Failures
        // leave the capability out, and the tool then fails with "permission denied".
        unsafe {
            if libc::syscall(libc::SYS_capget, &header, data.as_mut_ptr()) == 0
                && data[0].permitted & bit != 0
            {
                data[0].inheritable |= bit;
                if libc::syscall(libc::SYS_capset, &header, data.as_ptr()) == 0 {
                    libc::prctl(
                        libc::PR_CAP_AMBIENT,
                        libc::PR_CAP_AMBIENT_RAISE,
                        CAP_NET_ADMIN as libc::c_ulong,
                        0,
                        0,
                    );
                }
            }
        }
        Ok(())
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
    use super::linux::leftovers;

    #[test]
    fn finds_only_its_own_leftovers() {
        let listing = "\
-P INPUT ACCEPT
-A INPUT -p udp -m udp --dport 39099 -m comment --comment starmole-udp -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -m comment --comment starmole -j ACCEPT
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
}
