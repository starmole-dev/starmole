mod certs;
mod ssh_compat;

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use iroh::protocol::Router;
use starmole::audit::Entry;
use starmole::ipc::{self, Request, Response};
use starmole::services;
use starmole_core::config::{self, Config, ConfigDir};
use starmole_core::echo::{self, Echo};
use starmole_core::forward::{LocalForward, SocksListen};
use starmole_core::framing::read_frame;
use starmole_core::network::NetworkId;
use starmole_core::network_policy::SignedRule;
use starmole_core::{EndpointId, addr, endpoint, keyfile, public_addrs};
use starmole_proto_fwd::{forward_connection, socks};
use starmole_proto_shell::channels::ClientForwards;
use tokio::net::{TcpListener, TcpStream};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Parser)]
#[command(
    name = "starmole",
    about = "Peer-to-peer connectivity addressed by public key",
    version
)]
struct Cli {
    /// Config directory [default: $XDG_CONFIG_HOME/starmole, or /etc/starmole for root or when
    /// you have none of your own]
    #[arg(long, global = true, env = "STARMOLE_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Daemon socket [default: your own daemon's in $XDG_RUNTIME_DIR/starmole or ~/.local/state/starmole,
    /// else the system daemon's in /var/run/starmole]
    #[arg(long, global = true, env = "STARMOLE_SOCKET")]
    socket: Option<PathBuf>,

    /// The network key, when it isn't network.key in the config directory: on a stick or
    /// another disk that's only there when you sign
    #[arg(long, global = true, env = "STARMOLE_NETWORK_KEY")]
    network_key: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate this node's identity
    Init,
    /// Print this node's id and overlay address
    Id {
        /// Print the key as an OpenSSH public key instead, for an SSH CA to sign
        #[arg(long)]
        ssh: bool,
    },
    /// Network key management
    Net {
        #[command(subcommand)]
        command: NetCommand,
    },
    /// Peer management
    Peer {
        #[command(subcommand)]
        command: PeerCommand,
    },
    /// What members may do on this machine: the [[allow]] rules in config.toml
    Allow {
        #[command(subcommand)]
        command: AllowCommand,
    },
    /// Create an invite for a new node (on an issuer: a node with issuer.cert)
    Invite(certs::InviteArgs),
    /// Revoke a node's key, by name or node id, for good (on the node holding the network
    /// key)
    Revoke {
        node: String,
        /// Don't ask, also when the node issued other machines' certificates
        #[arg(long)]
        yes: bool,
    },
    /// Take a node's key off the revocation list (on the node holding the network key)
    Unrevoke { node: EndpointId },
    /// Give a node new tags, replacing the ones it has (on the issuer that invited it, or
    /// the auth service it signed in at)
    Retag {
        /// The node, by name or node id
        node: String,
        /// Its tags from now on, e.g. storage,prod; empty for none
        #[arg(long, value_delimiter = ',', required = true, num_args = 0..)]
        tags: Vec<String>,
    },
    /// Join a network with an invite from `starmole invite`
    Join {
        /// The invite, or - for stdin
        token: String,
    },
    /// Sign in at the network's auth service, or get a credential from `[credential] helper`
    Login {
        /// The kind of proof to sign in with, when the auth service takes several
        #[arg(long)]
        with: Option<String>,
    },
    /// This node's certificate
    Cert {
        #[command(subcommand)]
        command: certs::CertCommand,
    },
    /// Run the daemon in the foreground
    Daemon,
    /// Open a shell on a peer, or run a command there
    Shell {
        /// Forward your ssh agent (SSH_AUTH_SOCK) to the session
        #[arg(short = 'A', long)]
        forward_agent: bool,
        /// Peer name or node id, with `user@` in front to run as that user
        peer: String,
        /// Command to run instead of an interactive shell
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Run a command on a peer without a PTY, like `ssh host cmd`. Works as
    /// `rsync -e "starmole exec"` or `GIT_SSH_COMMAND="starmole exec"`.
    Exec {
        /// Forward your ssh agent (SSH_AUTH_SOCK) to the command
        #[arg(short = 'A', long)]
        forward_agent: bool,
        /// Peer name or node id, with `user@` in front to run as that user
        peer: String,
        /// Command and arguments, joined with spaces and run by the remote shell
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Forward a local port to a destination behind a peer, until interrupted. For
    /// always-on forwards, use `forward = [...]` on the peer in config.toml.
    Forward {
        /// Peer name or node id
        peer: String,
        /// `[BIND:]LPORT:HOST:RPORT`, as in ssh -L. HOST is resolved by the peer.
        spec: LocalForward,
    },
    /// Run a SOCKS5 proxy through a peer, until interrupted. For an always-on proxy,
    /// use `socks = "1080"` on the peer in config.toml.
    Socks {
        /// Peer name or node id
        peer: String,
        /// Port or address to listen on
        #[arg(long, default_value = "1080")]
        listen: SocksListen,
    },
    /// Open a service a peer offers on a local port, until interrupted
    Open {
        /// `PEER/SERVICE`, like vega/grafana
        target: String,
        /// Local port to listen on [default: any free one]
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Connect stdin and stdout to the service once instead, like `ssh -W`, for
        /// ProxyCommand and programs that run starmole themselves
        #[arg(long, conflicts_with = "port")]
        stdio: bool,
    },
    /// List the services a peer offers this machine
    Services {
        /// Peer name or node id
        peer: String,
        /// Print one line of JSON: {"peer": ..., "services": [...]}
        #[arg(long)]
        json: bool,
    },
    /// Bring up the tun device (starmole0, or utunN on macOS) with this node's overlay address
    Up,
    /// Take the tun device down
    Down,
    /// Make the daemon re-read config.toml (peers, caps, expose rules, forwards)
    Reload,
    /// Show peers and connection paths
    Status {
        /// Print the status as one line of JSON
        #[arg(long)]
        json: bool,
    },
    /// Check this machine for what will stop it working if left alone, like a certificate
    /// that can't be renewed. Fails if it finds any, for scripts and monitoring
    Doctor,
    /// Show what each known machine may do on this one, by every rule that applies
    Access,
    /// Show who connected and what they did, newest last
    Log {
        /// Only this peer, by name or node id
        #[arg(long)]
        peer: Option<String>,
        /// Only entries newer than this: 30m, 12h, 7d
        #[arg(long, value_parser = starmole_core::config::parse_duration)]
        since: Option<u64>,
        /// Most entries to show
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
        /// Print each entry as the JSON line it was logged as
        #[arg(long)]
        json: bool,
        /// Keep printing new entries as they come
        #[arg(short, long)]
        follow: bool,
    },
    /// Measure round-trip time to a peer and show the path in use
    Ping {
        /// Peer name or node id
        peer: String,
        /// Number of pings
        #[arg(short, long, default_value_t = 5)]
        count: u64,
        /// Seconds between pings
        #[arg(short, long, default_value_t = 1.0)]
        interval: f64,
    },
    /// Wait until the daemon is up and reaches another member, for scripts that upgrade or
    /// restart it. Fails with the reason if it doesn't within the timeout
    Check {
        /// How long to wait: 30s, 2m
        #[arg(long, default_value = "1m", value_parser = starmole_core::config::parse_duration)]
        timeout: u64,
    },
    /// Report NAT type, public addresses and relay latency, like `tailscale netcheck`
    Netcheck,
    /// Accept echo connections without a daemon, until interrupted
    Listen,
}

#[derive(Subcommand)]
enum NetCommand {
    /// Generate a network keypair (once per network). Asks for a passphrase to seal it with
    Init {
        /// Don't ask for a passphrase
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Sign a member certificate for a node with the network key
    Sign(certs::SignArgs),
    /// Sign an issuer certificate, letting a node invite members within limits
    SignIssuer(certs::SignIssuerArgs),
    /// Auth services: nodes machines sign in to for certificates
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// Rules signed with the network key, for machines with `[policy] signed_rules = true`
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Sign a rule into the network policy (on the node holding the network key)
    Add {
        /// Which machines take it, by their certificates: tag:server, name:vega, or
        /// member for all
        #[arg(long, value_delimiter = ',', required = true)]
        on: Vec<String>,
        /// Who it's for: tag:admin, group:ops, user:alice, name:laptop, node:<id>, member
        #[arg(long, value_delimiter = ',', required = true)]
        from: Vec<String>,
        /// What they may do: shell, exec, forward, tun, service:<name>
        #[arg(long, value_delimiter = ',', required = true)]
        caps: Vec<String>,
        /// Local users their sessions may run as, when the daemon runs as root; never root
        #[arg(long = "as", value_delimiter = ',')]
        users: Vec<String>,
        /// End the rule after this long (2h, 7d); sessions it allowed end with it
        #[arg(long = "for", value_parser = starmole_core::config::parse_duration)]
        lasting: Option<u64>,
        /// End the rule at this time (2026-12-24, or RFC 3339)
        #[arg(long, conflicts_with = "lasting")]
        until: Option<String>,
    },
    /// List the signed rules, numbered
    List,
    /// Remove a signed rule by its number in `starmole net rules list`
    Remove { number: usize },
}

#[derive(Subcommand)]
enum AuthCommand {
    /// Make a node an auth service, signing within the limits given (on the node holding
    /// the network key)
    Add(certs::AuthAddArgs),
    /// Stop a node being an auth service and revoke what it signed
    Remove {
        /// Node name or id
        node: String,
    },
    /// Require sign-in at an auth service for users and groups to count
    Require {
        /// From this date (2026-12-01, local midnight) or time (2026-12-01T09:00:00+01:00);
        /// right away if left out
        #[arg(long, conflicts_with = "off")]
        from: Option<String>,
        /// Stop requiring sign-in
        #[arg(long)]
        off: bool,
    },
    /// List the network's auth services
    List,
}

#[derive(Subcommand)]
enum PeerCommand {
    /// Add a peer to config.toml and reload the daemon
    Add {
        name: String,
        node: EndpointId,
        /// Capabilities to grant: shell, exec, forward, tun
        #[arg(long, value_delimiter = ',')]
        caps: Vec<String>,
    },
}

#[derive(Subcommand)]
enum AllowCommand {
    /// Add a rule and reload the daemon
    Add {
        /// Who: tag:admin, group:ops, user:alice, name:laptop, node:<id>, or member for
        /// anyone with a certificate
        #[arg(long, value_delimiter = ',', required = true)]
        from: Vec<String>,
        /// What they may do: shell, exec, forward, tun, service:<name>
        #[arg(long, value_delimiter = ',', required = true)]
        caps: Vec<String>,
        /// Local users their sessions may run as, when the daemon runs as root; the first is
        /// the default
        #[arg(long = "as", value_delimiter = ',')]
        users: Vec<String>,
    },
    /// List the rules, numbered
    List,
    /// Remove a rule by its number in `starmole allow list`, and reload the daemon
    Remove { number: usize },
}

const CONFIG_TEMPLATE: &str = r#"# `starmole join` fills in [network] for you. See docs/config.md for everything else.
# [network]
# id = "<network id>"
# relays = ["default"]        # or ["https://relay.example.com", "default"]; [] disables relays
# address_lookup = true       # publish and find addresses via n0's DNS service

# What members may do here, matched against their certificates. Nothing by default.
# [[allow]]
# from = ["tag:admin"]
# caps = ["shell", "exec", "forward", "tun"]
# as = ["<user>"]             # who sessions run as, when the daemon runs as root

# What forwards and SOCKS from members with the forward cap may reach.
# [expose]
# forward = ["127.0.0.1:22"]

# [tun]
# enable = true
"#;

fn main() -> Result<()> {
    #[cfg(target_os = "linux")]
    starmole::caps::keep_to_self();
    tokio::runtime::Runtime::new()?.block_on(cli())
}

async fn cli() -> Result<()> {
    if invoked_as_ssh() {
        die_on_closed_pipe();
        return ssh_mode().await;
    }
    let cli = Cli::parse();
    if !matches!(cli.command, Command::Daemon) {
        die_on_closed_pipe();
    }
    let default_level = if matches!(cli.command, Command::Daemon) {
        "info"
    } else {
        "warn"
    };
    // Setting up a daemon of your own uses your own directory; everything else acts on the
    // daemon you'd talk to, which may be the system's.
    let dir = match cli.config_dir {
        Some(path) => ConfigDir::new(path),
        None if matches!(cli.command, Command::Init | Command::Daemon) => {
            ConfigDir::default_location()?
        }
        None => ConfigDir::your_daemons()?,
    };
    let dir = match cli.network_key {
        Some(path) => dir.with_network_key(path),
        None => dir,
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| default_level.into());
    let stderr = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        // Colour codes only belong on a terminal, not in a log file or the journal.
        .with_ansi(std::io::stderr().is_terminal())
        .with_filter(filter);
    let recorder = matches!(cli.command, Command::Daemon)
        .then(|| starmole::audit::Recorder::new(dir.path()).layer());
    tracing_subscriber::registry()
        .with(stderr)
        .with(recorder)
        .init();
    let socket = match cli.socket {
        Some(path) => path,
        None => ipc::default_socket_path()?,
    };

    match cli.command {
        Command::Init => init(&dir),
        Command::Id { ssh: false } => id(&dir, &socket).await,
        Command::Id { ssh: true } => {
            let node = this_node(&dir, &socket).await?.id;
            println!(
                "{}",
                starmole_core::sshkey::openssh_public_key(&node, "starmole")
            );
            Ok(())
        }
        Command::Net {
            command: NetCommand::Init { no_passphrase },
        } => certs::net_init(&dir, no_passphrase),
        Command::Net {
            command: NetCommand::Sign(args),
        } => certs::sign(&dir, args),
        Command::Net {
            command: NetCommand::SignIssuer(args),
        } => certs::sign_issuer(&dir, args),
        Command::Net {
            command: NetCommand::Auth { command },
        } => match command {
            AuthCommand::Add(args) => certs::auth_add(&dir, &socket, args).await,
            AuthCommand::Remove { node } => {
                let admin = certs::admin(&dir, &socket).await?;
                certs::print_policy(Some(admin.remove_auth(&node).await?));
                Ok(())
            }
            AuthCommand::Require { from, off } => {
                let from = match (off, from) {
                    (true, _) => None,
                    (false, Some(when)) => Some(certs::parse_time(&when)?),
                    (false, None) => Some(starmole_core::cert::now()),
                };
                let admin = certs::admin(&dir, &socket).await?;
                certs::print_policy(Some(admin.require_sign_in(from).await?));
                Ok(())
            }
            AuthCommand::List => {
                certs::print_policy(certs::policy(&socket).await?);
                Ok(())
            }
        },
        Command::Net {
            command: NetCommand::Rules { command },
        } => {
            let policy = match command {
                RulesCommand::Add {
                    on,
                    from,
                    caps,
                    users,
                    lasting,
                    until,
                } => {
                    let until = match (lasting, until) {
                        (Some(secs), _) => Some(starmole_core::cert::now() + secs),
                        (None, Some(when)) => Some(certs::parse_time(&when)?),
                        (None, None) => None,
                    };
                    let rule = SignedRule {
                        on,
                        from,
                        caps,
                        users,
                        until,
                    };
                    let admin = certs::admin(&dir, &socket).await?;
                    Some(admin.add_rule(rule).await?)
                }
                RulesCommand::List => certs::policy(&socket).await?,
                RulesCommand::Remove { number } => {
                    let admin = certs::admin(&dir, &socket).await?;
                    Some(admin.remove_rule(number).await?)
                }
            };
            certs::print_rules(policy);
            Ok(())
        }
        Command::Cert { command } => certs::run(&dir, &socket, command).await,
        Command::Login { with } => certs::login(&dir, &socket, with).await,
        Command::Invite(args) => certs::invite(&dir, &socket, args).await,
        Command::Join { token } => certs::join(&socket, &token).await,
        Command::Revoke { node, yes } => certs::revoke(&dir, &socket, &node, yes).await,
        Command::Unrevoke { node } => certs::unrevoke(&dir, &socket, node).await,
        Command::Retag { node, tags } => certs::retag(&socket, &node, tags).await,
        Command::Peer {
            command: PeerCommand::Add { name, node, caps },
        } => peer_add(&dir, &socket, &name, node, &caps).await,
        Command::Allow { command } => allow(&dir, &socket, command).await,
        Command::Daemon => starmole::run(dir, socket).await,
        Command::Shell {
            forward_agent,
            peer,
            command,
        } => {
            let (user, peer) = split_user(peer);
            let code = shell(&socket, peer, user, command, forward_agent).await?;
            // Exit right away: tokio's stdin reader may still be blocked on a read.
            std::process::exit(code);
        }
        Command::Exec {
            forward_agent,
            peer,
            command,
        } => {
            let (user, peer) = split_user(peer);
            let stdin = tokio::io::stdin();
            let code = exec(&socket, peer, user, command, forward_agent, stdin).await?;
            std::process::exit(code);
        }
        Command::Forward { peer, spec } => forward(&socket, peer, spec).await,
        Command::Socks { peer, listen } => socks(&socket, peer, listen).await,
        Command::Open {
            target,
            stdio: true,
            ..
        } => {
            open_stdio(&socket, &target).await?;
            // As with `starmole exec`: tokio's stdin reader may still be blocked on a read.
            std::process::exit(0);
        }
        Command::Open { target, port, .. } => open(&socket, &target, port).await,
        Command::Services { peer, json } => {
            let offered = explain(&socket, &peer, offered(&socket, &peer).await).await?;
            if json {
                let line = serde_json::json!({ "peer": peer, "services": offered });
                println!("{line}");
            } else if offered.is_empty() {
                eprintln!("{peer} offers no services to this machine");
            } else {
                for name in offered {
                    println!("{name}");
                }
            }
            Ok(())
        }
        Command::Up => {
            ipc::request(&socket, &Request::TunUp).await?;
            eprintln!("tun up");
            Ok(())
        }
        Command::Down => {
            ipc::request(&socket, &Request::TunDown).await?;
            eprintln!("tun down");
            Ok(())
        }
        Command::Reload => {
            ipc::request(&socket, &Request::Reload).await?;
            eprintln!("reloaded");
            Ok(())
        }
        Command::Status { json } => status(&socket, json).await,
        Command::Doctor => doctor(&socket).await,
        Command::Access => access(&socket).await,
        Command::Log {
            peer,
            since,
            limit,
            json,
            follow,
        } => show_log(&socket, peer.as_deref(), since, limit, json, follow).await,
        Command::Ping {
            peer,
            count,
            interval,
        } => {
            if tokio::net::UnixStream::connect(&socket).await.is_ok() {
                ping_via_daemon(&socket, &peer, count, interval).await
            } else {
                ping_embedded(&dir, &peer, count, interval).await
            }
        }
        Command::Check { timeout } => check(&socket, Duration::from_secs(timeout)).await,
        Command::Netcheck => netcheck(&dir).await,
        Command::Listen => listen(&dir).await,
    }
}

fn init(dir: &ConfigDir) -> Result<()> {
    let key_path = dir.identity_key();
    let (key, created) = keyfile::load_or_create(&key_path)?;
    if created {
        eprintln!("created {}", key_path.display());
    } else {
        eprintln!("identity already exists at {}", key_path.display());
    }
    let config = dir.config_file();
    if !config.exists() {
        std::fs::write(&config, CONFIG_TEMPLATE)
            .with_context(|| format!("writing {}", config.display()))?;
        eprintln!("created {}", config.display());
    }
    println!("{}", key.public());
    Ok(())
}

fn load_identity(dir: &ConfigDir) -> Result<iroh::SecretKey> {
    let path = dir.identity_key();
    keyfile::require(&path, || {
        format!(
            "no identity at {}, run `starmole init` first",
            path.display()
        )
    })?;
    keyfile::read(&path)
}

/// This node, as far as this process can tell.
struct ThisNode {
    id: EndpointId,
    network: Option<NetworkId>,
    /// Whether its identity is in the config directory, so files there are this process's
    /// to write.
    local: bool,
}

/// This node's id and network. Without an identity of its own, as for a user next to a
/// daemon running as root, it asks the daemon.
async fn this_node(dir: &ConfigDir, socket: &Path) -> Result<ThisNode> {
    match load_identity(dir) {
        Ok(key) => Ok(ThisNode {
            id: key.public(),
            network: dir.load_config()?.network.id,
            local: true,
        }),
        Err(e) => match ipc::request(socket, &Request::Status).await {
            Ok(Response::Status(status)) => Ok(ThisNode {
                id: status.node,
                network: status.network,
                local: false,
            }),
            _ => Err(e),
        },
    }
}

/// Prints this node's id, network and overlay address.
async fn id(dir: &ConfigDir, socket: &Path) -> Result<()> {
    let ThisNode {
        id: node, network, ..
    } = this_node(dir, socket).await?;
    println!("node    {node}");
    match network {
        Some(net) => {
            println!("network {net}");
            println!("overlay {}", addr::overlay_addr(&net, &node));
        }
        None => println!("network (none, see `starmole net init`)"),
    }
    Ok(())
}

/// Returns `config` with a `[[peer]]` block appended, after checking the result parses.
fn append_peer(config: &str, name: &str, node: EndpointId, caps: &[String]) -> Result<String> {
    let caps = caps
        .iter()
        .map(|c| format!("{c:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut text = config.to_string();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!(
        "\n[[peer]]\nname = {name:?}\nnode = \"{node}\"\ncaps = [{caps}]\n"
    ));
    Config::parse(&text)?;
    Ok(text)
}

async fn peer_add(
    dir: &ConfigDir,
    socket: &Path,
    name: &str,
    node: EndpointId,
    caps: &[String],
) -> Result<()> {
    dir.edit_config(|text| append_peer(text, name, node, caps))?;
    eprintln!("added {name} to {}", dir.config_file().display());
    reload_after_edit(socket).await;
    Ok(())
}

/// Tells the daemon to pick up an edited config.toml, if it's running.
async fn reload_after_edit(socket: &Path) {
    let reloaded = ipc::request(socket, &Request::Reload).await;
    eprintln!("{}", reload_outcome(reloaded.err().as_ref()));
}

/// What to say after a reload that ended with `error`, or without one.
fn reload_outcome(error: Option<&anyhow::Error>) -> String {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};
    let Some(error) = error else {
        return "daemon reloaded".into();
    };
    let kind = error.downcast_ref::<std::io::Error>().map(|e| e.kind());
    if matches!(kind, Some(NotFound | ConnectionRefused)) {
        return "daemon not running; it will pick this up on start".into();
    }
    format!("the change is saved, but the daemon had a problem with the reload: {error:#}")
}

async fn allow(dir: &ConfigDir, socket: &Path, command: AllowCommand) -> Result<()> {
    match command {
        AllowCommand::Add { from, caps, users } => {
            dir.edit_config(|text| config::add_allow(text, &from, &caps, &users))?;
            eprintln!("added the rule to {}", dir.config_file().display());
            let sessions = caps.iter().any(|cap| cap == "shell" || cap == "exec");
            if sessions && users.is_empty() && dir.path() == Path::new(config::SYSTEM_CONFIG_DIR) {
                eprintln!(
                    "note: the daemon here runs as root, which never picks a user for you; shells \
                     and commands are refused unless a rule names one with --as"
                );
            }
        }
        AllowCommand::Remove { number } => {
            dir.edit_config(|text| config::remove_allow(text, number))?;
            eprintln!("removed rule {number} from {}", dir.config_file().display());
        }
        AllowCommand::List => {
            let rules = dir.load_config()?.allow;
            if rules.is_empty() {
                println!("no rules: members may do nothing here");
            }
            for (number, rule) in (1..).zip(&rules) {
                println!("{number}  {}", describe_rule(rule));
            }
            return Ok(());
        }
    }
    reload_after_edit(socket).await;
    Ok(())
}

/// `tag:admin, group:ops  shell, exec  as alice`.
fn describe_rule(rule: &config::AllowRule) -> String {
    fn list(items: &[impl ToString]) -> String {
        items
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
    let from = list(&rule.from);
    let caps = list(&rule.caps);
    if rule.users.is_empty() {
        format!("{from}  {caps}")
    } else {
        format!("{from}  {caps}  as {}", rule.users.join(", "))
    }
}

/// Accepts on `listener` until Ctrl-C, running `handle` for each connection.
async fn accept_until_interrupted<F, Fut>(listener: TcpListener, handle: F) -> Result<()>
where
    F: Fn(TcpStream) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let connection = handle(accepted?.0);
                tokio::spawn(async move {
                    if let Err(e) = connection.await {
                        eprintln!("connection failed: {e:#}");
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
    }
}

async fn forward(socket: &Path, peer: String, spec: LocalForward) -> Result<()> {
    let listener = TcpListener::bind(spec.listen)
        .await
        .with_context(|| format!("listening on {}", spec.listen))?;
    eprintln!("forwarding {spec} via {peer} (Ctrl-C to stop)");
    accept_until_interrupted(listener, |tcp| {
        let (socket, peer, host) = (socket.to_path_buf(), peer.clone(), spec.host.clone());
        let port = spec.port;
        async move {
            let result = async {
                let stream = open_stream(&socket, peer.clone(), starmole_proto_fwd::ALPN).await?;
                forward_connection(tcp, stream, &host, port).await
            };
            explain(&socket, &peer, result.await).await
        }
    })
    .await
}

async fn socks(socket: &Path, peer: String, listen: SocksListen) -> Result<()> {
    let listener = TcpListener::bind(listen.0)
        .await
        .with_context(|| format!("listening on {}", listen.0))?;
    eprintln!("socks5 proxy on {} via {peer} (Ctrl-C to stop)", listen.0);
    accept_until_interrupted(listener, |tcp| {
        let (socket, peer) = (socket.to_path_buf(), peer.clone());
        async move {
            let opened = || open_stream(&socket, peer.clone(), starmole_proto_fwd::ALPN);
            explain(&socket, &peer, socks::serve_client(tcp, opened).await).await
        }
    })
    .await
}

/// The services `peer` offers this machine.
async fn offered(socket: &Path, peer: &str) -> Result<Vec<String>> {
    let mut stream = open_stream(socket, peer.to_string(), services::ALPN).await?;
    services::list(&mut stream).await
}

/// Splits `target` into `PEER/SERVICE` and checks that the peer offers this machine that
/// service.
async fn offered_service<'a>(socket: &Path, target: &'a str) -> Result<(&'a str, &'a str)> {
    let (peer, service) = target
        .split_once('/')
        .context("expected PEER/SERVICE, like vega/grafana")?;
    let offered = explain(socket, peer, offered(socket, peer).await).await?;
    if !offered.iter().any(|name| name == service) {
        bail!(
            "{peer} doesn't offer {service} to this machine; `starmole services {peer}` lists what it does"
        );
    }
    Ok((peer, service))
}

/// Opens `target` (`PEER/SERVICE`) once and copies stdin to it and it to stdout, until
/// the far end is done.
async fn open_stdio(socket: &Path, target: &str) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let (peer, service) = offered_service(socket, target).await?;
    let result = async {
        let stream = open_service(socket, peer, service).await?;
        let (mut from, mut to) = stream.into_split();
        let mut stdout = tokio::io::stdout();
        let down = async {
            tokio::io::copy(&mut from, &mut stdout).await?;
            stdout.flush().await
        };
        let up = async {
            tokio::io::copy(&mut tokio::io::stdin(), &mut to).await?;
            to.shutdown().await
        };
        tokio::pin!(down);
        // A program reading the service often never closes stdin, so the far end closing,
        // or going away, ends it. The end of stdin only ends what's sent.
        tokio::select! {
            done = &mut down => done?,
            sent = up => {
                sent?;
                down.await?;
            }
        }
        anyhow::Ok(())
    };
    explain(socket, peer, result.await).await
}

/// Listens on `port` and opens `target` (`PEER/SERVICE`) for each connection.
async fn open(socket: &Path, target: &str, port: u16) -> Result<()> {
    // Find out now rather than on the first connection.
    let (peer, service) = offered_service(socket, target).await?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .with_context(|| format!("listening on port {port}"))?;
    eprintln!(
        "{service} on {peer} at {} (Ctrl-C to stop)",
        listener.local_addr()?
    );
    accept_until_interrupted(listener, |mut tcp| {
        let (socket, peer, service) = (socket.to_path_buf(), peer.to_string(), service.to_string());
        async move { copy_through_service(&socket, &peer, &service, &mut tcp).await }
    })
    .await
}

/// Opens `service` on `peer` and copies between it and `io` until both sides are done.
async fn copy_through_service(
    socket: &Path,
    peer: &str,
    service: &str,
    io: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
) -> Result<()> {
    let result = async {
        let mut stream = open_service(socket, peer, service).await?;
        tokio::io::copy_bidirectional(io, &mut stream).await?;
        Ok(())
    };
    explain(socket, peer, result.await).await
}

/// A stream to `service` on `peer`.
async fn open_service(socket: &Path, peer: &str, service: &str) -> Result<tokio::net::UnixStream> {
    let mut stream = open_stream(socket, peer.to_string(), services::ALPN).await?;
    services::open(&mut stream, service).await?;
    Ok(stream)
}

/// Asks the daemon for a stream to `peer` on `alpn`.
async fn open_stream(socket: &Path, peer: String, alpn: &[u8]) -> Result<tokio::net::UnixStream> {
    let request = Request::OpenStream {
        peer,
        alpn: alpn.to_vec(),
    };
    match ipc::call(socket, &request).await? {
        (Response::StreamOpened, stream) => Ok(stream),
        (Response::Error(e), _) => bail!("{e}"),
        (other, _) => bail!("unexpected response from daemon: {other:?}"),
    }
}

/// Splits `user@peer` into the user and the peer.
fn split_user(target: String) -> (Option<String>, String) {
    match target.split_once('@') {
        Some((user, peer)) => (Some(user.to_string()), peer.to_string()),
        None => (None, target),
    }
}

/// The client side of `-A`.
fn client_forwards(forward_agent: bool) -> Result<ClientForwards> {
    if forward_agent {
        ClientForwards::agent_from_env()
    } else {
        Ok(ClientForwards::none())
    }
}

async fn shell(
    socket: &Path,
    peer: String,
    user: Option<String>,
    command: Vec<String>,
    forward_agent: bool,
) -> Result<i32> {
    let forwards = client_forwards(forward_agent)?;
    let session = async {
        let (recv, send) = open_stream(socket, peer.clone(), starmole_proto_shell::ALPN)
            .await?
            .into_split();
        let command = (!command.is_empty()).then_some(command);
        starmole_proto_shell::client::run_terminal(recv, send, command, &forwards, user).await
    };
    explain(socket, &peer, session.await).await
}

async fn exec(
    socket: &Path,
    peer: String,
    user: Option<String>,
    command: Vec<String>,
    forward_agent: bool,
    stdin: impl tokio::io::AsyncRead + Unpin + Send + 'static,
) -> Result<i32> {
    use starmole_proto_shell::exec;
    let forwards = client_forwards(forward_agent)?;
    let run = async {
        let (recv, send) = open_stream(socket, peer.clone(), exec::ALPN)
            .await?
            .into_split();
        exec::run(
            recv,
            send,
            &exec::ExecRequest::new(command, forwards.forwards(), user),
            &forwards,
            stdin,
            tokio::io::stdout(),
            tokio::io::stderr(),
        )
        .await
    };
    explain(socket, &peer, run.await).await
}

/// `result`, or when it failed because `peer` turned this machine away, the daemon's
/// explanation of why and what to do about it.
async fn explain<T>(socket: &Path, peer: &str, result: Result<T>) -> Result<T> {
    let Err(err) = result else { return result };
    let request = Request::WhyRefused { peer: peer.into() };
    match ipc::request(socket, &request).await {
        Ok(Response::Refused(why)) => Err(anyhow!(why)),
        _ => Err(err),
    }
}

/// Lets SIGPIPE end the process, as it does other command-line tools, so `starmole status | head`
/// stops quietly instead of panicking on a failed print. The daemon keeps it ignored: a
/// client hanging up must not kill it.
fn die_on_closed_pipe() {
    // SAFETY: only sets the process-wide disposition back to the default; nothing in the
    // CLI relies on SIGPIPE being ignored.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

/// Whether this process was started as `starmole-ssh`, usually through a link to `starmole`.
fn invoked_as_ssh() -> bool {
    std::env::args_os().next().is_some_and(|arg0| {
        Path::new(&arg0)
            .file_name()
            .is_some_and(|name| name == "starmole-ssh")
    })
}

/// Runs a command or shell from an ssh command line; see [`ssh_compat`].
async fn ssh_mode() -> Result<()> {
    let socket = match std::env::var_os("STARMOLE_SOCKET") {
        Some(socket) => PathBuf::from(socket),
        None => ipc::default_socket_path()?,
    };
    let ssh_compat::Invocation::Run {
        host,
        user,
        command,
        forward_agent,
        null_stdin,
    } = ssh_compat::parse(std::env::args().skip(1))?
    else {
        return Err(print_ssh_config());
    };
    let code = match (command.is_empty(), null_stdin) {
        (true, _) => shell(&socket, host, user, command, forward_agent).await?,
        (false, true) => {
            let stdin = tokio::io::empty();
            exec(&socket, host, user, command, forward_agent, stdin).await?
        }
        (false, false) => {
            let stdin = tokio::io::stdin();
            exec(&socket, host, user, command, forward_agent, stdin).await?
        }
    };
    // As with `starmole exec`: tokio's stdin reader may still be blocked on a read.
    std::process::exit(code);
}

/// Answers `-G` by becoming `ssh` with the same arguments, so programs asking what the ssh
/// config says about a host, like greed checking `ForwardAgent`, get the answer from the
/// user's own `~/.ssh/config`. `ssh -G` only prints; it never connects. Returns only if
/// `ssh` couldn't be started.
fn print_ssh_config() -> anyhow::Error {
    use std::os::unix::process::CommandExt;
    let err = std::process::Command::new("ssh")
        .args(std::env::args_os().skip(1))
        .exec();
    anyhow!("starmole-ssh -G runs `ssh -G`, which couldn't start: {err}")
}

/// How many entries to ask the daemon for before filtering by peer or time.
const LOG_FETCH: usize = 10_000;

async fn show_log(
    socket: &Path,
    peer: Option<&str>,
    since: Option<u64>,
    limit: usize,
    json: bool,
    follow: bool,
) -> Result<()> {
    let names: HashMap<String, String> = match ipc::request(socket, &Request::Status).await? {
        Response::Status(status) => status
            .peers
            .into_iter()
            .filter_map(|p| Some((p.node.to_string(), p.name?)))
            .collect(),
        _ => HashMap::new(),
    };
    let cutoff = since.map(|secs| starmole_core::cert::now().saturating_sub(secs));
    let wanted = |e: &Entry| {
        cutoff.is_none_or(|cutoff| e.time >= cutoff)
            && peer.is_none_or(|wanted| {
                e.peer
                    .as_deref()
                    .is_some_and(|id| id == wanted || names.get(id).is_some_and(|n| n == wanted))
            })
    };
    let select = |lines: Vec<String>| -> Vec<(String, Entry)> {
        lines
            .into_iter()
            .filter_map(|line| Entry::from_json(&line).ok().map(|e| (line, e)))
            .filter(|(_, e)| wanted(e))
            .collect()
    };

    let request = if follow {
        Request::FollowLog { limit: LOG_FETCH }
    } else {
        Request::Log { limit: LOG_FETCH }
    };
    let (lines, mut stream) = ipc::log(socket, &request).await?;
    let shown = select(lines);
    let shown = &shown[shown.len().saturating_sub(limit)..];
    if shown.is_empty() && !json && !follow {
        println!("nothing logged");
    }
    print_log(shown, &names, json);
    if follow {
        while let Some(response) = read_frame(&mut stream).await? {
            let Response::Log(lines) = response else {
                bail!("unexpected response from daemon");
            };
            print_log(&select(lines), &names, json);
        }
    }
    Ok(())
}

/// Prints `entries` as they were logged with `json`, or one aligned line each.
fn print_log(entries: &[(String, Entry)], names: &HashMap<String, String>, json: bool) {
    if json {
        for (line, _) in entries {
            println!("{line}");
        }
        return;
    }
    let who: Vec<String> = entries
        .iter()
        .map(|(_, e)| {
            e.peer.as_deref().map_or_else(
                || "-".into(),
                |id| match names.get(id) {
                    Some(name) => printable(name),
                    None => printable(&id.chars().take(10).collect::<String>()),
                },
            )
        })
        .collect();
    let width = who.iter().map(String::len).max().unwrap_or(1);
    for ((_, entry), who) in entries.iter().zip(&who) {
        println!(
            "{}  {who:<width$}  {:<14}  {}",
            local_time(entry.time),
            entry.event,
            log_fields(&entry.fields)
        );
    }
}

fn local_time(unix: u64) -> String {
    certs::format_local(unix, "%Y-%m-%d %H:%M:%S")
}

/// `text` with control characters replaced, for names that come from certificates.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// `key=value` pairs, quoting values with spaces. Quoting escapes control characters, which
/// peers could otherwise send to the terminal.
fn log_fields(fields: &BTreeMap<String, String>) -> String {
    fields
        .iter()
        .map(|(key, value)| {
            if value.contains(' ') || value.is_empty() || value.chars().any(char::is_control) {
                format!("{key}={value:?}")
            } else {
                format!("{key}={value}")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// What to tell someone whose machine has to sign in from `from`.
fn sign_in_notice(from: u64, now: u64) -> String {
    if from <= now {
        return "sign-in required: this machine isn't signed in, run `starmole login`".into();
    }
    let when = certs::local_time(from);
    format!("sign-in required from {when}: run `starmole login` before then")
}

/// Prints what will stop this machine working if left alone, and fails if there is any.
async fn doctor(socket: &Path) -> Result<()> {
    let Response::Status(status) = ipc::request(socket, &Request::Status).await? else {
        bail!("unexpected response from daemon");
    };
    let mut problems = status.warnings;
    if let Some(from) = status.sign_in_due {
        problems.push(sign_in_notice(from, starmole_core::cert::now()));
    }
    problems.extend(status.forwards.iter().filter_map(|fwd| {
        Some(format!(
            "{} isn't listening: {}",
            fwd.listen,
            fwd.error.as_ref()?
        ))
    }));
    if problems.is_empty() {
        println!("nothing wrong");
        return Ok(());
    }
    for problem in &problems {
        println!("{}", printable(problem));
    }
    bail!("found {} to look at", problems.len())
}

/// Prints what each known machine may do on this one.
async fn access(socket: &Path) -> Result<()> {
    let Response::Access(access) = ipc::request(socket, &Request::Access).await? else {
        bail!("unexpected response from daemon");
    };
    if access.is_empty() {
        println!("no machine may do anything here");
        return Ok(());
    }
    let width = access
        .iter()
        .map(|a| a.name.len())
        .max()
        .unwrap_or(0)
        .max(1);
    for entry in &access {
        let who = [
            (!entry.tags.is_empty()).then(|| format!("tags {}", entry.tags.join(", "))),
            entry.user.as_ref().map(|user| format!("user {user}")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("; ");
        println!(
            "{:<width$}  {}  {}{}",
            printable(&entry.name),
            entry.node.fmt_short(),
            printable(&entry.caps.join(", ")),
            if who.is_empty() {
                String::new()
            } else {
                format!("  ({})", printable(&who))
            }
        );
    }
    Ok(())
}

async fn status(socket: &Path, json: bool) -> Result<()> {
    let Response::Status(status) = ipc::request(socket, &Request::Status).await? else {
        bail!("unexpected response from daemon");
    };
    if json {
        println!("{}", serde_json::to_string(&status)?);
        return Ok(());
    }
    println!("node    {}", status.node);
    match status.network {
        Some(net) => println!("network {net}"),
        None => println!("network (none)"),
    }
    if let Some(from) = status.sign_in_due {
        println!("{}", sign_in_notice(from, starmole_core::cert::now()));
    }
    for warning in &status.warnings {
        println!("warning: {}", printable(warning));
    }
    if status.peers.is_empty() {
        println!("no peers");
        return Ok(());
    }
    let width = status
        .peers
        .iter()
        .filter_map(|p| p.name.as_ref())
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max(1);
    let now = starmole_core::cert::now();
    for peer in &status.peers {
        let name = peer.name.as_deref().unwrap_or("-");
        println!(
            "{name:<width$}  {}  {}",
            peer.node.fmt_short(),
            peer_state(peer, now)
        );
    }
    if !status.forwards.is_empty() {
        println!("forwards");
    }
    for fwd in &status.forwards {
        let line = format!("  {} -> {} {}", fwd.listen, fwd.peer, fwd.target);
        match &fwd.error {
            Some(e) => println!("{line}  (not listening: {e})"),
            None => println!("{line}"),
        }
    }
    if let Some(tun) = &status.tun {
        let ipv4 = tun.ipv4.map(|ip| format!(" {ip}")).unwrap_or_default();
        println!("tun {}  {}{ipv4}", tun.device, tun.overlay);
        let looped = match status.tun_looped {
            0 => String::new(),
            n => format!(" looped {n}"),
        };
        println!(
            "  packets tx {} rx {} dropped {}{looped}",
            tun.tx_packets, tun.rx_packets, tun.dropped
        );
        println!(
            "  datagrams tx {} ({} packets fragmented)",
            tun.tx_datagrams, tun.tx_fragmented
        );
        for link in &tun.links {
            let max = link
                .max_datagram
                .map_or_else(|| "none".to_string(), |m| m.to_string());
            println!(
                "  link {}  max datagram {max}  quic datagrams {}",
                link.peer, link.quic_datagrams
            );
            if let Some(p) = &link.path {
                println!(
                    "    {} rtt {:.1?} mtu {} cwnd {} KiB lost {} congestion events {}",
                    if p.relay { "relay" } else { "direct" },
                    p.rtt,
                    p.mtu,
                    p.cwnd / 1024,
                    p.lost_packets,
                    p.congestion_events
                );
            }
        }
        for route in &tun.routes {
            println!("  {} -> {}", route.net, route.peer);
        }
    }
    Ok(())
}

/// Waits until the daemon answers and reaches a member, trying again every few seconds until
/// `timeout`. A machine that knows no other members only needs the daemon to answer.
async fn check(socket: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match reach_a_member(socket).await {
            Ok(reached) => {
                println!("{reached}");
                return Ok(());
            }
            Err(e) if Instant::now() >= deadline => {
                return Err(e.context(format!(
                    "not ready after {}",
                    starmole_core::cert::human(timeout.as_secs())
                )));
            }
            Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    }
}

/// Pings up to 8 members at once and says which answered first.
async fn reach_a_member(socket: &Path) -> Result<String> {
    let Response::Status(status) = ipc::request(socket, &Request::Status)
        .await
        .context("the daemon isn't answering")?
    else {
        bail!("unexpected response from daemon");
    };
    if status.peers.is_empty() {
        return Ok("daemon up, no other members known".into());
    }
    let mut pings = tokio::task::JoinSet::new();
    for peer in status.peers.into_iter().take(8) {
        let socket = socket.to_path_buf();
        pings.spawn(async move {
            let name = peer
                .name
                .unwrap_or_else(|| peer.node.fmt_short().to_string());
            let request = Request::Ping {
                peer: peer.node.to_string(),
                seq: 0,
            };
            match ipc::request(&socket, &request).await {
                Ok(Response::Pong { rtt_micros, path }) => {
                    let rtt = Duration::from_micros(rtt_micros);
                    Ok(format!("reached {name}: {path} ({rtt:.1?})"))
                }
                Ok(other) => Err(format!("{name}: unexpected response {other:?}")),
                Err(e) => Err(format!("{name}: {e:#}")),
            }
        });
    }
    let mut failures = Vec::new();
    while let Some(ping) = pings.join_next().await {
        match ping? {
            Ok(reached) => return Ok(reached),
            Err(failure) => failures.push(failure),
        }
    }
    bail!("no member reachable: {}", failures.join("; "))
}

/// Sends `count` pings `interval` seconds apart, printing each reply and a summary.
/// `ping` returns the round-trip time and the path in use. Returns the last path.
async fn ping_loop<F, Fut>(count: u64, interval: f64, mut ping: F) -> Option<String>
where
    F: FnMut(u64) -> Fut,
    Fut: Future<Output = Result<(Duration, String)>>,
{
    let mut ticker = tokio::time::interval(Duration::from_secs_f64(interval));
    let mut rtts = Vec::new();
    let mut last = None;
    for seq in 0..count {
        ticker.tick().await;
        match ping(seq).await {
            Ok((rtt, path)) => {
                println!("seq={seq} rtt={rtt:.1?} path={path}");
                rtts.push(rtt);
                last = Some(path);
            }
            Err(e) => println!("seq={seq} error: {e:#}"),
        }
    }

    if let (Some(min), Some(max)) = (rtts.iter().min(), rtts.iter().max()) {
        let avg = rtts.iter().sum::<Duration>() / rtts.len() as u32;
        println!(
            "{}/{count} replies, rtt min/avg/max = {min:.1?}/{avg:.1?}/{max:.1?}",
            rtts.len()
        );
    } else {
        println!("0/{count} replies");
    }
    last
}

async fn ping_via_daemon(socket: &Path, peer: &str, count: u64, interval: f64) -> Result<()> {
    let path = ping_loop(count, interval, |seq| async move {
        let request = Request::Ping {
            peer: peer.into(),
            seq,
        };
        match ipc::request(socket, &request).await? {
            Response::Pong { rtt_micros, path } => Ok((Duration::from_micros(rtt_micros), path)),
            other => bail!("unexpected response: {other:?}"),
        }
    })
    .await;
    if path.is_some_and(|path| path.starts_with("relay")) {
        let request = Request::WhyRelayed { peer: peer.into() };
        // Fails on a daemon that is older than this command.
        if let Ok(Response::WhyRelayed(why)) = ipc::request(socket, &request).await {
            for why in why {
                println!("not direct: {why}");
            }
        }
    }
    Ok(())
}

async fn ping_embedded(dir: &ConfigDir, peer: &str, count: u64, interval: f64) -> Result<()> {
    let key = load_identity(dir)?;
    let config = dir.load_config()?;
    let target = config.resolve_peer(peer)?;
    let ep = endpoint::builder(key, &config.network)?.bind().await?;
    endpoint::add_static_addrs(&ep, &config)?;

    let start = Instant::now();
    let conn = match ep.connect(target, echo::ALPN).await {
        Ok(conn) => conn,
        Err(e) => {
            ep.close().await;
            return Err(e).with_context(|| format!("connecting to {}", target.fmt_short()));
        }
    };
    println!(
        "connected to {} in {:.0?} via {}",
        target.fmt_short(),
        start.elapsed(),
        echo::selected_path(&conn)
    );

    let conn_ref = &conn;
    ping_loop(count, interval, |seq| async move {
        let rtt = echo::ping(conn_ref, seq).await?;
        Ok((rtt, echo::selected_path(conn_ref).to_string()))
    })
    .await;

    conn.close(0u32.into(), b"done");
    ep.close().await;
    Ok(())
}

async fn netcheck(dir: &ConfigDir) -> Result<()> {
    use iroh::Watcher;

    let config = dir.load_config()?;
    // A throwaway key, so this doesn't compete with the daemon's identity.
    let mut network = config.network;
    network.port = None;
    let ep = endpoint::builder(iroh::SecretKey::generate(), &network)?
        .bind()
        .await?;
    let mut reports = ep.net_report();
    let report = tokio::time::timeout(Duration::from_secs(15), reports.initialized())
        .await
        .context("no net report within 15s (are any relays reachable?)")?;
    // The first report can be partial; give probes a moment to finish.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let report = reports.get().unwrap_or(report);
    let relays = endpoint::relay_mode(&network.relays).relay_map();
    let seen = public_addrs::ask(&ep, &relays).await.unwrap_or_default();

    let yes_no = |b: bool| if b { "yes" } else { "no" };
    let varies = |v: Option<bool>| match v {
        Some(true) => "yes (hard NAT: the public port changes per destination)",
        Some(false) => "no (easy NAT)",
        None => "unknown",
    };
    println!(
        "udp        ipv4 {}  ipv6 {}",
        yes_no(report.udp_v4),
        yes_no(report.udp_v6)
    );
    match report.global_v4 {
        Some(addr) => println!("public v4  {addr}"),
        None => println!("public v4  none"),
    }
    match report.global_v6 {
        Some(addr) => println!("public v6  {addr}"),
        None => println!("public v6  none"),
    }
    if seen.ips.len() > 1 {
        let ips: Vec<_> = seen.ips.iter().map(|ip| ip.to_string()).collect();
        println!(
            "varies v4  only the address, the port stays the same: {}",
            ips.join(", ")
        );
    } else {
        let changes = seen.ports_change.or(report.mapping_varies_by_dest_ipv4);
        println!("varies v4  {}", varies(changes));
    }
    println!("varies v6  {}", varies(report.mapping_varies_by_dest_ipv6));
    if report.captive_portal == Some(true) {
        println!("captive portal detected");
    }
    match &report.preferred_relay {
        Some(url) => println!("relay      {url}"),
        None => println!("relay      none"),
    }
    let mut latencies: Vec<_> = report.relay_latency.iter().collect();
    latencies.sort_by_key(|(_, _, d)| *d);
    for (probe, url, latency) in latencies {
        println!("  {latency:>8.1?}  {probe:?}  {url}");
    }
    println!("local addresses");
    for addr in ep.addr().addrs.iter().filter(|a| !a.is_relay()) {
        println!("  {addr}");
    }
    ep.close().await;
    Ok(())
}

async fn listen(dir: &ConfigDir) -> Result<()> {
    let key = load_identity(dir)?;
    let config = dir.load_config()?;
    let ep = endpoint::builder(key, &config.network)?.bind().await?;
    endpoint::add_static_addrs(&ep, &config)?;
    let router = Router::builder(ep.clone()).accept(echo::ALPN, Echo).spawn();

    println!("listening as {}", ep.id());
    if !config.network.relays.is_empty()
        && tokio::time::timeout(Duration::from_secs(10), ep.online())
            .await
            .is_err()
    {
        eprintln!("warning: no relay connection after 10s");
    }
    for addr in &ep.addr().addrs {
        println!("  {addr}");
    }

    tokio::signal::ctrl_c().await?;
    router.shutdown().await?;
    Ok(())
}

/// The connection path and round trip, or when the peer was last connected.
fn peer_state(peer: &ipc::PeerStatus, now: u64) -> String {
    match (&peer.path, peer.rtt_micros, peer.last_seen) {
        (Some(path), Some(rtt), _) => format!("{path} ({:.1?})", Duration::from_micros(rtt)),
        (Some(path), None, _) => path.clone(),
        (None, _, Some(seen)) if seen + 1 >= now => "last seen just now".into(),
        (None, _, Some(seen)) => {
            format!(
                "last seen {} ago",
                starmole_core::cert::human(now.saturating_sub(seen))
            )
        }
        (None, _, None) => "not seen since start".into(),
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    #[tokio::test]
    async fn only_a_daemon_that_isnt_there_is_called_not_running() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("d.sock");
        let outcome = async || {
            let result = ipc::request(&socket, &Request::Reload).await;
            reload_outcome(result.err().as_ref())
        };
        assert!(outcome().await.starts_with("daemon not running"));

        // Left behind by a daemon that crashed.
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        assert!(outcome().await.starts_with("daemon not running"));

        // Something that hangs up without a hello, as a daemon from another build might.
        std::fs::remove_file(&socket).unwrap();
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let said = outcome().await;
        assert!(said.starts_with("the change is saved, but"), "{said}");

        let refused = anyhow::anyhow!("only root may do that");
        assert!(reload_outcome(Some(&refused)).ends_with("only root may do that"));
        assert_eq!(reload_outcome(None), "daemon reloaded");
    }

    #[test]
    fn log_fields_quote_values_with_spaces() {
        let fields = BTreeMap::from([
            ("code".to_string(), "0".to_string()),
            ("command".to_string(), "ls -l".to_string()),
        ]);
        assert_eq!(log_fields(&fields), r#"code=0 command="ls -l""#);
    }

    #[test]
    fn control_characters_dont_reach_the_terminal() {
        let fields = BTreeMap::from([("user".to_string(), "x\u{1b}]0;hi\u{7}".to_string())]);
        assert_eq!(log_fields(&fields), r#"user="x\u{1b}]0;hi\u{7}""#);
        assert_eq!(printable("vega\u{1b}[2J"), "vega?[2J");
    }

    #[test]
    fn peer_states() {
        let peer = |path: Option<&str>, rtt_micros, last_seen| ipc::PeerStatus {
            name: None,
            node: node(),
            path: path.map(String::from),
            rtt_micros,
            last_seen,
            tags: Vec::new(),
            issued: None,
            expires: None,
        };
        assert_eq!(
            peer_state(&peer(Some("direct 1.2.3.4:5"), Some(6_300), Some(1)), 9),
            "direct 1.2.3.4:5 (6.3ms)"
        );
        assert_eq!(peer_state(&peer(Some("relay"), None, None), 9), "relay");
        assert_eq!(
            peer_state(&peer(None, None, Some(1_000)), 1_000),
            "last seen just now"
        );
        assert_eq!(
            peer_state(&peer(None, None, Some(1_000)), 1_300),
            "last seen 5m ago"
        );
        assert_eq!(
            peer_state(&peer(None, None, None), 9),
            "not seen since start"
        );
    }

    #[test]
    fn status_json_names_nodes_by_id() {
        let node = node();
        let status = ipc::Status {
            node,
            network: None,
            peers: Vec::new(),
            forwards: Vec::new(),
            tun: None,
            sign_in_due: None,
            warnings: Vec::new(),
            tun_looped: 0,
        };
        let json: serde_json::Value = serde_json::to_value(&status).unwrap();
        assert_eq!(json["node"], node.to_string());
    }

    fn node() -> EndpointId {
        SecretKey::generate().public()
    }

    #[test]
    fn append_to_template_keeps_comments() {
        let n = node();
        let text = append_peer(CONFIG_TEMPLATE, "laptop", n, &["shell".into()]).unwrap();
        assert!(text.starts_with(CONFIG_TEMPLATE));
        let config = Config::parse(&text).unwrap();
        assert_eq!(config.resolve_peer("laptop").unwrap(), n);
    }

    #[test]
    fn append_to_empty_and_unterminated_configs() {
        assert!(append_peer("", "a", node(), &[]).is_ok());
        let text = append_peer("[network]\nrelays = []", "a", node(), &[]).unwrap();
        assert!(Config::parse(&text).is_ok());
    }

    #[test]
    fn append_rejects_unknown_cap() {
        assert!(append_peer("", "a", node(), &["root".into()]).is_err());
    }

    #[test]
    fn append_rejects_duplicate_name() {
        let text = append_peer("", "a", node(), &[]).unwrap();
        assert!(append_peer(&text, "a", node(), &[]).is_err());
    }

    #[test]
    fn append_rejects_bad_name() {
        assert!(append_peer("", "we\"ird", node(), &[]).is_err());
    }
}
