use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use iroh::protocol::Router;
use tailormesh_core::config::ConfigDir;
use tailormesh_core::echo::{self, Echo};
use tailormesh_core::network::NetworkId;
use tailormesh_core::{addr, endpoint, keyfile};

#[derive(Parser)]
#[command(
    name = "x",
    about = "Peer-to-peer connectivity addressed by public key"
)]
struct Cli {
    /// Config directory [default: $XDG_CONFIG_HOME/x]
    #[arg(long, global = true, env = "X_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate this node's identity
    Init,
    /// Print this node's id and overlay address
    Id,
    /// Network key management
    Net {
        #[command(subcommand)]
        command: NetCommand,
    },
    /// Accept echo connections until interrupted
    Listen,
    /// Measure round-trip time to a peer and show the path in use
    Ping {
        /// Peer alias or node id
        peer: String,
        /// Number of pings
        #[arg(short, long, default_value_t = 5)]
        count: u64,
        /// Seconds between pings
        #[arg(short, long, default_value_t = 1.0)]
        interval: f64,
    },
}

#[derive(Subcommand)]
enum NetCommand {
    /// Generate a network keypair (once per network)
    Init,
}

const CONFIG_TEMPLATE: &str = r#"# [network]
# id = "<network id from `x net init`>"
# relays = ["default"]        # or ["https://relay.example.com", "default"]; [] disables relays
# address_lookup = true       # publish/resolve addresses via n0 DNS

# [[peer]]
# name = "laptop"
# node = "<node id>"
# caps = ["shell", "forward"]
"#;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let dir = match cli.config_dir {
        Some(path) => ConfigDir::new(path),
        None => ConfigDir::default_location()?,
    };

    match cli.command {
        Command::Init => init(&dir),
        Command::Id => id(&dir),
        Command::Net {
            command: NetCommand::Init,
        } => net_init(&dir),
        Command::Listen => listen(&dir).await,
        Command::Ping {
            peer,
            count,
            interval,
        } => ping(&dir, &peer, count, interval).await,
    }
}

fn init(dir: &ConfigDir) -> Result<()> {
    let identity = dir.identity_key();
    let (key, created) = keyfile::load_or_create(&identity)?;
    if created {
        eprintln!("created {}", identity.display());
    } else {
        eprintln!("identity already exists at {}", identity.display());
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
    if !path.exists() {
        anyhow::bail!("no identity at {}, run `x init` first", path.display());
    }
    keyfile::read(&path)
}

fn id(dir: &ConfigDir) -> Result<()> {
    let key = load_identity(dir)?;
    let config = dir.load_config()?;
    println!("node    {}", key.public());
    match config.network.id {
        Some(net) => {
            println!("network {net}");
            println!("overlay {}", addr::overlay_addr(&net, &key.public()));
        }
        None => println!("network (none, see `x net init`)"),
    }
    Ok(())
}

fn net_init(dir: &ConfigDir) -> Result<()> {
    let path = dir.network_key();
    let key = iroh::SecretKey::generate();
    keyfile::write_new(&path, &key)
        .with_context(|| format!("{} may already exist", path.display()))?;
    let net = NetworkId::new(key.public());
    eprintln!("created {}", path.display());
    eprintln!("keep this key offline; it is only needed on the machine you enroll from");
    eprintln!();
    eprintln!("add to config.toml on every node:");
    eprintln!();
    eprintln!("[network]");
    eprintln!("id = \"{net}\"");
    println!("{net}");
    Ok(())
}

async fn listen(dir: &ConfigDir) -> Result<()> {
    let key = load_identity(dir)?;
    let config = dir.load_config()?;
    let ep = endpoint::builder(key, &config.network).bind().await?;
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

async fn ping(dir: &ConfigDir, peer: &str, count: u64, interval: f64) -> Result<()> {
    let key = load_identity(dir)?;
    let config = dir.load_config()?;
    let target = config.resolve_peer(peer)?;
    let ep = endpoint::builder(key, &config.network).bind().await?;

    let start = Instant::now();
    let conn = ep
        .connect(target, echo::ALPN)
        .await
        .with_context(|| format!("connecting to {}", target.fmt_short()))?;
    println!(
        "connected to {} in {:.0?} via {}",
        target.fmt_short(),
        start.elapsed(),
        echo::selected_path(&conn)
    );

    let mut ticker = tokio::time::interval(Duration::from_secs_f64(interval));
    let mut rtts = Vec::new();
    for seq in 0..count {
        ticker.tick().await;
        match echo::ping(&conn, seq).await {
            Ok(rtt) => {
                println!(
                    "seq={seq} rtt={rtt:.1?} path={}",
                    echo::selected_path(&conn)
                );
                rtts.push(rtt);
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
    }

    conn.close(0u32.into(), b"done");
    ep.close().await;
    Ok(())
}
