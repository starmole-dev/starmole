//! `starmole net sign`, `starmole net sign-issuer`, `starmole invite`, `starmole join`, `starmole revoke`, `starmole login`, `starmole cert install` and `starmole cert show`.

use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use ipnet::IpNet;
use starmole::admin::{self, Admin};
use starmole::ipc::{self, Request, Response};
use starmole_core::cert::{
    self, Cert, CertBody, Chain, Claims, IssuerLimits, Member, Revocations, human,
};
use starmole_core::config::{ConfigDir, parse_duration};
use starmole_core::enroll::InviteSpec;
use starmole_core::exchange::{self, Hello};
use starmole_core::install::{self, Installed};
use starmole_core::network::NetworkId;
use starmole_core::network_policy::NetworkPolicy;
use starmole_core::sshcert::SshCert;
use starmole_core::{EndpointId, SecretKey, keyfile};

use crate::ThisNode;

/// What a member certificate says about a node.
#[derive(Args)]
pub struct ClaimArgs {
    /// The node's name in the network. An invite without one leaves it to the joining machine,
    /// which proposes its host name
    #[arg(long)]
    name: Option<String>,
    /// Machine tags, e.g. server,prod
    #[arg(long, value_delimiter = ',')]
    tags: Vec<String>,
    /// The person behind the node
    #[arg(long)]
    user: Option<String>,
    /// The person's groups
    #[arg(long, value_delimiter = ',')]
    groups: Vec<String>,
    /// IPv4 address on the tun device
    #[arg(long)]
    ipv4: Option<Ipv4Addr>,
    /// A subnet the node may advertise (repeatable)
    #[arg(long = "route")]
    routes: Vec<IpNet>,
}

impl ClaimArgs {
    fn into_member(self) -> Member {
        Member {
            name: self.name.unwrap_or_default(),
            tags: self.tags,
            user: self.user,
            groups: self.groups,
            ipv4: self.ipv4,
            routes: self.routes,
        }
    }
}

/// A member certificate for a node, signed with the network key.
#[derive(Args)]
pub struct SignArgs {
    /// Node id to certify [default: this node]
    node: Option<EndpointId>,
    #[command(flatten)]
    claims: ClaimArgs,
    /// Lifetime: 30d, 12h, 15m or seconds
    #[arg(long, default_value = "30d", value_parser = parse_duration)]
    ttl: u64,
}

/// An issuer certificate: lets a node invite and renew members within limits.
#[derive(Args)]
pub struct SignIssuerArgs {
    /// Node id of the issuer [default: this node]
    node: Option<EndpointId>,
    #[command(flatten)]
    limits: LimitArgs,
}

/// A new auth service.
#[derive(Args)]
pub struct AuthAddArgs {
    /// Node name or id
    node: String,
    /// Kinds of proof it takes, like ssh
    #[arg(long, value_delimiter = ',', required = true)]
    kinds: Vec<String>,
    #[command(flatten)]
    limits: LimitArgs,
}

const YEAR: u64 = 365 * 24 * 60 * 60;

/// What an issuer may sign, and how long its own certificate lasts.
#[derive(Args)]
pub struct LimitArgs {
    /// Any name, tag, group, user, address and route: for the machine you invite from
    #[arg(long, conflicts_with_all = ["names", "tags", "groups", "users", "nets"])]
    any: bool,
    /// Names it may give out, e.g. ci-*; * for any name
    #[arg(long, value_delimiter = ',', required_unless_present = "any")]
    names: Vec<String>,
    /// Tags it may grant; a trailing * matches by prefix, e.g. server-*
    #[arg(long, value_delimiter = ',')]
    tags: Vec<String>,
    /// Groups it may grant
    #[arg(long, value_delimiter = ',')]
    groups: Vec<String>,
    /// Whether it may name users
    #[arg(long)]
    users: bool,
    /// Networks member IPv4 addresses and routes must fall within (repeatable)
    #[arg(long = "net")]
    nets: Vec<IpNet>,
    /// Longest member certificate it may sign
    #[arg(long, default_value = "30d", value_parser = parse_duration)]
    max_ttl: u64,
    /// Lifetime of the issuer certificate itself [default: 365d, or 3650d with --any]
    #[arg(long, value_parser = parse_duration)]
    ttl: Option<u64>,
}

impl LimitArgs {
    pub fn into_limits(self) -> (IssuerLimits, u64) {
        if self.any {
            let all = || vec!["*".to_string()];
            let limits = IssuerLimits {
                max_ttl: self.max_ttl,
                names: all(),
                tags: all(),
                groups: all(),
                users: true,
                nets: vec![
                    "0.0.0.0/0".parse().expect("valid net"),
                    "::/0".parse().expect("valid net"),
                ],
            };
            return (limits, self.ttl.unwrap_or(10 * YEAR));
        }
        let limits = IssuerLimits {
            max_ttl: self.max_ttl,
            names: self.names,
            tags: self.tags,
            groups: self.groups,
            users: self.users,
            nets: self.nets,
        };
        (limits, self.ttl.unwrap_or(YEAR))
    }
}

/// An invite for a new node, redeemed with `starmole join`.
#[derive(Args)]
pub struct InviteArgs {
    #[command(flatten)]
    claims: ClaimArgs,
    /// Certificate lifetime, renewed at two thirds: 30d, 12h, 15m or seconds
    #[arg(long, default_value = "30d", value_parser = parse_duration)]
    ttl: u64,
    /// How long the invite can be redeemed
    #[arg(long, default_value = "1h", value_parser = parse_duration)]
    expires: u64,
    /// Give the name to the new node, taking it from the node that has it
    #[arg(long)]
    replace: bool,
    /// How many machines may join with it, each named after its node id instead of its host
    /// name
    #[arg(long, default_value_t = 1)]
    uses: u32,
    /// Name joining machines <prefix>-<node id>, e.g. pending
    #[arg(long, conflicts_with = "name")]
    prefix: Option<String>,
    /// Stop renewing a machine's certificate this long after it joins, e.g. 7d, so one
    /// nobody invites again drops off by itself
    #[arg(long, value_parser = parse_duration)]
    renew_until: Option<u64>,
}

#[derive(Subcommand)]
pub enum CertCommand {
    /// Verify a certificate for this node and install it: from `starmole net sign`, an issuer
    /// certificate, or an OpenSSH certificate for the key `starmole id --ssh` prints
    Install {
        /// The certificate text, or - for stdin
        cert: String,
    },
    /// Show the installed certificate, or the one given
    Show {
        /// Certificate text, or - for stdin
        cert: Option<String>,
    },
}

/// The network key, which only the machine that ran `starmole net init` has.
fn network_key(dir: &ConfigDir) -> Result<SecretKey> {
    let path = dir.network_key();
    keyfile::require(&path, || {
        format!(
            "no network key at {}; sign on the machine that ran `starmole net init`",
            path.display()
        )
    })?;
    keyfile::read_with(&path, key_passphrase)
}

/// The passphrase for a sealed network key: from `STARMOLE_NETWORK_KEY_PASSPHRASE`, for
/// scripts, or asked for on the terminal.
fn key_passphrase() -> Result<String> {
    std::env::var(PASSPHRASE_ENV).or_else(|_| prompt("Passphrase for the network key", true))
}

const PASSPHRASE_ENV: &str = "STARMOLE_NETWORK_KEY_PASSPHRASE";

/// What signs with the network key in `dir`, asking for its passphrase if it has one.
pub async fn admin(dir: &ConfigDir, socket: &Path) -> Result<Admin> {
    Admin::open_with(dir, socket, key_passphrase).await
}

/// `starmole net init`: makes the network key. On a terminal it asks for a passphrase to
/// seal it with, as ssh-keygen does; Enter twice leaves it as it is.
pub fn net_init(dir: &ConfigDir, no_passphrase: bool) -> Result<()> {
    use std::io::IsTerminal;
    let path = dir.network_key();
    if path.exists() {
        bail!("{} already exists", path.display());
    }
    let passphrase = match std::env::var(PASSPHRASE_ENV) {
        _ if no_passphrase => String::new(),
        Ok(passphrase) => passphrase,
        Err(_) if !std::io::stdin().is_terminal() => String::new(),
        Err(_) => {
            eprintln!(
                "Whoever has the network key can let anything into the network, for good. A \
                 passphrase keeps a copy of the file from being enough. It's asked for by \
                 `revoke` and the `net` commands, not day to day."
            );
            let first = prompt("Passphrase for the network key (empty for none)", true)?;
            if !first.is_empty() && first != prompt("Same passphrase again", true)? {
                bail!("the passphrases didn't match; nothing was written");
            }
            first
        }
    };
    let key = SecretKey::generate();
    if passphrase.is_empty() {
        keyfile::write_new(&path, &key)?;
    } else {
        keyfile::write_new_sealed(&path, &key, &passphrase)?;
    }
    let net = NetworkId::new(key.public());
    eprintln!("created {}", path.display());
    eprintln!("back this key up offline; only `revoke`, `unrevoke` and the `net` commands read it");
    eprintln!();
    eprintln!("add to config.toml on every node:");
    eprintln!();
    eprintln!("[network]");
    eprintln!("id = \"{net}\"");
    println!("{net}");
    Ok(())
}

pub fn sign(dir: &ConfigDir, args: SignArgs) -> Result<()> {
    let key = network_key(dir)?;
    let network = NetworkId::new(key.public());
    if args.claims.name.is_none() {
        bail!("a certificate needs a name: pass --name");
    }
    let node = match args.node {
        Some(node) => node,
        None => super::load_identity(dir)?.public(),
    };
    let body = CertBody::new(
        network,
        key.public(),
        node,
        cert::now(),
        args.ttl,
        Claims::Member(args.claims.into_member()),
    );
    let chain = Chain {
        member: Cert::sign(body, &key)?,
        issuer: None,
    };
    eprint!("{}", describe(&chain));
    eprintln!("install on the node with: starmole cert install <text>");
    println!("{}", chain.to_text());
    Ok(())
}

/// Asks the daemon, which must be an issuer, for an invite. With `--replace`, the node that
/// has the name is revoked first where the network key is; elsewhere this says how.
pub async fn invite(dir: &ConfigDir, socket: &Path, args: InviteArgs) -> Result<()> {
    let spec = InviteSpec {
        member: args.claims.into_member(),
        cert_ttl: args.ttl,
        token_ttl: args.expires,
        replace: args.replace,
        uses: args.uses,
        prefix: args.prefix,
        renew_for: args.renew_until,
    };
    let name = spec.member.name.clone();
    let whom = whom(&name, spec.prefix.as_deref(), spec.uses);
    // Before the invite, while the daemon still knows who has the name.
    let old = if args.replace {
        admin::resolve(socket, &name).await.ok()
    } else {
        None
    };
    if let Some(old) = old
        && old == super::load_identity(dir)?.public()
    {
        bail!("{name} is this machine, and replacing it would revoke its key");
    }
    let old_end = match old {
        Some(node) => cert_end(socket, node).await,
        None => None,
    };
    match ipc::request(socket, &Request::Invite(spec)).await? {
        Response::Invite(token) => {
            if let Some(old) = old {
                revoke_replaced(dir, socket, &name, old, old_end).await;
            }
            eprintln!(
                "invite for {whom}, valid {}; on the new node run:",
                human(args.expires)
            );
            eprint!("  starmole join ");
            println!("{token}");
            if !args.replace && !name.is_empty() {
                warn_held(socket, &name).await;
            }
            Ok(())
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

/// Who an invite is for, in a sentence.
fn whom(name: &str, prefix: Option<&str>, uses: u32) -> String {
    if !name.is_empty() {
        return name.to_owned();
    }
    let named = match prefix {
        Some(prefix) => format!("named {prefix}-<node id>"),
        None if uses > 1 => "named by node id".to_owned(),
        None => "that takes its host name".to_owned(),
    };
    match uses {
        1 => format!("a machine {named}"),
        _ => format!("up to {uses} machines {named}"),
    }
}

/// Says who else holds `name`, as a machine from another issuer may. Joining under it then
/// leaves two holders, which is right when the invite is for that same machine and a
/// leftover to revoke when it's a reinstall.
async fn warn_held(socket: &Path, name: &str) {
    let Ok(Response::Status(status)) = ipc::request(socket, &Request::Status).await else {
        return;
    };
    let now = cert::now();
    for peer in status
        .peers
        .iter()
        .filter(|p| p.name.as_deref() == Some(name))
    {
        let short = peer.node.fmt_short();
        eprintln!(
            "{short} already holds the name {name} ({}). If this invite is for that machine, \
             that's fine. If it's a reinstall, run `starmole revoke {short}` where the network \
             key is once the new one has joined, or make the invite with --replace",
            super::peer_state(peer, now)
        );
    }
}

/// When the newest certificate known for `node` ends, or `None` when nothing is known or the
/// daemon is too old to say.
async fn cert_end(socket: &Path, node: EndpointId) -> Option<u64> {
    match ipc::request(socket, &Request::CertEnd { node }).await {
        Ok(Response::CertEnd { not_after }) => not_after,
        _ => None,
    }
}

/// Cuts off `old`, the node whose name an invite just gave away, until its certificate ends
/// (`until`), or until it's unrevoked when that isn't known. Only the network key can, so
/// without it, or if it fails, this prints what to run.
async fn revoke_replaced(
    dir: &ConfigDir,
    socket: &Path,
    name: &str,
    old: EndpointId,
    until: Option<u64>,
) {
    let by_hand = || eprintln!("  starmole revoke {old}");
    if !dir.network_key().exists() {
        eprintln!(
            "the node that has {name} now keeps its certificate until it expires. To cut it \
             off, run where the network key is:"
        );
        return by_hand();
    }
    // Never quite for good: that would also overrule `[[peer]]` entries.
    let until = until.unwrap_or(cert::FOR_GOOD).min(cert::FOR_GOOD - 1);
    let revoked = async {
        admin(dir, socket)
            .await?
            .revoke_until(&old.to_string(), until)
            .await
    };
    match revoked.await {
        Ok(_) => eprintln!("revoked {old}, which had {name}; members drop it within minutes"),
        Err(e) => {
            eprintln!("couldn't revoke the node that has {name} now: {e:#}. Run:");
            by_hand();
        }
    }
}

/// Revokes a node with the network key, and has the daemon spread the new list.
pub async fn revoke(dir: &ConfigDir, socket: &Path, node: &str, yes: bool) -> Result<()> {
    use std::io::IsTerminal;
    let target = admin::resolve(socket, node).await?;
    let issued = ipc::request(socket, &Request::IssuedBy { node: target }).await?;
    let Response::IssuedBy { machines } = issued else {
        bail!("unexpected response: {issued:?}");
    };
    // Revoking an issuer is the one revocation that takes other machines with it.
    if machines > 0 && !yes {
        eprintln!(
            "{node} issued the certificates of {machines} of the machines this one knows. \
             Revoking it turns them all away, everywhere, until another issuer invites them \
             again."
        );
        if !std::io::stdin().is_terminal() {
            bail!("pass --yes to revoke it anyway");
        }
        if prompt("Type yes to revoke it", false)? != "yes" {
            bail!("nothing was revoked");
        }
    }
    let node = admin(dir, socket)
        .await?
        .revoke(&target.to_string())
        .await?;
    println!("revoked {node}");
    eprintln!("members drop it as the revocation list spreads, within minutes");
    eprintln!("its key stays revoked; `starmole unrevoke {node}` takes that back");
    Ok(())
}

/// Takes a key off the revocation list with the network key.
pub async fn unrevoke(dir: &ConfigDir, socket: &Path, node: EndpointId) -> Result<()> {
    admin(dir, socket).await?.unrevoke(node).await?;
    println!("{node} is no longer revoked");
    eprintln!("certificates it still holds count again; invite it to give it a new one");
    Ok(())
}

/// Asks the daemon, which must be the issuer that invited the node, to retag it.
pub async fn retag(socket: &Path, node: &str, tags: Vec<String>) -> Result<()> {
    let tags = tags.into_iter().filter(|tag| !tag.is_empty()).collect();
    let request = Request::Retag {
        node: node.into(),
        tags,
    };
    match ipc::request(socket, &request).await? {
        Response::Retagged { node, name, tags } => {
            let tags = if tags.is_empty() {
                "no tags".into()
            } else {
                tags.join(", ")
            };
            println!("{name} ({}): {tags}", node.fmt_short());
            eprintln!("its new certificate reaches the other machines, and {name}, within seconds");
            Ok(())
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

/// Redeems an invite through the daemon.
pub async fn join(socket: &Path, token: &str) -> Result<()> {
    let token = read_arg(token)?;
    let request = Request::Join { token };
    match ipc::request(socket, &request).await? {
        Response::Joined { network, name } => {
            println!("joined network {network} as {name}");
            eprintln!("let peers in with [[allow]] rules in config.toml, then `starmole reload`");
            Ok(())
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

/// Makes a node an auth service with the network key.
pub async fn auth_add(dir: &ConfigDir, socket: &Path, args: AuthAddArgs) -> Result<()> {
    let (limits, ttl) = args.limits.into_limits();
    let admin = admin(dir, socket).await?;
    let policy = admin.add_auth(&args.node, args.kinds, limits, ttl).await?;
    print_policy(Some(policy));
    Ok(())
}

/// The newest network policy the daemon acts on.
pub async fn policy(socket: &Path) -> Result<Option<NetworkPolicy>> {
    match ipc::request(socket, &Request::Policy).await? {
        Response::Policy(policy) => Ok(policy),
        other => bail!("unexpected response: {other:?}"),
    }
}

/// Prints whether sign-in is required, and the auth services.
pub fn print_policy(policy: Option<NetworkPolicy>) {
    let (auth, require) = policy.map_or_else(Default::default, |policy| {
        let body = policy.into_body();
        (body.auth, body.require_sign_in)
    });
    match require {
        Some(from) if from > cert::now() => println!("sign-in required from {}", local_time(from)),
        Some(_) => println!("sign-in required"),
        None => println!("sign-in not required"),
    }
    if auth.is_empty() {
        println!("no auth services");
    }
    for service in &auth {
        println!("\nauth service, takes {}", service.kinds.join(", "));
        print!("{}", describe_issuer(&service.cert));
    }
}

/// Prints the signed rules in `policy`, numbered.
pub fn print_rules(policy: Option<NetworkPolicy>) {
    let rules = policy.map(|p| p.into_body().rules).unwrap_or_default();
    if rules.is_empty() {
        println!("no signed rules");
    }
    for (number, rule) in (1..).zip(&rules) {
        match rule.until {
            Some(until) => println!("{number}  {rule}  until {}", local_time(until)),
            None => println!("{number}  {rule}"),
        }
    }
}

/// Unix time as local date and time, to the minute.
pub(crate) fn local_time(unix: u64) -> String {
    format_local(unix, "%Y-%m-%d %H:%M")
}

/// Unix time in this machine's time zone, formatted with `format` (strftime).
pub(crate) fn format_local(unix: u64, format: &str) -> String {
    i64::try_from(unix)
        .ok()
        .and_then(|unix| jiff::Timestamp::from_second(unix).ok())
        .map(|t| {
            t.to_zoned_datetime(jiff::tz::TimeZone::system())
                .strftime(format)
                .to_string()
        })
        .unwrap_or_else(|| unix.to_string())
}

/// `2026-12-01` (local midnight) or an RFC 3339 time, as unix time.
pub(crate) fn parse_time(text: &str) -> Result<u64> {
    // A time first: a date parses from one too, dropping the time. A bare date is 10 long.
    let time = match text.parse::<jiff::Timestamp>() {
        Ok(time) => time.as_second(),
        Err(_) => Some(text)
            .filter(|text| text.len() == 10)
            .context("not a date")
            .and_then(|text| Ok(text.parse::<jiff::civil::Date>()?))
            .with_context(|| {
                format!(
                    "{text:?} isn't a date like 2026-12-01 or a time like 2026-12-01T09:00:00+01:00"
                )
            })?
            .to_zoned_datetime(jiff::tz::TimeZone::system())
            .context("that date has no start here")?
            .timestamp()
            .as_second(),
    };
    u64::try_from(time).context("that's before 1970")
}

/// Signs an issuer cert: `node` may then invite and renew members within the limits.
pub fn sign_issuer(dir: &ConfigDir, args: SignIssuerArgs) -> Result<()> {
    let key = network_key(dir)?;
    let node = match args.node {
        Some(node) => node,
        None => super::load_identity(dir)?.public(),
    };
    let (limits, ttl) = args.limits.into_limits();
    let body = CertBody::new(
        NetworkId::new(key.public()),
        key.public(),
        node,
        cert::now(),
        ttl,
        Claims::Issuer(limits),
    );
    let cert = Cert::sign(body, &key)?;
    eprint!("{}", describe_issuer(&cert));
    eprintln!("install on the issuer with: starmole cert install <text>");
    println!("{}", cert.to_issuer_text());
    Ok(())
}

pub async fn run(dir: &ConfigDir, socket: &Path, command: CertCommand) -> Result<()> {
    match command {
        CertCommand::Install { cert } => {
            let text = read_arg(&cert)?;
            let node = super::this_node(dir, socket).await?;
            install_text(dir, socket, &node, &text).await
        }
        CertCommand::Show { cert } => show(dir, cert.as_deref()),
    }
}

/// Runs `[credential] helper` and installs the credential it prints.
pub async fn login(dir: &ConfigDir, socket: &Path, with: Option<String>) -> Result<()> {
    // Someone next to a system daemon may have no config of their own.
    let own = dir.load_config()?.credential;
    let system = ConfigDir::system()
        .load_config()
        .map(|system| system.credential)
        .unwrap_or_default();
    let helper = own.helper.or(system.helper);
    let hint = own.service.or(system.service);
    let node = super::this_node(dir, socket).await?;
    let proof = match &helper {
        Some(helper) => exchange::run_helper(helper, &node.id, node.network).await?,
        None => String::new(),
    };
    let policy = match ipc::request(socket, &Request::Policy).await {
        Ok(Response::Policy(policy)) => policy,
        _ => None,
    };
    let picked = exchange::pick(policy.as_ref(), hint.as_ref(), with.as_deref(), &proof);
    let Some((service, kind)) = picked else {
        if let Some(kind) = with {
            bail!("no auth service in this network takes {kind} proofs");
        }
        if helper.is_none() {
            bail!(
                "nothing to sign in with: this network has no auth service, and there's no [credential] helper in config.toml"
            );
        }
        return install_text(dir, socket, &node, &proof).await;
    };
    let network = node
        .network
        .context("set [network] id in config.toml first")?;
    let request = Request::OpenStream {
        peer: service.to_string(),
        alpn: exchange::ALPN.to_vec(),
    };
    let mut stream = match ipc::call(socket, &request).await? {
        (Response::StreamOpened, stream) => stream,
        (other, _) => bail!("couldn't reach the auth service: {other:?}"),
    };
    let hello = Hello::new(network, kind, proof);
    let chain = exchange::sign_in(
        &mut stream,
        &hello,
        |text| eprintln!("{}", printable(text)),
        prompt,
    )
    .await?;
    install_text(dir, socket, &node, &chain.to_text()).await
}

/// `text` without control characters, which could move the cursor or worse.
fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect()
}

/// Asks `question` on the terminal and reads the answer, without echoing it when `secret`.
fn prompt(question: &str, secret: bool) -> Result<String> {
    use std::io::Write;
    eprint!("{}: ", printable(question));
    std::io::stderr().flush()?;
    let _echo_off = secret.then(EchoOff::new).transpose()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if secret {
        eprintln!();
    }
    Ok(answer.trim_end_matches(['\r', '\n']).to_string())
}

/// Turns off echo on the terminal until dropped.
struct EchoOff(libc::termios);

impl EchoOff {
    fn new() -> Result<Self> {
        // SAFETY: termios is plain data, filled in by tcgetattr before it's used.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: stdin's descriptor and a valid termios pointer.
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut saved) } != 0 {
            bail!("stdin isn't a terminal, so a secret can't be asked for");
        }
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        // SAFETY: as above.
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &quiet) } != 0 {
            bail!("couldn't turn off echo for a secret");
        }
        Ok(Self(saved))
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: restores what tcgetattr returned.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0) };
    }
}

/// Installs the credential in `text` here when this node's identity is at hand, otherwise
/// through the daemon, as for a user next to a daemon running as root.
async fn install_text(dir: &ConfigDir, socket: &Path, node: &ThisNode, text: &str) -> Result<()> {
    if node.local {
        let (installed, path) = install::install(dir, text, &node.id, node.network)?;
        report(dir, &installed, &path);
        match ipc::request(socket, &Request::Refresh).await {
            Ok(Response::Done) => eprintln!("the running daemon has read it"),
            _ => eprintln!("a running daemon picks it up within a few seconds"),
        }
        return Ok(());
    }
    let request = Request::Install {
        text: text.to_string(),
    };
    match ipc::request(socket, &request).await? {
        Response::Installed { path } => {
            report(dir, &install::parse(text)?, Path::new(&path));
            Ok(())
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

/// Prints what was installed and where.
fn report(dir: &ConfigDir, installed: &Installed, path: &Path) {
    let description = match installed {
        Installed::Chain(chain) => describe(chain),
        Installed::Issuer(cert) => describe_issuer(cert),
        Installed::Ssh(cert) => describe_ssh(cert),
    };
    print!("{description}");
    eprintln!("installed {}", path.display());
    if matches!(installed, Installed::Ssh(_)) && dir.cert_file().exists() {
        eprintln!(
            "note: {} is used instead while it's valid",
            dir.cert_file().display()
        );
    }
}

fn show(dir: &ConfigDir, text: Option<&str>) -> Result<()> {
    let text = match text {
        Some(text) => read_arg(text)?,
        None => {
            let (path, ssh_path) = (dir.cert_file(), dir.ssh_cert_file());
            let path = if !path.exists() && ssh_path.exists() {
                ssh_path
            } else {
                path
            };
            std::fs::read_to_string(&path).with_context(|| {
                format!(
                    "no certificate at {}; see `starmole cert install`",
                    path.display()
                )
            })?
        }
    };
    if SshCert::looks_like(&text) {
        return show_ssh(dir, &text);
    }
    if cert::is_issuer_text(&text) {
        print!("{}", describe_issuer(&Cert::from_issuer_text(&text)?));
        return Ok(());
    }
    let chain = Chain::from_text(&text)?;
    print!("{}", describe(&chain));
    let me = super::load_identity(dir).ok().map(|k| k.public());
    let network = dir.load_config().ok().and_then(|c| c.network.id);
    if let (Some(me), Some(network)) = (me, network) {
        match chain.verify(&network, &me, cert::now(), &Revocations::new(network)) {
            Ok(_) => println!("valid     for this node"),
            Err(e) => println!("invalid   for this node: {e}"),
        }
    }
    Ok(())
}

fn show_ssh(dir: &ConfigDir, text: &str) -> Result<()> {
    let cert = SshCert::from_openssh(text)?;
    print!("{}", describe_ssh(&cert));
    if let Ok(key) = super::load_identity(dir) {
        let state = match (
            cert.subject() == Some(key.public()),
            cert.valid_before() > cert::now(),
        ) {
            (false, _) => "for another node",
            (true, false) => "expired",
            (true, true) => "for this node",
        };
        println!("{:<10} {state}", "key");
    }
    Ok(())
}

fn describe_ssh(cert: &SshCert) -> String {
    [
        ("ssh cert", cert.key_id().to_string()),
        ("principals", cert.principals().join(", ")),
        ("signed by", cert.ca_fingerprint()),
        ("expires", expiry(cert.valid_before())),
    ]
    .iter()
    .map(|(label, value)| format!("{label:<10} {value}\n"))
    .collect()
}

/// `-` reads stdin; anything else is the text itself.
fn read_arg(arg: &str) -> Result<String> {
    if arg != "-" {
        return Ok(arg.to_string());
    }
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .context("reading stdin")?;
    Ok(text)
}

fn describe(chain: &Chain) -> String {
    let body = &chain.member.body;
    let mut out = String::new();
    let mut line = |label: &str, value: String| out.push_str(&format!("{label:<9} {value}\n"));
    line("cert", chain.member.id().to_string());
    line("network", body.network.to_string());
    line("node", body.subject.to_string());
    if let Claims::Member(m) = &body.claims {
        line("name", m.name.clone());
        let lists = [("tags", &m.tags), ("groups", &m.groups)];
        for (label, values) in lists.into_iter().filter(|(_, v)| !v.is_empty()) {
            line(label, values.join(", "));
        }
        if let Some(user) = &m.user {
            line("user", user.clone());
        }
        if let Some(ip) = m.ipv4 {
            line("ipv4", ip.to_string());
        }
        if !m.routes.is_empty() {
            let routes: Vec<String> = m.routes.iter().map(ToString::to_string).collect();
            line("routes", routes.join(", "));
        }
    }
    let signer = match &chain.issuer {
        None => "network key".to_string(),
        Some(issuer) => format!("issuer {} ({})", body.issuer.fmt_short(), issuer.id()),
    };
    line("signed by", signer);
    line("expires", expiry(chain.ends()));
    out
}

fn describe_issuer(cert: &Cert) -> String {
    let body = &cert.body;
    let mut out = String::new();
    let mut line = |label: &str, value: String| out.push_str(&format!("{label:<9} {value}\n"));
    line("issuer", cert.id().to_string());
    line("network", body.network.to_string());
    line("node", body.subject.to_string());
    if let Claims::Issuer(limits) = &body.claims {
        let none = |v: &[String]| {
            if v.is_empty() {
                "(none)".into()
            } else {
                v.join(", ")
            }
        };
        line("names", none(&limits.names));
        line("tags", none(&limits.tags));
        line("groups", none(&limits.groups));
        line("users", if limits.users { "yes" } else { "no" }.into());
        let nets: Vec<String> = limits.nets.iter().map(ToString::to_string).collect();
        line("nets", none(&nets));
        line("max ttl", human(limits.max_ttl));
    }
    line("expires", expiry(body.not_after));
    out
}

/// `in 29d 23h`, or `expired 2h 5m ago`.
fn expiry(not_after: u64) -> String {
    let now = cert::now();
    if now >= not_after {
        format!("expired {} ago", human(now - not_after))
    } else {
        format!("in {}", human(not_after - now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_dates_or_rfc_3339() {
        assert_eq!(parse_time("2026-12-01T09:00:00Z").unwrap(), 1_796_115_600);
        assert_eq!(
            parse_time("2026-12-01T10:00:00+01:00").unwrap(),
            1_796_115_600
        );
        let midnight = parse_time("2026-12-01").unwrap();
        assert!(
            midnight.abs_diff(1_796_083_200) <= 14 * 3_600,
            "local midnight: {midnight}"
        );
        for bad in [
            "",
            "tomorrow",
            "2026-13-01",
            "1969-01-01T00:00:00Z",
            "2026-12-01T09:00:00",
        ] {
            assert!(parse_time(bad).is_err(), "{bad:?}");
        }
    }
}
