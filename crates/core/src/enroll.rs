//! `starmole/enroll/1`: nodes get certificates from the network's issuer, by redeeming an
//! invite or by renewing a certificate that is still valid.
//!
//! The issuer holds the network key. An invite is a one-time secret it remembers along
//! with the claims to grant, so a token can't be edited to ask for more. A joining node's
//! private key never leaves it: the issuer certifies the key the node connected with.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use serde::{Deserialize, Serialize};

use crate::cert::{
    self, Cert, CertBody, CertError, Chain, Claims, IssuerLimits, MAX_SKEW, Member, RevocationBody,
    RevocationList, Revocations, Revoked,
};
use crate::endpoint;
use crate::framing::{read_frame, read_frame_or, write_frame};
use crate::identity::{Credential, Identity};
use crate::limits::STRANGER_FRAME;
use crate::membership::Membership;
use crate::naming;
use crate::network::NetworkId;
use crate::network_policy::{AuthService, NetworkPolicy, PolicyBody, SignedRule};
use crate::policy::MAX_CREDENTIAL;
use crate::{hex, keyfile};

pub const ALPN: &[u8] = b"starmole/enroll/1";

const TOKEN_PREFIX: &str = "starmole1:";
/// Limit for a whole request, dial included.
const TIMEOUT: Duration = Duration::from_secs(15);

/// Longest [`InviteSpec::prefix`], leaving room in a 32-character name for a dash and a short
/// node id.
const MAX_PREFIX: usize = 21;

/// The token `starmole invite` prints and `starmole join` takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub network: NetworkId,
    /// Where to redeem it.
    pub issuer: EndpointAddr,
    pub secret: [u8; 32],
    /// Unix seconds.
    pub expires: u64,
}

impl Invite {
    pub fn to_text(&self) -> String {
        let bytes = postcard::to_stdvec(self).expect("invites always serialize");
        format!("{TOKEN_PREFIX}{}", hex::encode(&bytes))
    }

    pub fn from_text(text: &str) -> Result<Self> {
        let bytes = text
            .trim()
            .strip_prefix(TOKEN_PREFIX)
            .and_then(hex::decode)
            .context("not an invite: expected starmole1: and hex")?;
        postcard::from_bytes(&bytes).context("not an invite")
    }
}

/// What an invite grants, and for how long it can be redeemed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteSpec {
    pub member: Member,
    /// Lifetime of the certificates issued for it, renewals included, in seconds.
    pub cert_ttl: u64,
    /// How long the invite can be redeemed, in seconds.
    pub token_ttl: u64,
    /// Take the name over from the node that has it.
    pub replace: bool,
    /// How many machines may join with it, each under a name of its own.
    pub uses: u32,
    /// For an invite that leaves the name open: name machines `<prefix>-<short node id>`
    /// instead of after their host names.
    pub prefix: Option<String>,
    /// Seconds after a machine joins that its certificate stops being renewed. No
    /// certificate for it lasts past then, so a machine nobody invites again drops off.
    pub renew_for: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    pub name: String,
    pub node: EndpointId,
}

#[derive(Debug, Serialize, Deserialize)]
enum Request {
    Join {
        network: NetworkId,
        secret: [u8; 32],
        /// What the joining machine would be called, for an invite that leaves it the name.
        name: Option<String>,
    },
    Renew {
        network: NetworkId,
        chain: Box<Chain>,
    },
}

/// [`Request`] as builds before `name` sent it.
#[derive(Debug, Deserialize)]
enum OlderRequest {
    Join {
        network: NetworkId,
        secret: [u8; 32],
    },
    Renew {
        network: NetworkId,
        chain: Box<Chain>,
    },
}

impl From<OlderRequest> for Request {
    fn from(older: OlderRequest) -> Self {
        match older {
            OlderRequest::Join { network, secret } => Self::Join {
                network,
                secret,
                name: None,
            },
            OlderRequest::Renew { network, chain } => Self::Renew { network, chain },
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
enum Reply {
    Enrolled(Box<Chain>),
    Refused(String),
}

/// Reads `data` as each message here.
#[cfg(fuzzing)]
pub(crate) fn fuzz_messages(data: &[u8]) {
    use crate::fuzzing::message;

    match data.split_first() {
        Some((0, bytes)) => drop(message::<Reply>(bytes)),
        Some((1, bytes)) => {
            if let Ok(older) = postcard::from_bytes::<OlderRequest>(bytes) {
                let _ = format!("{:?}", Request::from(older));
            }
        }
        Some((_, bytes)) => drop(message::<Request>(bytes)),
        None => {}
    }
}

/// When `chain` is due for renewal: two thirds into the time it counts.
pub fn renew_at(chain: &Chain) -> u64 {
    let start = chain.member.body.not_before;
    let counts = chain.ends().saturating_sub(start);
    // Rounded up: with a second left it would be due right away, over and over.
    start + (counts - counts / 3)
}

fn lifetime(chain: &Chain) -> u64 {
    let body = &chain.member.body;
    body.not_after.saturating_sub(body.not_before)
}

/// Redeems `invite` with the issuer, as this endpoint.
pub async fn join(endpoint: &Endpoint, invite: &Invite) -> Result<Chain> {
    let now = cert::now();
    if invite.expires < now {
        bail!(
            "the invite expired {} ago by this machine's clock; if the clock is wrong, set it \
             right and join again",
            cert::human(now - invite.expires)
        );
    }
    let request = Request::Join {
        network: invite.network,
        secret: invite.secret,
        name: naming::this_host(),
    };
    call(endpoint, invite.issuer.clone(), invite.network, &request).await
}

/// Asks `issuer` for a fresh certificate in place of `chain`, which must still be valid.
pub async fn renew(
    endpoint: &Endpoint,
    issuer: EndpointId,
    network: NetworkId,
    chain: Chain,
) -> Result<Chain> {
    let request = Request::Renew {
        network,
        chain: Box::new(chain),
    };
    call(endpoint, issuer.into(), network, &request).await
}

async fn call(
    endpoint: &Endpoint,
    issuer: EndpointAddr,
    network: NetworkId,
    request: &Request,
) -> Result<Chain> {
    let exchange = async {
        let conn = endpoint::ask(endpoint, issuer, ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        write_frame(&mut send, request).await?;
        send.finish()?;
        let reply: Reply = read_frame(&mut recv)
            .await?
            .context("issuer closed without replying")?;
        conn.close(0u32.into(), b"done");
        anyhow::Ok(reply)
    };
    let reply = tokio::time::timeout(TIMEOUT, exchange)
        .await
        .map_err(|_| anyhow!("timed out talking to the issuer"))??;
    let chain = match reply {
        Reply::Enrolled(chain) => *chain,
        Reply::Refused(why) => bail!("the issuer refused: {why}"),
    };
    chain
        .verify(
            &network,
            &endpoint.id(),
            cert::now(),
            &Revocations::new(network),
        )
        .context("the issuer sent a certificate that doesn't verify")?;
    Ok(chain)
}

/// How long a machine that renews over and over gets the same certificate, or a quarter of its
/// lifetime if that's shorter.
const AGAIN_AFTER: u64 = 60;

/// Starts an issuer state file with [`State::many`] in it. Read as the start of an older
/// file, it's a count of billions of invites, so no older file starts this way.
const STATE_V2: [u8; 5] = [0xff, 0xff, 0xff, 0xff, 2];

/// Starts one with [`State::renew_for`] and [`State::deadlines`] in it too.
const STATE_V3: [u8; 5] = [0xff, 0xff, 0xff, 0xff, 3];

/// The state as it's saved, in the oldest form that holds it, so going back to an older
/// build keeps working as long as nothing it doesn't know about is in it.
fn encode_state(state: &State) -> Vec<u8> {
    if !state.renew_for.is_empty() || !state.deadlines.is_empty() {
        let all = (state, &state.many, &state.renew_for, &state.deadlines);
        return marked(STATE_V3, &all);
    }
    if !state.many.is_empty() {
        return marked(STATE_V2, &(state, &state.many));
    }
    postcard::to_stdvec(state).expect("issuer state always serializes")
}

fn marked(marker: [u8; 5], value: &impl Serialize) -> Vec<u8> {
    postcard::to_extend(value, marker.to_vec()).expect("issuer state always serializes")
}

fn decode_state(bytes: &[u8]) -> Result<State> {
    if let Some(rest) = bytes.strip_prefix(&STATE_V3) {
        let (mut state, many, renew_for, deadlines): (State, _, _, _) = postcard::from_bytes(rest)?;
        (state.many, state.renew_for, state.deadlines) = (many, renew_for, deadlines);
        return Ok(state);
    }
    if let Some(rest) = bytes.strip_prefix(&STATE_V2) {
        let (mut state, many): (State, _) = postcard::from_bytes(rest)?;
        state.many = many;
        return Ok(state);
    }
    Ok(postcard::from_bytes(bytes)?)
}

fn load_state(path: &Path) -> Result<State> {
    match std::fs::read(path) {
        Ok(bytes) => decode_state(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(e.into()),
    }
    .with_context(|| format!("reading {}", path.display()))
}

/// Puts `node`'s key on the list until `until`, or keeps the entry it has when that lasts
/// longer.
fn revoke_key(entries: &mut Vec<(Revoked, u64)>, node: EndpointId, until: u64) {
    let key = Revoked::Key(node);
    let until = entries
        .iter()
        .filter(|(revoked, _)| *revoked == key)
        .fold(until, |longest, (_, ends)| longest.max(*ends));
    entries.retain(|(revoked, _)| *revoked != key);
    entries.push((key, until));
}

fn verify_issuer(cert: &Cert, key: &SecretKey, network: &NetworkId, now: u64) -> Result<()> {
    cert.verify_issuer(network, &key.public(), now)
        .context("the issuer certificate isn't valid for this node")?;
    Ok(())
}

/// The revocation list last signed with the network key on this machine, whose state is in
/// the file at `path`.
pub fn last_signed(path: &Path) -> Option<RevocationList> {
    load_state(path).ok()?.revocations
}

/// The keys `ours` revokes and `newer` doesn't. Either somebody unrevoked them where `newer`
/// was signed, or that machine hadn't heard of `ours` and the revocation is lost.
pub fn let_back_in(ours: &RevocationList, newer: &RevocationList) -> Vec<EndpointId> {
    if ours.body.serial >= newer.body.serial {
        return Vec::new();
    }
    let still: HashSet<EndpointId> = newer.keys().collect();
    ours.keys().filter(|key| !still.contains(key)).collect()
}

/// What to tell whoever holds the network key about one of those.
pub fn let_back_in_warning(key: EndpointId) -> String {
    format!(
        "{} was revoked here, but a newer revocation list signed on another machine lets it \
         in. Unless somebody took it back there, run: starmole revoke {key}",
        key.fmt_short()
    )
}

/// Signs certificates for invites and renewals as an issuer the network key delegated to, as
/// daemons do, or with the network key itself, as the CLI does to sign revocation lists and
/// the network policy. Its state (open invites, the name each
/// node holds, the revocation list and the policy) is kept in a file.
#[derive(Debug)]
pub struct Issuer {
    /// Signs certificates: the network key, or this node's key when delegated.
    key: SecretKey,
    /// The network key's cert for `key`, when delegated. A new one can take its place.
    issuer_cert: Option<RwLock<Cert>>,
    network: NetworkId,
    path: PathBuf,
    state: Mutex<State>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    /// By BLAKE3 hash of the secret.
    invites: HashMap<[u8; 32], Pending>,
    /// By name.
    issued: BTreeMap<String, Issued>,
    /// The newest list this issuer signed.
    revocations: Option<RevocationList>,
    /// The newest network policy this issuer signed.
    policy: Option<NetworkPolicy>,
    /// What invites for more than one machine, or with a [`InviteSpec::prefix`], have beyond
    /// their [`Pending`], by the same hash. Saved after the rest, behind [`STATE_V2`], so builds
    /// from before these still read a file that has none.
    #[serde(skip)]
    many: HashMap<[u8; 32], Many>,
    /// [`InviteSpec::renew_for`] of open invites that have one, by the same hash. Saved behind
    /// [`STATE_V3`], like `deadlines`.
    #[serde(skip)]
    renew_for: HashMap<[u8; 32], u64>,
    /// When renewing ends, for the nodes on record that joined with such an invite.
    #[serde(skip)]
    deadlines: HashMap<EndpointId, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Many {
    /// Joins left.
    uses: u32,
    prefix: Option<String>,
}

/// An [`Issuer`]'s records at some point.
#[derive(Debug)]
pub struct Snapshot(State);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    member: Member,
    cert_ttl: u64,
    expires: u64,
    replace: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Issued {
    node: EndpointId,
    member: Member,
    cert_ttl: u64,
    /// Expiry of the last cert issued for it.
    not_after: u64,
}

impl State {
    /// The revocation entry for `node`'s issuer certificate as an auth service, if it is one.
    fn auth_revocation(&self, node: EndpointId) -> Option<(Revoked, u64)> {
        self.policy
            .iter()
            .flat_map(|p| &p.body().auth)
            .find(|s| s.node == node)
            .map(|s| (Revoked::Cert(s.cert.id()), s.cert.body.not_after))
    }

    fn prune(&mut self, now: u64) {
        self.invites.retain(|_, pending| pending.expires >= now);
        let invites = &self.invites;
        self.many.retain(|hash, _| invites.contains_key(hash));
        self.renew_for.retain(|hash, _| invites.contains_key(hash));
        let issued = &self.issued;
        self.deadlines
            .retain(|node, _| issued.values().any(|issued| issued.node == *node));
    }

    /// `cert_ttl`, cut short at `node`'s renewal deadline, if it has one. Fails once that
    /// has passed.
    fn lifetime(&self, node: EndpointId, cert_ttl: u64, now: u64) -> Result<u64> {
        match self.deadlines.get(&node) {
            None => Ok(cert_ttl),
            Some(&deadline) if deadline > now => Ok(cert_ttl.min(deadline - now)),
            Some(_) => bail!(
                "the invite this machine joined with only let it renew for a while, and that's \
                 over; it needs a new invite"
            ),
        }
    }

    /// Records `member`'s name as `node`'s, its only name.
    fn assign(&mut self, node: EndpointId, member: Member, cert_ttl: u64, not_after: u64) {
        self.issued.retain(|_, issued| issued.node != node);
        let issued = Issued {
            node,
            member,
            cert_ttl,
            not_after,
        };
        self.issued.insert(issued.member.name.clone(), issued);
    }

    /// The record for `name_or_node`, a name or a node id.
    fn find(&mut self, name_or_node: &str) -> Option<(&String, &mut Issued)> {
        self.issued
            .iter_mut()
            .find(|(name, issued)| *name == name_or_node || issued.node.to_string() == name_or_node)
    }

    /// The name `node` has on record.
    fn name_of(&self, node: EndpointId) -> Option<&str> {
        self.issued
            .iter()
            .find(|(_, issued)| issued.node == node)
            .map(|(name, _)| name.as_str())
    }

    /// Fails when a machine not called `name`, and that isn't `node`, has `member`'s IPv4
    /// address: nobody routes an address two machines claim. `members` are the valid
    /// certificates known here. They count before this issuer's own records, since another
    /// issuer may have certified the machine again.
    fn check_address(
        &self,
        member: &Member,
        node: Option<EndpointId>,
        members: &[(EndpointId, Identity)],
        now: u64,
    ) -> Result<()> {
        let Some(ipv4) = member.ipv4 else {
            return Ok(());
        };
        let known = members
            .iter()
            .map(|(holder, identity)| (*holder, identity.name.as_str(), identity.ipv4));
        let on_record = self
            .issued
            .iter()
            .filter(|(_, issued)| issued.not_after >= now)
            .filter(|(_, issued)| members.iter().all(|(holder, _)| *holder != issued.node))
            .map(|(name, issued)| (issued.node, name.as_str(), issued.member.ipv4));
        let holder = known.chain(on_record).find(|(holder, name, theirs)| {
            *theirs == Some(ipv4) && Some(*holder) != node && *name != member.name
        });
        if let Some((_, name, _)) = holder {
            bail!("{name} has {ipv4} already; pick another address, or revoke {name} if it's gone");
        }
        Ok(())
    }

    /// The current list, for checking certs against.
    fn revoked(&self, network: NetworkId) -> Revocations {
        let mut revocations = Revocations::new(network);
        if let Some(list) = &self.revocations {
            revocations
                .update(list.clone())
                .expect("the issuer signed its own list");
        }
        revocations
    }

    fn peers(&self) -> Vec<Peer> {
        self.issued
            .iter()
            .map(|(name, issued)| Peer {
                name: name.clone(),
                node: issued.node,
            })
            .collect()
    }
}

impl Issuer {
    /// The issuer for the network `key` names, with its state in the file at `path`.
    pub fn open(key: SecretKey, path: PathBuf) -> Result<Self> {
        Ok(Self {
            network: NetworkId::new(key.public()),
            key,
            issuer_cert: None,
            state: Mutex::new(load_state(&path)?),
            path,
        })
    }

    /// An issuer that signs with this node's `key`, within the limits of `cert`, which
    /// the network key issued for it. It can't revoke: revocation lists need the
    /// network key.
    pub fn delegated(key: SecretKey, cert: Cert, path: PathBuf, now: u64) -> Result<Self> {
        let network = cert.body.network;
        verify_issuer(&cert, &key, &network, now)?;
        Ok(Self {
            network,
            key,
            issuer_cert: Some(RwLock::new(cert)),
            state: Mutex::new(load_state(&path)?),
            path,
        })
    }

    /// Signs under `cert` from now on, when it's another one than before. Open invites and
    /// records stay. For an issuer the network key delegated to.
    pub fn set_cert(&self, cert: Cert, now: u64) -> Result<()> {
        let current = self
            .issuer_cert
            .as_ref()
            .context("this issuer signs with the network key itself")?;
        let mut current = current.write().expect("issuer lock poisoned");
        if *current != cert {
            verify_issuer(&cert, &self.key, &self.network, now)?;
            *current = cert;
            tracing::info!("using the new issuer certificate");
        }
        Ok(())
    }

    /// The network key's cert for this issuer, when delegated.
    fn cert(&self) -> Option<Cert> {
        let cert = self.issuer_cert.as_ref()?;
        Some(cert.read().expect("issuer lock poisoned").clone())
    }

    pub fn network(&self) -> NetworkId {
        self.network
    }

    /// Creates an invite for `spec`, to be redeemed at `addr` (this node). An empty name leaves
    /// it to the joining machine, which proposes its host name; see [`Issuer::redeem`].
    /// `members` are the machines known to hold valid certificates, whose IPv4 addresses
    /// aren't given out again.
    pub fn invite(
        &self,
        spec: InviteSpec,
        addr: EndpointAddr,
        members: &[(EndpointId, Identity)],
        now: u64,
    ) -> Result<Invite> {
        let name = &spec.member.name;
        if name.is_empty() && spec.replace {
            bail!("replacing a machine needs the name it has");
        }
        if spec.uses == 0 {
            bail!("an invite needs at least one use");
        }
        if spec.renew_for == Some(0) {
            bail!("--renew-until needs a time after joining, like 7d");
        }
        if spec.uses > 1 && !name.is_empty() {
            bail!("a name is for one machine; leave --name out to invite several");
        }
        if spec.uses > 1 && spec.member.ipv4.is_some() {
            bail!("an address is for one machine; leave --ipv4 out to invite several");
        }
        if let Some(prefix) = &spec.prefix {
            if !name.is_empty() {
                bail!("--prefix is for invites that leave the name open; leave --name out");
            }
            if naming::label(prefix).as_ref() != Some(prefix) || prefix.len() > MAX_PREFIX {
                bail!(
                    "{prefix:?} can't start a name: use at most {MAX_PREFIX} lowercase letters, \
                     digits and dashes"
                );
            }
        }
        // Fails like the real thing would, before anyone is handed a token. An open name
        // without a prefix is only known at redeem, where the real signing checks it.
        if self.issuer_cert.is_some() {
            let joining = SecretKey::generate().public();
            let mut member = spec.member.clone();
            if let Some(prefix) = &spec.prefix {
                member.name = format!("{prefix}-{}", joining.fmt_short());
            }
            if !member.name.is_empty() {
                self.sign(joining, &member, spec.cert_ttl, now)?;
            }
        }
        let mut state = self.lock();
        state.prune(now);
        if !name.is_empty() {
            if !spec.replace && state.issued.contains_key(name) {
                bail!(
                    "{name} is taken. To give that same machine a new certificate, leave --name \
                     out: it keeps its name. To give the name to another machine, pass --replace, \
                     which cuts off the one that has it"
                );
            }
            if state.invites.values().any(|p| p.member.name == *name) {
                bail!("an invite for {name} is already open");
            }
            // Without a name this waits for redeem: the machine that has the address may be
            // the one that joins.
            state.check_address(&spec.member, None, members, now)?;
        }
        let mut secret = [0; 32];
        getrandom::fill(&mut secret).map_err(|e| anyhow!("no randomness: {e}"))?;
        let expires = now.saturating_add(spec.token_ttl);
        let pending = Pending {
            member: spec.member,
            cert_ttl: spec.cert_ttl,
            expires,
            replace: spec.replace,
        };
        let hash = *blake3::hash(&secret).as_bytes();
        state.invites.insert(hash, pending);
        if spec.uses > 1 || spec.prefix.is_some() {
            let many = Many {
                uses: spec.uses,
                prefix: spec.prefix,
            };
            state.many.insert(hash, many);
        }
        if let Some(renew_for) = spec.renew_for {
            state.renew_for.insert(hash, renew_for);
        }
        self.save(&state)?;
        Ok(Invite {
            network: self.network,
            issuer: addr,
            secret,
            expires,
        })
    }

    /// Names and nodes of everyone this issuer has certified.
    pub fn peers(&self) -> Vec<Peer> {
        self.lock().peers()
    }

    /// When the last certificate this issuer gave `node` ends, if it has a record of it.
    pub fn cert_end(&self, node: EndpointId) -> Option<u64> {
        self.lock()
            .issued
            .values()
            .find(|issued| issued.node == node)
            .map(|issued| issued.not_after)
    }

    /// Signs the certificate an invite promised. An invite that left the name open keeps the
    /// one `node` has on record, or gives the one `proposed`, or the node's short id without
    /// one, with `-2`, `-3` and so on added when another machine has it or an open invite is
    /// for it. An address another of `members` has is refused, and the invite stays open for
    /// the machine it was meant for.
    fn redeem(
        &self,
        node: EndpointId,
        secret: &[u8; 32],
        proposed: Option<&str>,
        members: &[(EndpointId, Identity)],
        now: u64,
    ) -> Result<Chain> {
        let mut state = self.lock();
        state.prune(now);
        let hash = *blake3::hash(secret).as_bytes();
        let pending = state
            .invites
            .get(&hash)
            .context("unknown, used or expired invite")?;
        state.check_address(&pending.member, Some(node), members, now)?;
        let (mut pending, many, renew_for) = match state.many.get_mut(&hash) {
            Some(many) if many.uses > 1 => {
                many.uses -= 1;
                let many = many.clone();
                (
                    state.invites[&hash].clone(),
                    Some(many),
                    state.renew_for.get(&hash).copied(),
                )
            }
            _ => (
                state.invites.remove(&hash).expect("found above"),
                state.many.remove(&hash),
                state.renew_for.remove(&hash),
            ),
        };
        if pending.member.name.is_empty() {
            pending.member.name = match state.name_of(node) {
                Some(name) => name.to_owned(),
                None => {
                    let short = node.fmt_short().to_string();
                    // An invite for several machines is in the hands of more than one, so
                    // nobody gets to pick a name with it.
                    let base = match many {
                        Some(Many {
                            prefix: Some(prefix),
                            ..
                        }) => format!("{prefix}-{short}"),
                        Some(Many { prefix: None, .. }) => short,
                        None => proposed.and_then(naming::label).unwrap_or(short),
                    };
                    naming::unused(&base, |name| {
                        state.issued.contains_key(name)
                            || state.invites.values().any(|p| p.member.name == name)
                    })
                }
            };
        }
        let name = &pending.member.name;
        if let Some(holder) = state.issued.get(name)
            && holder.node != node
            && !pending.replace
        {
            bail!("{name} was taken meanwhile");
        }
        if let Some(holder) = state.issued.get(name).filter(|holder| holder.node != node) {
            let old = holder.node;
            if self.issuer_cert.is_some() {
                tracing::warn!(
                    "{name} moved to {}; the old node's certificate stays valid until it \
                     expires unless revoked with the network key",
                    node.fmt_short()
                );
            } else {
                let until = holder.not_after.min(cert::FOR_GOOD - 1);
                self.revise(&mut state, now, |entries| revoke_key(entries, old, until))?;
            }
        }
        self.revise(&mut state, now, |entries| {
            entries.retain(|(revoked, _)| *revoked != Revoked::Key(node));
        })?;
        let deadline = renew_for.map(|renew_for| now.saturating_add(renew_for));
        let ttl = deadline.map_or(pending.cert_ttl, |deadline| {
            pending.cert_ttl.min(deadline - now)
        });
        let chain = self.sign(node, &pending.member, ttl, now)?;
        match deadline {
            Some(deadline) => state.deadlines.insert(node, deadline),
            None => state.deadlines.remove(&node),
        };
        state.assign(
            node,
            pending.member,
            pending.cert_ttl,
            chain.member.body.not_after,
        );
        self.save(&state)?;
        Ok(chain)
    }

    /// Re-signs a node's certificate with the claims on record for its name. A valid
    /// certificate the network key signed by hand, for a name with no record, creates the
    /// record, within this issuer's limits, so machines keep working when signing moves off
    /// the network key.
    ///
    /// Nothing else is renewed. The short certificates an auth service hands out after a
    /// sign-in would otherwise last forever, also when the auth service is this node and
    /// signed them with the same key. `network_list` is the newest revocation list this
    /// node has: a delegated issuer signs none of its own.
    pub fn renew(
        &self,
        node: EndpointId,
        chain: &Chain,
        network_list: Option<RevocationList>,
        now: u64,
    ) -> Result<Chain> {
        let signer = chain.member.body.issuer;
        if signer != self.key.public() && signer != *self.network.public_key() {
            bail!("this issuer only renews certificates it or the network key signed");
        }
        let mut state = self.lock();
        let mut revocations = state.revoked(self.network);
        if let Some(list) = network_list {
            revocations.update(list)?;
        }
        let member = chain
            .verify(&self.network, &node, now, &revocations)?
            .clone();
        let (member, cert_ttl) = match state.issued.get(&member.name) {
            Some(issued) if issued.node == node => (issued.member.clone(), issued.cert_ttl),
            Some(_) => bail!("{} belongs to another node now", member.name),
            None if signer == *self.network.public_key() => (member, lifetime(chain)),
            // This node's key signed it, but not as this issuer: the node is an auth service
            // too, and this came from a sign-in there, which has to be done again.
            None => bail!(
                "{} isn't on record with this issuer; sign in again, or ask for a new invite",
                member.name
            ),
        };
        let ttl = state.lifetime(node, cert_ttl, now)?;
        let renewed = self.sign(node, &member, ttl, now)?;
        state.assign(node, member, cert_ttl, renewed.member.body.not_after);
        self.save(&state)?;
        Ok(renewed)
    }

    /// Gives the node on record as `name_or_node` new tags. Its record changes, so renewals
    /// keep them, and it gets a certificate with them right away, lasting as long as the
    /// ones it had.
    pub fn retag(&self, name_or_node: &str, tags: Vec<String>, now: u64) -> Result<Chain> {
        let mut state = self.lock();
        let (_, issued) = state.find(name_or_node).with_context(|| {
            format!("{name_or_node} isn't on record here; the issuer that invited it can retag it")
        })?;
        let member = Member {
            tags,
            ..issued.member.clone()
        };
        let (node, cert_ttl) = (issued.node, issued.cert_ttl);
        let ttl = state.lifetime(node, cert_ttl, now)?;
        let chain = self.sign(node, &member, ttl, now)?;
        let (_, issued) = state.find(name_or_node).expect("found above");
        issued.member = member;
        issued.not_after = chain.member.body.not_after;
        self.save(&state)?;
        Ok(chain)
    }

    /// Takes `name_or_node` off the record and revokes its key, so its certificates stop
    /// working everywhere once the new list spreads. Returns the node.
    pub fn revoke(&self, name_or_node: &str, now: u64) -> Result<EndpointId> {
        self.revoke_until(name_or_node, cert::FOR_GOOD, now)
    }

    /// Revokes like [`Issuer::revoke`], until `until` (unix seconds) only, for a key whose
    /// certificates all end by then, as when its name went to another machine. The entry
    /// drops off the list after that, and until then a `[[peer]]` entry still lets the key in,
    /// unlike with [`cert::FOR_GOOD`]. A longer revocation of the same key stays as it is.
    pub fn revoke_until(&self, name_or_node: &str, until: u64, now: u64) -> Result<EndpointId> {
        if self.issuer_cert.is_some() {
            bail!(
                "revoking needs the network key: run `starmole revoke` on the node that holds it"
            );
        }
        let mut state = self.lock();
        let name = state.find(name_or_node).map(|(name, _)| name.clone());
        // A node another issuer certified isn't on record here.
        let node = match name {
            Some(name) => state.issued.remove(&name).expect("found above").node,
            None => name_or_node.parse().map_err(|_| {
                anyhow!("{name_or_node:?} is neither a name on record nor a node id")
            })?,
        };
        self.revise(&mut state, now, |entries| revoke_key(entries, node, until))?;
        self.save(&state)?;
        Ok(node)
    }

    /// Takes `node`'s key off the revocation list, so it can be certified again. What it
    /// held before counts again too, if it hasn't expired. Needs the network key.
    pub fn unrevoke(&self, node: EndpointId, now: u64) -> Result<()> {
        if self.issuer_cert.is_some() {
            bail!("this needs the network key: run it on the node that holds it");
        }
        let mut state = self.lock();
        let revoked = state.revocations.as_ref().is_some_and(|list| {
            list.body
                .entries
                .iter()
                .any(|(revoked, _)| *revoked == Revoked::Key(node))
        });
        if !revoked {
            bail!("{node} isn't revoked");
        }
        self.revise(&mut state, now, |entries| {
            entries.retain(|(revoked, _)| *revoked != Revoked::Key(node));
        })?;
        self.save(&state)
    }

    /// Makes `node` an auth service for proofs of `kinds`, signing it an issuer certificate
    /// with `limits` for `ttl` seconds. Replaces what `node` had and revokes its previous
    /// issuer certificate, so the old limits stop counting. Needs the network key.
    pub fn add_auth(
        &self,
        node: EndpointId,
        kinds: Vec<String>,
        limits: IssuerLimits,
        ttl: u64,
        now: u64,
    ) -> Result<NetworkPolicy> {
        self.need_network_key("adding an auth service")?;
        if kinds.is_empty() {
            bail!("an auth service needs at least one kind of proof");
        }
        let body = CertBody::new(
            self.network,
            self.key.public(),
            node,
            now,
            ttl,
            Claims::Issuer(limits),
        );
        let cert = Cert::sign(body, &self.key)?;
        let mut state = self.lock();
        if let Some(previous) = state.auth_revocation(node) {
            self.revise(&mut state, now, |entries| entries.push(previous))?;
        }
        let policy = self.revise_policy(&mut state, now, |body| {
            body.auth.retain(|service| service.node != node);
            body.auth.push(AuthService { node, kinds, cert });
        })?;
        self.save(&state)?;
        Ok(policy)
    }

    /// Stops `node` being an auth service and revokes its issuer certificate, so what it
    /// signed stops working too.
    pub fn remove_auth(&self, node: EndpointId, now: u64) -> Result<NetworkPolicy> {
        self.need_network_key("removing an auth service")?;
        let mut state = self.lock();
        let last_needed = state.policy.as_ref().is_some_and(|p| {
            p.body().require_sign_in.is_some() && p.body().auth.iter().all(|s| s.node == node)
        });
        if last_needed {
            bail!(
                "sign-in is required and this is the last auth service: add another, or stop \
                 requiring sign-in with `starmole net auth require --off`"
            );
        }
        let revoked = state
            .auth_revocation(node)
            .with_context(|| format!("{} isn't an auth service", node.fmt_short()))?;
        self.revise(&mut state, now, |entries| entries.push(revoked))?;
        let policy = self.revise_policy(&mut state, now, |body| {
            body.auth.retain(|service| service.node != node)
        })?;
        self.save(&state)?;
        Ok(policy)
    }

    /// Requires people to sign in at an auth service from `from` (unix time), or stops
    /// requiring it with `None`. Needs the network key.
    pub fn require_sign_in(&self, from: Option<u64>, now: u64) -> Result<NetworkPolicy> {
        self.need_network_key("requiring sign-in")?;
        let mut state = self.lock();
        let has_auth = state
            .policy
            .as_ref()
            .is_some_and(|p| !p.body().auth.is_empty());
        if from.is_some() && !has_auth {
            bail!("add an auth service first: `starmole net auth add`");
        }
        let policy = self.revise_policy(&mut state, now, |body| body.require_sign_in = from)?;
        self.save(&state)?;
        Ok(policy)
    }

    /// Adds `rule` at the end of the signed rules. Needs the network key.
    pub fn add_rule(&self, rule: SignedRule, now: u64) -> Result<NetworkPolicy> {
        self.need_network_key("signing rules")?;
        rule.parse()?;
        if rule.ended(now) {
            bail!("that rule would have ended already");
        }
        let mut state = self.lock();
        let policy = self.revise_policy(&mut state, now, |body| body.rules.push(rule))?;
        self.save(&state)?;
        Ok(policy)
    }

    /// Removes the `number`th signed rule, counting from 1. Needs the network key.
    pub fn remove_rule(&self, number: usize, now: u64) -> Result<NetworkPolicy> {
        self.need_network_key("signing rules")?;
        let mut state = self.lock();
        let count = state.policy.as_ref().map_or(0, |p| p.body().rules.len());
        if number == 0 || number > count {
            bail!("there's no signed rule {number}; `starmole net rules list` shows them");
        }
        let policy = self.revise_policy(&mut state, now, |body| {
            body.rules.remove(number - 1);
        })?;
        self.save(&state)?;
        Ok(policy)
    }

    /// The newest network policy this issuer signed.
    pub fn policy(&self) -> Option<NetworkPolicy> {
        self.lock().policy.clone()
    }

    fn need_network_key(&self, what: &str) -> Result<()> {
        if self.issuer_cert.is_some() {
            bail!("{what} needs the network key: run it on the node that holds it");
        }
        Ok(())
    }

    /// Signs the next version of the network policy, as `edit` leaves it, less the rules
    /// that have ended.
    fn revise_policy(
        &self,
        state: &mut State,
        now: u64,
        edit: impl FnOnce(&mut PolicyBody),
    ) -> Result<NetworkPolicy> {
        if let Some(held) = state.policy.as_ref().filter(|held| !held.understood()) {
            bail!(
                "the network policy (version {}) needs a newer starmole; upgrade this machine \
                 to change it",
                held.body().version
            );
        }
        let mut body = state.policy.as_ref().map_or_else(
            || PolicyBody {
                network: self.network,
                version: 0,
                needs_format: 1,
                auth: Vec::new(),
                require_sign_in: None,
                rules: Vec::new(),
            },
            |policy| policy.body().clone(),
        );
        edit(&mut body);
        body.rules.retain(|rule| !rule.ended(now));
        body.needs_format = body.required_format();
        // The clock as a floor, so a policy signed after losing the issuer state still
        // replaces the last one members saw.
        body.version = (body.version + 1).max(now);
        let policy = NetworkPolicy::sign(body, &self.key)?;
        state.policy = Some(policy.clone());
        Ok(policy)
    }

    /// Drops the records of machines whose keys `list` revokes, so their names can be given
    /// out again.
    pub fn forget_revoked(&self, list: &RevocationList) -> Result<()> {
        let revoked: HashSet<EndpointId> = list.keys().collect();
        let mut state = self.lock();
        let before = state.issued.len();
        state
            .issued
            .retain(|_, issued| !revoked.contains(&issued.node));
        if state.issued.len() != before {
            self.save(&state)?;
        }
        Ok(())
    }

    /// The newest revocation list this issuer signed.
    pub fn revocations(&self) -> Option<RevocationList> {
        self.lock().revocations.clone()
    }

    /// Takes a revocation list or policy the network key signed that is newer than this
    /// issuer's own, so the next one it signs builds on it instead of starting over. That
    /// matters when the issuer state was lost, or the key moved to another machine. Two lists
    /// signed at the same time on two machines, neither of which builds on the other, are
    /// joined.
    pub fn catch_up(
        &self,
        list: Option<RevocationList>,
        policy: Option<NetworkPolicy>,
    ) -> Result<()> {
        if self.issuer_cert.is_some() {
            return Ok(());
        }
        let mut state = self.lock();
        let mut changed = false;
        if let Some(list) = list {
            let ours = state.revocations.clone();
            let mut held = state.revoked(self.network);
            if held.update(list.clone())? {
                state.revocations = Some(list.clone());
                changed = true;
            }
            if let Some(ours) = ours.filter(|ours| *ours != list) {
                if ours.body.serial == list.body.serial {
                    self.revise(&mut state, cert::now(), |entries| {
                        for entry in ours.body.entries.into_iter().chain(list.body.entries) {
                            if !entries.contains(&entry) {
                                entries.push(entry);
                            }
                        }
                    })?;
                    changed = true;
                } else {
                    for key in let_back_in(&ours, &list) {
                        tracing::warn!("{}", let_back_in_warning(key));
                    }
                }
            }
        }
        if let Some(policy) = policy
            && policy.replaces(&self.network, state.policy.as_ref())?
        {
            state.policy = Some(policy);
            changed = true;
        }
        if changed {
            self.save(&state)?;
        }
        Ok(())
    }

    /// What this issuer has on record now, for [`Self::restore`].
    pub fn snapshot(&self) -> Snapshot {
        Snapshot(self.lock().clone())
    }

    /// Goes back to `snapshot`, when nobody took what was signed since. Left in place, it would
    /// count as newer than what the others hold, and the next one signed would undo theirs.
    pub fn restore(&self, snapshot: Snapshot) -> Result<()> {
        let mut state = self.lock();
        self.save(&snapshot.0)?;
        *state = snapshot.0;
        Ok(())
    }

    /// Signs a new revocation list with the entries `edit` leaves, if they changed.
    /// Entries for certs that have expired anyway are dropped. A delegated issuer leaves
    /// the list alone: only the network key signs one.
    fn revise(
        &self,
        state: &mut State,
        now: u64,
        edit: impl FnOnce(&mut Vec<(Revoked, u64)>),
    ) -> Result<()> {
        if self.issuer_cert.is_some() {
            return Ok(());
        }
        let (serial, old) = state.revocations.as_ref().map_or((0, Vec::new()), |list| {
            (list.body.serial, list.body.entries.clone())
        });
        let mut entries = old.clone();
        edit(&mut entries);
        entries.retain(|(_, until)| until.saturating_add(MAX_SKEW) >= now);
        if entries == old {
            return Ok(());
        }
        // The clock is a floor, so a list signed after the issuer state was lost still
        // replaces the one members hold.
        let body = RevocationBody {
            network: self.network,
            serial: (serial + 1).max(now),
            entries,
        };
        state.revocations = Some(RevocationList::sign(body, &self.key)?);
        Ok(())
    }

    /// Signs a member cert for `node`. A delegated issuer caps the lifetime at its limit and
    /// at what its own certificate has left, and refuses claims beyond its other limits.
    fn sign(&self, node: EndpointId, member: &Member, ttl: u64, now: u64) -> Result<Chain> {
        let issuer = self.cert();
        let ttl = match issuer.as_ref().map(|cert| &cert.body) {
            Some(CertBody {
                claims: Claims::Issuer(limits),
                not_after,
                ..
            }) => {
                if *not_after <= now {
                    bail!(
                        "the issuer's own certificate has run out; whoever holds the network key \
                         can sign it a new one with `starmole net sign-issuer`"
                    );
                }
                ttl.min(limits.max_ttl).min(not_after - now)
            }
            _ => ttl,
        };
        let body = CertBody::new(
            self.network,
            self.key.public(),
            node,
            now,
            ttl,
            Claims::Member(member.clone()),
        );
        let chain = Chain {
            member: Cert::sign(body, &self.key)?,
            issuer,
        };
        if chain.issuer.is_some() {
            chain
                .verify(&self.network, &node, now, &Revocations::new(self.network))
                .context("not within this issuer's limits")?;
        }
        let size = Credential::Chain(chain.clone()).size();
        if size > MAX_CREDENTIAL {
            return Err(CertError::TooLarge(size).into());
        }
        Ok(chain)
    }

    fn save(&self, state: &State) -> Result<()> {
        keyfile::write_private(&self.path, &encode_state(state))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("issuer lock poisoned")
    }

    /// `members` are the machines this node knows to hold valid certificates, so names and
    /// addresses stay unique across issuers too.
    fn answer(
        &self,
        node: EndpointId,
        request: Request,
        network_list: Option<RevocationList>,
        members: &[(EndpointId, Identity)],
    ) -> Result<Chain> {
        let now = cert::now();
        let held = |name: &str| {
            members
                .iter()
                .any(|(holder, identity)| *holder != node && identity.name == name)
        };
        match request {
            Request::Join { network, .. } | Request::Renew { network, .. }
                if network != self.network =>
            {
                bail!("this issuer is for another network")
            }
            Request::Join { secret, name, .. } => {
                let name = name
                    .as_deref()
                    .and_then(naming::label)
                    .map(|name| naming::unused(&name, held));
                self.redeem(node, &secret, name.as_deref(), members, now)
            }
            Request::Renew { chain, .. } => self.renew(node, &chain, network_list, now),
        }
    }
}

/// Serves `starmole/enroll/1` for this node's issuer, while it has one, and hands what the
/// network key signed to this node's membership so it spreads.
#[derive(Debug, Clone)]
pub struct Service {
    issuer: Arc<RwLock<Option<Arc<Issuer>>>>,
    membership: Membership,
}

impl Service {
    pub fn new(membership: Membership) -> Self {
        Self {
            issuer: Arc::default(),
            membership,
        }
    }

    pub fn set(&self, issuer: Option<Issuer>) {
        let issuer = issuer.map(Arc::new);
        *self.issuer.write().expect("issuer lock poisoned") = issuer.clone();
        if let Some(issuer) = issuer {
            self.publish(&issuer);
        }
    }

    pub fn get(&self) -> Option<Arc<Issuer>> {
        self.issuer.read().expect("issuer lock poisoned").clone()
    }

    /// Retags a node through the issuer. See [`Issuer::retag`].
    pub fn retag(&self, name_or_node: &str, tags: Vec<String>, now: u64) -> Result<Chain> {
        let issuer = self.get().context("this node isn't an issuer")?;
        issuer.retag(name_or_node, tags, now)
    }

    /// Takes a revocation list and policy the network key signed elsewhere, as `starmole
    /// revoke` and `starmole net` do, and spreads them. The issuer drops its records of
    /// machines the list revokes. `on` is the [`signed_digest`] of what they were signed on
    /// top of: when this node holds something else by now it fails, since taking them would
    /// undo that.
    ///
    /// [`signed_digest`]: crate::membership::signed_digest
    pub fn take_signed(
        &self,
        on: &[u8; 32],
        list: Option<RevocationList>,
        policy: Option<NetworkPolicy>,
    ) -> Result<()> {
        self.membership.take_signed(on, list.clone(), policy)?;
        if let Some(list) = list
            && let Some(issuer) = self.get()
        {
            issuer.forget_revoked(&list)?;
        }
        Ok(())
    }

    /// The certificate this issuer gave `node` moments ago. One that asks again gets the same,
    /// as every new one goes to all the members, onto the disk and into the log.
    fn renewed_just_now(&self, node: EndpointId, network: NetworkId) -> Option<Chain> {
        let issuer = self.get().filter(|issuer| issuer.network == network)?;
        let Credential::Chain(held) = self.membership.credential(&node)? else {
            return None;
        };
        let (body, now) = (&held.member.body, cert::now());
        let fresh = AGAIN_AFTER.min(held.ends().saturating_sub(body.not_before) / 4);
        (body.issuer == issuer.key.public() && now < body.not_before + fresh).then_some(held)
    }

    fn publish(&self, issuer: &Issuer) {
        if let Some(list) = issuer.revocations()
            && let Err(e) = self.membership.update_revocations(list)
        {
            tracing::warn!("revocation list not applied: {e:#}");
        }
        if let Some(policy) = issuer.policy()
            && let Err(e) = self.membership.update_policy(policy)
        {
            tracing::warn!("network policy not applied: {e:#}");
        }
    }

    async fn serve(&self, conn: &Connection) -> Result<()> {
        let node = conn.remote_id();
        let (mut send, mut recv) = conn.accept_bi().await?;
        let request: Request = read_frame_or::<_, _, OlderRequest>(&mut recv, STRANGER_FRAME)
            .await?
            .context("peer closed without a request")?;
        if let Request::Renew { network, .. } = &request
            && let Some(chain) = self.renewed_just_now(node, *network)
        {
            write_frame(&mut send, &Reply::Enrolled(Box::new(chain))).await?;
            send.finish()?;
            send.stopped().await?;
            return Ok(());
        }
        let result = match self.get() {
            Some(issuer) => {
                let members = self.membership.identities();
                let result = issuer.answer(node, request, self.membership.revocations(), &members);
                self.publish(&issuer);
                result
            }
            None => Err(anyhow!("this node isn't an issuer")),
        };
        let reply = match result {
            Ok(chain) => {
                tracing::info!(
                    target: crate::audit::TARGET,
                    event = "enroll.issued",
                    peer = %node,
                    name = chain.name(),
                    "issued certificate"
                );
                // It counts as a member from here on, not first when it shows itself.
                if let Err(e) = self.membership.spread(Credential::Chain(chain.clone())) {
                    tracing::debug!("not passing on a new certificate: {e:#}");
                }
                Reply::Enrolled(Box::new(chain))
            }
            Err(e) => {
                let reason = format!("{e:#}");
                tracing::info!(
                    target: crate::audit::TARGET,
                    event = "enroll.refused",
                    peer = %node,
                    reason = reason.as_str(),
                    "refused enrollment"
                );
                Reply::Refused(reason)
            }
        };
        write_frame(&mut send, &reply).await?;
        send.finish()?;
        send.stopped().await?;
        Ok(())
    }
}

impl ProtocolHandler for Service {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        // Anyone can connect here, so every wait for the peer counts.
        let served = tokio::time::timeout(TIMEOUT, self.serve(&conn))
            .await
            .unwrap_or_else(|_| Err(anyhow!("timed out")));
        if let Err(e) = served {
            tracing::debug!(node = %conn.remote_id().fmt_short(), "enrollment: {e:#}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use iroh::protocol::Router;
    use tempfile::TempDir;

    use super::*;
    use crate::testing::{bind, loopback_addr};

    const DAY: u64 = 86_400;
    const HOUR: u64 = 3_600;

    fn spec(name: &str) -> InviteSpec {
        InviteSpec {
            member: Member {
                name: name.into(),
                tags: vec!["server".into()],
                ..Member::default()
            },
            cert_ttl: 30 * DAY,
            token_ttl: 3_600,
            replace: false,
            uses: 1,
            prefix: None,
            renew_for: None,
        }
    }

    fn issuer(dir: &TempDir) -> Issuer {
        Issuer::open(SecretKey::generate(), dir.path().join("issuer")).unwrap()
    }

    /// An issuer the network key delegated to, allowed `server*` tags for up to a week.
    fn delegated(dir: &TempDir) -> Issuer {
        delegated_by(dir, &SecretKey::generate())
    }

    fn delegated_by(dir: &TempDir, root: &SecretKey) -> Issuer {
        delegated_naming(dir, root, "*")
    }

    /// Like [`delegated`], allowed only the names `names` matches.
    fn delegated_naming(dir: &TempDir, root: &SecretKey, names: &str) -> Issuer {
        let node = SecretKey::generate();
        let limits = IssuerLimits {
            max_ttl: 7 * DAY,
            names: vec![names.into()],
            tags: vec!["server*".into()],
            ..IssuerLimits::default()
        };
        let body = CertBody::new(
            NetworkId::new(root.public()),
            root.public(),
            node.public(),
            0,
            365 * DAY,
            Claims::Issuer(limits),
        );
        let cert = Cert::sign(body, root).unwrap();
        Issuer::delegated(node, cert, dir.path().join("issuer"), 0).unwrap()
    }

    fn node() -> EndpointId {
        SecretKey::generate().public()
    }

    fn addr() -> EndpointAddr {
        node().into()
    }

    fn peer(name: &str, node: EndpointId) -> Peer {
        Peer {
            name: name.into(),
            node,
        }
    }

    fn member(chain: &Chain) -> &Member {
        match &chain.member.body.claims {
            Claims::Member(member) => member,
            Claims::Issuer(_) => panic!("not a member cert"),
        }
    }

    #[test]
    fn invite_text_roundtrip() {
        let invite = Invite {
            network: NetworkId::new(node()),
            issuer: addr(),
            secret: [7; 32],
            expires: 42,
        };
        assert_eq!(Invite::from_text(&invite.to_text()).unwrap(), invite);
        assert!(Invite::from_text("starmole1:zz").is_err());
        assert!(Invite::from_text("starmolecert1:00").is_err());
    }

    #[test]
    fn an_invite_without_a_name_gives_the_joining_machine_the_one_it_proposes() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let vega = node();
        let invite = issuer.invite(spec(""), addr(), &[], 0).unwrap();
        let chain = issuer
            .redeem(vega, &invite.secret, Some("Vega"), &[], 0)
            .unwrap();
        assert_eq!(member(&chain).name, "vega");

        // Another machine proposing the same name gets the next free one.
        let invite = issuer.invite(spec(""), addr(), &[], 0).unwrap();
        let chain = issuer
            .redeem(node(), &invite.secret, Some("vega"), &[], 0)
            .unwrap();
        assert_eq!(member(&chain).name, "vega-2");

        // The machine that has the name keeps it when it joins again.
        let invite = issuer.invite(spec(""), addr(), &[], 0).unwrap();
        let chain = issuer
            .redeem(vega, &invite.secret, Some("vega"), &[], 0)
            .unwrap();
        assert_eq!(member(&chain).name, "vega");
    }

    #[test]
    fn an_invite_without_a_name_skips_names_taken_or_promised() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        issuer.invite(spec("mac"), addr(), &[], 0).unwrap();
        let open = issuer.invite(spec(""), addr(), &[], 0).unwrap();
        let chain = issuer
            .redeem(node(), &open.secret, Some("mac"), &[], 0)
            .unwrap();
        assert_eq!(member(&chain).name, "mac-2");
    }

    #[test]
    fn a_proposed_name_another_machine_holds_gets_a_number() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(spec(""), addr(), &[], cert::now()).unwrap();
        let join = Request::Join {
            network: issuer.network(),
            secret: invite.secret,
            name: Some("Home".into()),
        };
        let home = Identity::from(&spec("home").member);
        let chain = issuer
            .answer(node(), join, None, &[(node(), home)])
            .unwrap();
        assert_eq!(member(&chain).name, "home-2");
    }

    fn spec_at(name: &str, ipv4: [u8; 4]) -> InviteSpec {
        let mut spec = spec(name);
        spec.member.ipv4 = Some(ipv4.into());
        spec
    }

    #[test]
    fn a_machine_gets_a_new_address_and_keeps_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let vega = node();
        let invite = issuer
            .invite(spec_at("vega", [100, 64, 0, 2]), addr(), &[], 0)
            .unwrap();
        issuer.redeem(vega, &invite.secret, None, &[], 0).unwrap();

        let invite = issuer
            .invite(spec_at("", [100, 64, 0, 3]), addr(), &[], 0)
            .unwrap();
        // Its host name isn't what it's called in the network.
        let chain = issuer
            .redeem(vega, &invite.secret, Some("localhost"), &[], 0)
            .unwrap();
        assert_eq!(member(&chain).name, "vega");
        let renewed = issuer.renew(vega, &chain, None, 20 * DAY).unwrap();
        assert_eq!(member(&renewed).ipv4, Some([100, 64, 0, 3].into()));
        assert!(issuer.revocations().is_none());

        // The old address is free again.
        issuer
            .invite(spec_at("mac", [100, 64, 0, 2]), addr(), &[], 0)
            .unwrap();
    }

    #[test]
    fn an_address_another_machine_has_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let ip = [100, 64, 0, 2];
        let vega = node();
        let invite = issuer.invite(spec_at("vega", ip), addr(), &[], 0).unwrap();
        issuer.redeem(vega, &invite.secret, None, &[], 0).unwrap();
        let err = issuer
            .invite(spec_at("mac", ip), addr(), &[], 0)
            .unwrap_err();
        assert!(err.to_string().contains("vega has 100.64.0.2"), "{err}");

        // Nobody knows who joins with an open name, so it's refused then, and the invite
        // still works for the machine that has the address.
        let invite = issuer.invite(spec_at("", ip), addr(), &[], 0).unwrap();
        let err = issuer
            .redeem(node(), &invite.secret, Some("mac"), &[], 0)
            .unwrap_err();
        assert!(err.to_string().contains("vega has 100.64.0.2"), "{err}");
        issuer
            .redeem(vega, &invite.secret, Some("vega"), &[], 0)
            .unwrap();

        // Moving the name moves the address with it.
        let replace = InviteSpec {
            replace: true,
            ..spec_at("vega", ip)
        };
        let invite = issuer.invite(replace, addr(), &[], 0).unwrap();
        issuer.redeem(node(), &invite.secret, None, &[], 0).unwrap();

        // A certificate that ran out holds nothing.
        issuer
            .invite(spec_at("mac", ip), addr(), &[], 31 * DAY)
            .unwrap();
    }

    #[test]
    fn addresses_from_other_issuers_count_before_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let vega = node();
        let invite = issuer
            .invite(spec_at("vega", [100, 64, 0, 2]), addr(), &[], 0)
            .unwrap();
        issuer.redeem(vega, &invite.secret, None, &[], 0).unwrap();

        // Another issuer moved vega.
        let moved = Identity::from(&spec_at("vega", [100, 64, 0, 3]).member);
        let members = [(vega, moved)];
        let err = issuer
            .invite(spec_at("mac", [100, 64, 0, 3]), addr(), &members, 0)
            .unwrap_err();
        assert!(err.to_string().contains("vega has 100.64.0.3"), "{err}");
        issuer
            .invite(spec_at("mac", [100, 64, 0, 2]), addr(), &members, 0)
            .unwrap();
    }

    #[test]
    fn a_machine_that_proposes_no_name_is_named_by_its_id() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        let invite = issuer.invite(spec(""), addr(), &[], 0).unwrap();
        let chain = issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();
        assert_eq!(member(&chain).name, n.fmt_short().to_string());
        let invite = issuer.invite(spec(""), addr(), &[], 0).unwrap();
        let chain = issuer
            .redeem(node(), &invite.secret, Some("..."), &[], 0)
            .unwrap();
        assert_ne!(member(&chain).name, "");
    }

    #[test]
    fn replacing_needs_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let open = InviteSpec {
            replace: true,
            ..spec("")
        };
        assert!(issuer.invite(open, addr(), &[], 0).is_err());
    }

    #[test]
    fn a_join_from_before_names_were_proposed_still_reads() {
        #[derive(Serialize)]
        enum Before {
            Join {
                network: NetworkId,
                secret: [u8; 32],
            },
        }
        let network = NetworkId::new(node());
        let bytes = postcard::to_stdvec(&Before::Join {
            network,
            secret: [7; 32],
        })
        .unwrap();
        assert!(postcard::from_bytes::<Request>(&bytes).is_err());
        let older: OlderRequest = postcard::from_bytes(&bytes).unwrap();
        let Request::Join { secret, name, .. } = older.into() else {
            panic!("not a join")
        };
        assert_eq!((secret, name), ([7; 32], None));

        // And a build from before reads a newer join, ignoring the name at its end.
        let newer = postcard::to_stdvec(&Request::Join {
            network,
            secret: [7; 32],
            name: Some("vega".into()),
        })
        .unwrap();
        let OlderRequest::Join { secret, .. } = postcard::from_bytes(&newer).unwrap() else {
            panic!("not a join")
        };
        assert_eq!(secret, [7; 32]);
    }

    #[test]
    fn redeem_signs_the_invited_claims_once() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(spec("build-01"), addr(), &[], 1_000).unwrap();
        assert_eq!(invite.expires, 1_000 + 3_600);

        let n = node();
        let chain = issuer.redeem(n, &invite.secret, None, &[], 1_100).unwrap();
        let body = &chain.member.body;
        assert_eq!(body.subject, n);
        assert_eq!(body.not_after - body.not_before, 30 * DAY);
        assert_eq!(member(&chain).tags, ["server"]);
        chain
            .verify(
                &issuer.network(),
                &n,
                1_100,
                &Revocations::new(issuer.network()),
            )
            .unwrap();

        let again = issuer
            .redeem(node(), &invite.secret, None, &[], 1_200)
            .unwrap_err();
        assert!(again.to_string().contains("unknown"), "{again}");
    }

    #[test]
    fn retagging_changes_the_record_and_signs_a_new_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(spec("web1"), addr(), &[], 0).unwrap();
        let n = node();
        let first = issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();

        let retagged = issuer
            .retag("web1", vec!["storage".into(), "prod".into()], 100)
            .unwrap();
        assert_eq!(member(&retagged).tags, ["storage", "prod"]);
        assert_eq!(member(&retagged).name, "web1");
        assert_eq!(retagged.member.body.subject, n);
        assert_eq!(retagged.member.body.not_before, 100);
        assert_eq!(
            retagged.member.body.not_after - 100,
            first.member.body.not_after
        );
        // By node id too, and renewals keep the new tags.
        issuer
            .retag(&n.to_string(), vec!["storage".into()], 200)
            .unwrap();
        let renewed = issuer.renew(n, &first, None, 300).unwrap();
        assert_eq!(member(&renewed).tags, ["storage"]);
        // Kept across a restart.
        drop(issuer);
        let reopened = Issuer::open(SecretKey::generate(), dir.path().join("issuer")).unwrap();
        assert_eq!(reopened.lock().issued["web1"].member.tags, ["storage"]);
    }

    #[test]
    fn retagging_needs_a_record_and_stays_within_limits() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = delegated(&dir);
        let err = issuer.retag("nobody", vec![], 0).unwrap_err();
        assert!(err.to_string().contains("isn't on record"), "{err}");

        let invite = issuer.invite(spec("web1"), addr(), &[], 0).unwrap();
        issuer.redeem(node(), &invite.secret, None, &[], 0).unwrap();
        let err = issuer.retag("web1", vec!["admin".into()], 0).unwrap_err();
        assert!(format!("{err:#}").contains("limits"), "{err:#}");
        // A refused retag leaves the record alone.
        assert_eq!(issuer.lock().issued["web1"].member.tags, ["server"]);
        issuer
            .retag("web1", vec!["server-storage".into()], 0)
            .unwrap();
    }

    #[test]
    fn expired_or_unknown_invites_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(spec("a"), addr(), &[], 1_000).unwrap();
        assert!(
            issuer
                .redeem(node(), &invite.secret, None, &[], 1_000 + 3_601)
                .is_err()
        );
        assert!(issuer.redeem(node(), &[0; 32], None, &[], 1_000).is_err());
    }

    #[test]
    fn names_are_unique_unless_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        // A second open invite for the same name.
        assert!(issuer.invite(spec("a"), addr(), &[], 0).is_err());
        let first = node();
        issuer.redeem(first, &invite.secret, None, &[], 0).unwrap();
        // The name is now taken.
        let err = issuer.invite(spec("a"), addr(), &[], 0).unwrap_err();
        assert!(err.to_string().contains("--replace"), "{err}");

        let mut replace = spec("a");
        replace.replace = true;
        let invite = issuer.invite(replace, addr(), &[], 0).unwrap();
        let second = node();
        issuer.redeem(second, &invite.secret, None, &[], 0).unwrap();
        assert_eq!(issuer.peers(), [peer("a", second)]);
    }

    fn revoked(issuer: &Issuer) -> Vec<(Revoked, u64)> {
        issuer
            .revocations()
            .map(|list| list.body.entries)
            .unwrap_or_default()
    }

    #[test]
    fn a_replaced_key_is_revoked_until_its_certificate_ends() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        let old = node();
        issuer.redeem(old, &invite.secret, None, &[], 0).unwrap();

        let mut replace = spec("a");
        replace.replace = true;
        let invite = issuer.invite(replace, addr(), &[], DAY).unwrap();
        issuer
            .redeem(node(), &invite.secret, None, &[], DAY)
            .unwrap();
        assert_eq!(revoked(&issuer), [(Revoked::Key(old), 30 * DAY)]);

        // The next list signed after that leaves it out.
        let other = node();
        issuer.revoke(&other.to_string(), 31 * DAY).unwrap();
        assert_eq!(revoked(&issuer), [(Revoked::Key(other), cert::FOR_GOOD)]);
    }

    #[test]
    fn revoking_until_a_time_never_shortens_a_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        issuer.revoke_until(&n.to_string(), DAY, 0).unwrap();
        assert_eq!(revoked(&issuer), [(Revoked::Key(n), DAY)]);
        issuer.revoke_until(&n.to_string(), 2 * DAY, 0).unwrap();
        assert_eq!(revoked(&issuer), [(Revoked::Key(n), 2 * DAY)]);
        issuer.revoke(&n.to_string(), 0).unwrap();
        issuer.revoke_until(&n.to_string(), 3 * DAY, 0).unwrap();
        assert_eq!(revoked(&issuer), [(Revoked::Key(n), cert::FOR_GOOD)]);
    }

    fn several(uses: u32, prefix: Option<&str>) -> InviteSpec {
        InviteSpec {
            uses,
            prefix: prefix.map(Into::into),
            ..spec("")
        }
    }

    #[test]
    fn an_invite_for_several_machines_lets_that_many_join() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(several(2, None), addr(), &[], 0).unwrap();
        issuer.redeem(node(), &invite.secret, None, &[], 0).unwrap();
        issuer.redeem(node(), &invite.secret, None, &[], 0).unwrap();
        let err = issuer
            .redeem(node(), &invite.secret, None, &[], 0)
            .unwrap_err();
        assert!(err.to_string().contains("used"), "{err}");
        assert_eq!(issuer.peers().len(), 2);
    }

    #[test]
    fn an_invite_for_several_machines_expires_with_uses_left() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(several(5, None), addr(), &[], 0).unwrap();
        issuer.redeem(node(), &invite.secret, None, &[], 0).unwrap();
        assert!(
            issuer
                .redeem(node(), &invite.secret, None, &[], 2 * 3_600)
                .is_err()
        );
    }

    #[test]
    fn machines_joining_with_an_invite_for_several_are_named_by_node_id() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let plain = issuer.invite(several(2, None), addr(), &[], 0).unwrap();
        let first = node();
        let chain = issuer
            .redeem(first, &plain.secret, Some("n1"), &[], 0)
            .unwrap();
        assert_eq!(member(&chain).name, first.fmt_short().to_string());

        let pending = issuer
            .invite(several(2, Some("pending")), addr(), &[], 0)
            .unwrap();
        let second = node();
        let chain = issuer
            .redeem(second, &pending.secret, Some("n1"), &[], 0)
            .unwrap();
        assert_eq!(
            member(&chain).name,
            format!("pending-{}", second.fmt_short())
        );
    }

    #[test]
    fn a_prefix_names_the_machine_of_a_single_use_invite_too() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer
            .invite(several(1, Some("pending")), addr(), &[], 0)
            .unwrap();
        let n = node();
        let chain = issuer
            .redeem(n, &invite.secret, Some("n1"), &[], 0)
            .unwrap();
        assert_eq!(member(&chain).name, format!("pending-{}", n.fmt_short()));
        assert!(issuer.redeem(node(), &invite.secret, None, &[], 0).is_err());
    }

    #[test]
    fn an_invite_for_several_machines_gives_none_a_name_or_address() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let refused = |spec: InviteSpec, why: &str| {
            let err = issuer.invite(spec, addr(), &[], 0).unwrap_err();
            assert!(err.to_string().contains(why), "{err}");
        };
        refused(several(0, None), "at least one");
        refused(
            InviteSpec {
                uses: 2,
                ..spec("a")
            },
            "--name",
        );
        refused(
            InviteSpec {
                uses: 2,
                ..spec_at("", [10, 0, 0, 5])
            },
            "--ipv4",
        );
        refused(
            InviteSpec {
                prefix: Some("pending".into()),
                ..spec("a")
            },
            "--prefix",
        );
        refused(several(2, Some("Pending!")), "can't start a name");
        refused(several(2, Some(&"p".repeat(22))), "can't start a name");
        assert!(
            issuer
                .invite(several(2, Some(&"p".repeat(21))), addr(), &[], 0)
                .is_ok()
        );
    }

    #[test]
    fn a_delegated_issuer_refuses_a_prefix_outside_its_names_up_front() {
        let dir = tempfile::tempdir().unwrap();
        let root = SecretKey::generate();
        let issuer = delegated_naming(&dir, &root, "pending-*");
        assert!(
            issuer
                .invite(several(2, Some("prod")), addr(), &[], 0)
                .is_err()
        );
        let invite = issuer
            .invite(several(2, Some("pending")), addr(), &[], 0)
            .unwrap();
        issuer.redeem(node(), &invite.secret, None, &[], 0).unwrap();
    }

    fn renewing_for(name: &str, renew_for: u64) -> InviteSpec {
        InviteSpec {
            renew_for: Some(renew_for),
            ..spec(name)
        }
    }

    #[test]
    fn renewing_ends_when_the_invite_says() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        let invite = issuer
            .invite(renewing_for("a", 2 * DAY), addr(), &[], 0)
            .unwrap();
        let first = issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();
        assert_eq!(first.member.body.not_after, 2 * DAY);

        let renewed = issuer.renew(n, &first, None, DAY).unwrap();
        assert_eq!(renewed.member.body.not_after, 2 * DAY);

        // Still counts within the clock skew allowed, but the deadline has passed.
        let late = issuer.renew(n, &renewed, None, 2 * DAY + 60).unwrap_err();
        assert!(late.to_string().contains("new invite"), "{late}");
    }

    #[test]
    fn retagging_keeps_to_the_renewal_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer
            .invite(renewing_for("a", 2 * DAY), addr(), &[], 0)
            .unwrap();
        issuer.redeem(node(), &invite.secret, None, &[], 0).unwrap();
        let retagged = issuer.retag("a", vec!["server-x".into()], DAY).unwrap();
        assert_eq!(retagged.member.body.not_after, 2 * DAY);
        assert!(issuer.retag("a", vec![], 2 * DAY + 60).is_err());
    }

    #[test]
    fn an_invite_without_a_deadline_lifts_the_one_a_machine_had() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        let pending = issuer
            .invite(renewing_for("", DAY), addr(), &[], 0)
            .unwrap();
        issuer.redeem(n, &pending.secret, None, &[], 0).unwrap();

        let accepted = InviteSpec {
            replace: true,
            ..spec("n1")
        };
        let accepted = issuer.invite(accepted, addr(), &[], HOUR).unwrap();
        let chain = issuer.redeem(n, &accepted.secret, None, &[], HOUR).unwrap();
        let renewed = issuer.renew(n, &chain, None, 10 * DAY).unwrap();
        assert_eq!(renewed.member.body.not_after, 40 * DAY);
    }

    #[test]
    fn each_machine_from_an_invite_for_several_gets_its_own_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let spec = InviteSpec {
            renew_for: Some(DAY),
            ..several(2, Some("pending"))
        };
        let invite = issuer.invite(spec, addr(), &[], 0).unwrap();
        let early = issuer.redeem(node(), &invite.secret, None, &[], 0).unwrap();
        let late = issuer
            .redeem(node(), &invite.secret, None, &[], HOUR)
            .unwrap();
        assert_eq!(early.member.body.not_after, DAY);
        assert_eq!(late.member.body.not_after, HOUR + DAY);
    }

    #[test]
    fn a_renewal_deadline_of_nothing_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let err = issuer
            .invite(renewing_for("a", 0), addr(), &[], 0)
            .unwrap_err();
        assert!(err.to_string().contains("--renew-until"), "{err}");
    }

    #[test]
    fn renewal_deadlines_are_kept_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let key = SecretKey::generate();
        let path = dir.path().join("issuer");
        let issuer = Issuer::open(key.clone(), path.clone()).unwrap();
        let open = issuer
            .invite(renewing_for("b", DAY), addr(), &[], 0)
            .unwrap();
        let invite = issuer
            .invite(renewing_for("a", 2 * DAY), addr(), &[], 0)
            .unwrap();
        let n = node();
        let first = issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();
        assert!(std::fs::read(&path).unwrap().starts_with(&STATE_V3));

        let reopened = Issuer::open(key, path).unwrap();
        let renewed = reopened.renew(n, &first, None, DAY).unwrap();
        assert_eq!(renewed.member.body.not_after, 2 * DAY);
        let other = reopened.redeem(node(), &open.secret, None, &[], 0).unwrap();
        assert_eq!(other.member.body.not_after, DAY);
    }

    #[test]
    fn invites_for_several_machines_are_kept_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let key = SecretKey::generate();
        let path = dir.path().join("issuer");
        let issuer = Issuer::open(key.clone(), path.clone()).unwrap();
        let invite = issuer
            .invite(several(2, Some("pending")), addr(), &[], 0)
            .unwrap();
        issuer.redeem(node(), &invite.secret, None, &[], 0).unwrap();
        assert!(std::fs::read(&path).unwrap().starts_with(&STATE_V2));

        let reopened = Issuer::open(key, path.clone()).unwrap();
        let last = node();
        let chain = reopened.redeem(last, &invite.secret, None, &[], 0).unwrap();
        assert_eq!(member(&chain).name, format!("pending-{}", last.fmt_short()));
        assert!(
            reopened
                .redeem(node(), &invite.secret, None, &[], 0)
                .is_err()
        );

        // Used up, the file is one older builds read again.
        let bytes = std::fs::read(&path).unwrap();
        let older: State = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(older.issued.len(), 2);
    }

    #[test]
    fn rejoining_keeps_one_name_per_node() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        let invite = issuer.invite(spec("old"), addr(), &[], 0).unwrap();
        issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();
        let invite = issuer.invite(spec("new"), addr(), &[], 0).unwrap();
        issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();
        assert_eq!(issuer.peers(), [peer("new", n)]);
    }

    #[test]
    fn renew_uses_the_claims_on_record() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        let first = issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();

        let renewed = issuer.renew(n, &first, None, 20 * DAY).unwrap();
        let body = &renewed.member.body;
        assert_eq!(body.not_before, 20 * DAY);
        assert_eq!(body.not_after, 50 * DAY);
        assert_eq!(member(&renewed), member(&first));
    }

    #[test]
    fn renew_refuses_expired_foreign_and_replaced_certs() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        let first = issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();

        let expired = issuer.renew(n, &first, None, 31 * DAY).unwrap_err();
        assert!(expired.to_string().contains("expired"), "{expired}");
        // Someone else presenting the chain.
        assert!(issuer.renew(node(), &first, None, DAY).is_err());

        let mut replace = spec("a");
        replace.replace = true;
        let invite = issuer.invite(replace, addr(), &[], DAY).unwrap();
        issuer
            .redeem(node(), &invite.secret, None, &[], DAY)
            .unwrap();
        let replaced = issuer.renew(n, &first, None, 2 * DAY).unwrap_err();
        assert!(replaced.to_string().contains("revoked"), "{replaced}");
        assert_eq!(revoked(&issuer), [(Revoked::Key(n), 30 * DAY)]);
    }

    /// `issuer`'s certificate, replaced by one lasting until `until`.
    fn extend(issuer: &Issuer, root: &SecretKey, now: u64, until: u64) {
        let mut body = issuer.cert().unwrap().body;
        (body.not_before, body.not_after) = (now, until);
        issuer
            .set_cert(Cert::sign(body, root).unwrap(), now)
            .unwrap();
    }

    /// Renews whenever it's due, as a member's daemon does, from `now` on. Fails if the
    /// certificate had stopped counting by then.
    fn renew_through(issuer: &Issuer, node: EndpointId, chain: Chain, until: u64) -> (Chain, u32) {
        let (mut chain, mut renewals) = (chain, 0);
        while renew_at(&chain) < until {
            let due = renew_at(&chain);
            chain
                .verify(
                    &issuer.network(),
                    &node,
                    due,
                    &Revocations::new(issuer.network()),
                )
                .unwrap_or_else(|e| panic!("on day {}, after {renewals}: {e}", due / DAY));
            chain = issuer.renew(node, &chain, None, due).unwrap();
            renewals += 1;
            assert!(renewals < 1_000, "renewing over and over");
        }
        (chain, renewals)
    }

    #[test]
    fn members_outlive_their_issuers_certificate_when_its_replaced_in_time() {
        let dir = tempfile::tempdir().unwrap();
        let root = SecretKey::generate();
        let issuer = delegated_by(&dir, &root);
        let end = 365 * DAY;
        // Joined at every point of the last week: some renew right before it ends.
        let members: Vec<(EndpointId, Chain)> = (0..7 * 24)
            .map(|hour| {
                let at = end - 8 * DAY + hour * 3_600;
                let n = node();
                let invite = issuer.invite(spec(""), addr(), &[], at).unwrap();
                let chain = issuer.redeem(n, &invite.secret, None, &[], at).unwrap();
                (n, chain)
            })
            .collect();
        let replaced = end - DAY / 2;
        let members: Vec<_> = members
            .into_iter()
            .map(|(n, chain)| (n, renew_through(&issuer, n, chain, replaced).0))
            .collect();
        extend(&issuer, &root, replaced, 2 * end);
        for (n, chain) in members {
            let (chain, _) = renew_through(&issuer, n, chain, end + 10 * DAY);
            assert!(chain.ends() > end + 10 * DAY);
        }
    }

    #[test]
    fn nothing_is_signed_past_the_issuers_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = delegated(&dir);
        let (n, at) = (node(), 363 * DAY);
        let invite = issuer.invite(spec("a"), addr(), &[], at).unwrap();
        let chain = issuer.redeem(n, &invite.secret, None, &[], at).unwrap();
        assert_eq!(chain.member.body.not_after, 365 * DAY);
        // Left to run out, renewals get closer together, though not without end.
        let (_, renewals) = renew_through(&issuer, n, chain, 365 * DAY - 1);
        assert!(renewals < 20, "{renewals} renewals in two days");
    }

    #[test]
    fn lists_signed_at_once_on_two_machines_are_joined() {
        let dir = tempfile::tempdir().unwrap();
        let key = SecretKey::generate();
        let at = |name: &str| Issuer::open(key.clone(), dir.path().join(name)).unwrap();
        let (home, office) = (at("home"), at("office"));
        let (a, b) = (node(), node());
        home.revoke(&a.to_string(), DAY).unwrap();
        office.revoke(&b.to_string(), DAY).unwrap();
        home.catch_up(office.revocations(), None).unwrap();
        let list = home.revocations().unwrap();
        assert!(list.body.serial > DAY);
        assert_eq!(
            list.keys().collect::<HashSet<_>>(),
            HashSet::from([a, b]),
            "neither was signed on top of the other"
        );
    }

    #[test]
    fn revoke_takes_the_name_back_and_signs_a_list() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        let first = issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();
        assert!(issuer.revocations().is_none());

        assert_eq!(issuer.revoke("a", DAY).unwrap(), n);
        let list = issuer.revocations().unwrap();
        assert_eq!(list.body.serial, DAY);
        let mut revocations = Revocations::new(issuer.network());
        revocations.update(list).unwrap();
        assert!(
            first
                .verify(&issuer.network(), &n, DAY, &revocations)
                .is_err()
        );
        assert!(issuer.renew(n, &first, None, DAY).is_err());
        assert!(issuer.peers().is_empty());
        assert!(issuer.revoke("a", DAY).is_err());
        // The name is free again.
        issuer.invite(spec("a"), addr(), &[], DAY).unwrap();
    }

    #[test]
    fn a_list_signed_after_losing_the_issuer_state_still_replaces_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let key = SecretKey::generate();
        let (n, m) = (node(), node());
        let before = Issuer::open(key.clone(), dir.path().join("issuer")).unwrap();
        let invite = before.invite(spec("a"), addr(), &[], 0).unwrap();
        before.redeem(n, &invite.secret, None, &[], 0).unwrap();
        before.revoke("a", DAY).unwrap();
        let mut held = Revocations::new(before.network());
        held.update(before.revocations().unwrap()).unwrap();

        let policy = before
            .add_auth(m, vec!["ssh".into()], IssuerLimits::default(), DAY, DAY)
            .unwrap();

        // Without its state, the issuer's next list still replaces the old one.
        let lost = Issuer::open(key.clone(), dir.path().join("lost")).unwrap();
        lost.revoke(&m.to_string(), DAY + 1).unwrap();
        assert!(held.clone().update(lost.revocations().unwrap()).unwrap());

        // Caught up with what the network has, it keeps the old entries and policy too.
        let moved = Issuer::open(key, dir.path().join("moved")).unwrap();
        moved
            .catch_up(before.revocations(), Some(policy.clone()))
            .unwrap();
        moved.revoke(&m.to_string(), DAY + 1).unwrap();
        let list = moved.revocations().unwrap();
        assert!(held.update(list.clone()).unwrap());
        let revoked: Vec<_> = list.body.entries.iter().map(|(r, _)| *r).collect();
        assert_eq!(revoked, [Revoked::Key(n), Revoked::Key(m)]);
        let next = moved.require_sign_in(None, DAY + 1).unwrap();
        assert_eq!(next.body().auth, policy.body().auth);
    }

    #[test]
    fn revoke_by_node_id() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();
        assert_eq!(issuer.revoke(&n.to_string(), 0).unwrap(), n);
    }

    #[test]
    fn rejoining_lifts_a_revocation_and_revoked_keys_stay_listed() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let (n, m) = (node(), node());
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();
        issuer.revoke("a", 0).unwrap();
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();
        let list = issuer.revocations().unwrap();
        assert_eq!(list.body.serial, 2);
        assert!(list.body.entries.is_empty());

        // A revoked key stays on the list however long ago it was: another issuer's
        // certificate for it, like a ten year issuer certificate, may still be around.
        let invite = issuer.invite(spec("b"), addr(), &[], 0).unwrap();
        issuer.redeem(m, &invite.secret, None, &[], 0).unwrap();
        issuer.revoke("b", 0).unwrap();
        let c = node();
        issuer.revoke(&c.to_string(), 5 * 365 * DAY).unwrap();
        let entries = issuer.revocations().unwrap().body.entries;
        assert_eq!(
            entries,
            [
                (Revoked::Key(m), cert::FOR_GOOD),
                (Revoked::Key(c), cert::FOR_GOOD)
            ]
        );

        // Until the network key takes it off.
        issuer.unrevoke(m, 5 * 365 * DAY).unwrap();
        let entries = issuer.revocations().unwrap().body.entries;
        assert_eq!(entries, [(Revoked::Key(c), cert::FOR_GOOD)]);
        let again = issuer.unrevoke(m, 5 * 365 * DAY).unwrap_err();
        assert!(again.to_string().contains("isn't revoked"), "{again}");
    }

    #[test]
    fn renew_records_hand_signed_certs() {
        let dir = tempfile::tempdir().unwrap();
        let key = SecretKey::generate();
        let issuer = Issuer::open(key.clone(), dir.path().join("issuer")).unwrap();
        let n = node();
        let body = CertBody::new(
            issuer.network(),
            key.public(),
            n,
            0,
            7 * DAY,
            Claims::Member(spec("home").member),
        );
        let chain = Chain {
            member: Cert::sign(body, &key).unwrap(),
            issuer: None,
        };
        let renewed = issuer.renew(n, &chain, None, 5 * DAY).unwrap();
        assert_eq!(renewed.member.body.not_after, 12 * DAY);
        assert_eq!(issuer.peers(), [peer("home", n)]);
    }

    #[test]
    fn delegated_issuer_signs_within_its_limits() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = delegated(&dir);
        let n = node();
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        let chain = issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();
        assert!(chain.issuer.is_some());
        assert_eq!(lifetime(&chain), 7 * DAY, "capped at the issuer's limit");
        let network = issuer.network();
        chain
            .verify(&network, &n, DAY, &Revocations::new(network))
            .unwrap();
        let renewed = issuer.renew(n, &chain, None, 5 * DAY).unwrap();
        assert!(renewed.issuer.is_some());
    }

    #[test]
    fn delegated_issuer_wont_renew_what_the_network_revoked() {
        let (dir, root) = (tempfile::tempdir().unwrap(), SecretKey::generate());
        let issuer = delegated_by(&dir, &root);
        let n = node();
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        let chain = issuer.redeem(n, &invite.secret, None, &[], 0).unwrap();
        let body = RevocationBody {
            network: issuer.network(),
            serial: 1,
            entries: vec![(Revoked::Key(n), 30 * DAY)],
        };
        let list = RevocationList::sign(body, &root).unwrap();
        let err = issuer.renew(n, &chain, Some(list), 5 * DAY).unwrap_err();
        assert!(err.to_string().contains("revoked"), "{err}");
    }

    #[test]
    fn delegated_issuer_refuses_claims_beyond_its_limits() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = delegated(&dir);
        let mut admin = spec("a");
        admin.member.tags = vec!["admin".into()];
        let err = issuer.invite(admin, addr(), &[], 0).unwrap_err();
        assert!(format!("{err:#}").contains("tag admin"), "{err:#}");
    }

    #[test]
    fn a_policy_needing_a_newer_starmole_isnt_revised_here() {
        let dir = tempfile::tempdir().unwrap();
        let key = SecretKey::generate();
        let issuer = Issuer::open(key.clone(), dir.path().join("issuer")).unwrap();
        let json = format!(
            r#"{{"network":{},"version":5,"needs_format":{}}}"#,
            serde_json::to_string(&issuer.network()).unwrap(),
            crate::network_policy::FORMAT + 1
        );
        let newer = crate::network_policy::sign_json(json.into_bytes(), &key);
        issuer.catch_up(None, Some(newer.clone())).unwrap();
        assert_eq!(issuer.policy(), Some(newer));
        let err = issuer.require_sign_in(None, 10).unwrap_err();
        assert!(err.to_string().contains("needs a newer starmole"), "{err}");
    }

    #[test]
    fn rules_that_end_raise_the_format_and_are_dropped_once_ended() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let rule = |until| SignedRule {
            on: vec!["member".into()],
            from: vec!["tag:admin".into()],
            caps: vec!["shell".into()],
            users: Vec::new(),
            until,
        };
        let lasting = issuer.add_rule(rule(None), 10).unwrap();
        assert_eq!(lasting.body().needs_format, 1);
        let ending = issuer.add_rule(rule(Some(100)), 20).unwrap();
        assert_eq!(ending.body().needs_format, 2);
        assert_eq!(ending.body().rules.len(), 2);

        let err = issuer.add_rule(rule(Some(30)), 30).unwrap_err();
        assert!(err.to_string().contains("ended already"), "{err}");

        // The next signing after it ended leaves it out, and the format goes back down.
        let later = issuer.require_sign_in(None, 100).unwrap();
        assert_eq!(later.body().rules, [rule(None)]);
        assert_eq!(later.body().needs_format, 1);
    }

    #[test]
    fn auth_services_are_added_to_the_policy_and_removing_one_revokes_it() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let auth = node();
        let limits = IssuerLimits {
            max_ttl: DAY,
            names: vec!["*".into()],
            groups: vec!["eng".into()],
            ..IssuerLimits::default()
        };
        let policy = issuer
            .add_auth(auth, vec!["ssh".into()], limits.clone(), 365 * DAY, 0)
            .unwrap();
        assert_eq!(policy.body().version, 1);
        let entry = &policy.body().auth[0];
        assert_eq!(
            (entry.node, entry.kinds.as_slice()),
            (auth, ["ssh".to_string()].as_slice())
        );
        assert_eq!(
            entry.cert.verify_issuer(&issuer.network(), &auth, DAY),
            Ok(&limits)
        );

        // Adding it again replaces the entry and revokes the old issuer cert.
        let first = entry.cert.id();
        let policy = issuer
            .add_auth(auth, vec!["oidc".into()], limits, DAY, 0)
            .unwrap();
        assert_eq!((policy.body().version, policy.body().auth.len()), (2, 1));
        let list = issuer.revocations().unwrap();
        assert!(
            list.body
                .entries
                .iter()
                .any(|(r, _)| *r == Revoked::Cert(first))
        );
        let cert = policy.body().auth[0].cert.clone();

        let policy = issuer.remove_auth(auth, 0).unwrap();
        assert_eq!((policy.body().version, policy.body().auth.len()), (3, 0));
        let mut revoked = Revocations::new(issuer.network());
        revoked.update(issuer.revocations().unwrap()).unwrap();
        assert!(
            revoked
                .list()
                .unwrap()
                .body
                .entries
                .iter()
                .any(|(r, _)| *r == Revoked::Cert(cert.id()))
        );
        assert!(
            issuer.remove_auth(auth, 0).is_err(),
            "not an auth service any more"
        );

        // It all survives a restart.
        let again = Issuer::open(issuer.key.clone(), dir.path().join("issuer")).unwrap();
        assert_eq!(again.policy(), issuer.policy());
    }

    #[test]
    fn sign_in_needs_an_auth_service_and_keeps_the_last_one() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let err = issuer.require_sign_in(Some(0), 0).unwrap_err();
        assert!(
            err.to_string().contains("add an auth service first"),
            "{err}"
        );

        let auth = node();
        issuer
            .add_auth(auth, vec!["ssh".into()], IssuerLimits::default(), DAY, 0)
            .unwrap();
        let policy = issuer.require_sign_in(Some(DAY), 0).unwrap();
        assert_eq!(policy.body().require_sign_in, Some(DAY));
        let err = issuer.remove_auth(auth, 0).unwrap_err();
        assert!(err.to_string().contains("last auth service"), "{err}");

        assert_eq!(
            issuer
                .require_sign_in(None, 0)
                .unwrap()
                .body()
                .require_sign_in,
            None
        );
        assert!(issuer.remove_auth(auth, 0).is_ok());
    }

    #[test]
    fn only_the_network_key_names_auth_services() {
        let dir = tempfile::tempdir().unwrap();
        let err = delegated(&dir)
            .add_auth(node(), vec!["ssh".into()], IssuerLimits::default(), DAY, 0)
            .unwrap_err();
        assert!(err.to_string().contains("network key"), "{err}");
    }

    #[test]
    fn issuers_only_renew_what_they_signed() {
        let (root_dir, delegated_dir) =
            (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let root = issuer(&root_dir);
        let key = SecretKey::generate();
        let limits = IssuerLimits {
            max_ttl: DAY,
            names: vec!["*".into()],
            tags: vec!["server".into()],
            ..IssuerLimits::default()
        };
        let body = CertBody::new(
            root.network(),
            root.key.public(),
            key.public(),
            0,
            DAY,
            Claims::Issuer(limits),
        );
        let cert = Cert::sign(body, &root.key).unwrap();
        let other = Issuer::delegated(key, cert, delegated_dir.path().join("issuer"), 0).unwrap();

        let n = node();
        let invite = other.invite(spec("a"), addr(), &[], 0).unwrap();
        let chain = other.redeem(n, &invite.secret, None, &[], 0).unwrap();
        let err = root.renew(n, &chain, None, 60).unwrap_err();
        assert!(
            err.to_string().contains("only renews certificates it"),
            "{err}"
        );
        assert!(other.renew(n, &chain, None, 60).is_ok());
    }

    #[test]
    fn delegated_issuers_renew_what_the_network_key_signed_within_their_limits() {
        let (root_dir, delegated_dir) =
            (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let root = issuer(&root_dir);
        let key = SecretKey::generate();
        let limits = IssuerLimits {
            max_ttl: DAY,
            names: vec!["*".into()],
            tags: vec!["server".into()],
            ..IssuerLimits::default()
        };
        let body = CertBody::new(
            root.network(),
            root.key.public(),
            key.public(),
            0,
            DAY,
            Claims::Issuer(limits),
        );
        let cert = Cert::sign(body, &root.key).unwrap();
        let delegated = Issuer::delegated(
            key.clone(),
            cert.clone(),
            delegated_dir.path().join("issuer"),
            0,
        )
        .unwrap();
        let signed_by_root = |name: &str, tags: &[&str]| {
            let mut spec = spec(name);
            spec.member.tags = tags.iter().map(|t| t.to_string()).collect();
            let node = node();
            let invite = root.invite(spec, addr(), &[], 0).unwrap();
            (
                node,
                root.redeem(node, &invite.secret, None, &[], 0).unwrap(),
            )
        };

        let (server, chain) = signed_by_root("a", &["server"]);
        let renewed = delegated.renew(server, &chain, None, 60).unwrap();
        assert_eq!(renewed.member.body.issuer, key.public());
        assert!(
            renewed.member.body.not_after <= 60 + DAY,
            "capped at its limit"
        );

        let (admin, chain) = signed_by_root("b", &["admin"]);
        assert!(delegated.renew(admin, &chain, None, 60).is_err());

        // What this node's key signed some other way, as an auth service does after a
        // sign-in, isn't on record and isn't renewed.
        let visitor = node();
        let body = CertBody::new(
            root.network(),
            key.public(),
            visitor,
            0,
            3_600,
            Claims::Member(spec("c").member),
        );
        let signed_in = Chain {
            member: Cert::sign(body, &key).unwrap(),
            issuer: Some(cert),
        };
        let err = delegated.renew(visitor, &signed_in, None, 60).unwrap_err();
        assert!(err.to_string().contains("isn't on record"), "{err}");
    }

    #[test]
    fn delegated_issuer_moves_names_but_cannot_revoke() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = delegated(&dir);
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        let old = node();
        issuer.redeem(old, &invite.secret, None, &[], 0).unwrap();
        let err = issuer.revoke("a", 0).unwrap_err();
        assert!(err.to_string().contains("network key"), "{err}");

        let mut replace = spec("a");
        replace.replace = true;
        let invite = issuer.invite(replace, addr(), &[], 0).unwrap();
        let new = node();
        issuer.redeem(new, &invite.secret, None, &[], 0).unwrap();
        assert_eq!(issuer.peers(), [peer("a", new)]);
        assert!(issuer.revocations().is_none());
    }

    #[test]
    fn delegation_must_be_for_this_node() {
        let dir = tempfile::tempdir().unwrap();
        let root = SecretKey::generate();
        let body = CertBody::new(
            NetworkId::new(root.public()),
            root.public(),
            node(),
            0,
            DAY,
            Claims::Issuer(IssuerLimits::default()),
        );
        let cert = Cert::sign(body, &root).unwrap();
        let path = dir.path().join("issuer");
        assert!(Issuer::delegated(SecretKey::generate(), cert, path, 0).is_err());
    }

    #[test]
    fn root_revokes_a_node_it_has_no_record_of() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let stranger = node();
        assert_eq!(issuer.revoke(&stranger.to_string(), DAY).unwrap(), stranger);
        let entries = issuer.revocations().unwrap().body.entries;
        assert_eq!(entries, [(Revoked::Key(stranger), cert::FOR_GOOD)]);
        assert!(issuer.revoke("nobody", DAY).is_err());
    }

    #[test]
    fn state_survives_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let key = SecretKey::generate();
        let path = dir.path().join("issuer");
        let invite = {
            let issuer = Issuer::open(key.clone(), path.clone()).unwrap();
            issuer.invite(spec("a"), addr(), &[], 0).unwrap()
        };
        let issuer = Issuer::open(key, path).unwrap();
        issuer.redeem(node(), &invite.secret, None, &[], 0).unwrap();
        assert_eq!(issuer.peers().len(), 1);
    }

    #[test]
    fn renew_at_is_two_thirds_in() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(spec("a"), addr(), &[], 0).unwrap();
        let chain = issuer
            .redeem(node(), &invite.secret, None, &[], 300)
            .unwrap();
        assert_eq!(renew_at(&chain), 300 + 20 * DAY);
    }

    #[tokio::test]
    async fn join_and_renew_over_the_network() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let network = issuer.network();
        let server = bind().await;
        let membership = Membership::new(server.clone(), Arc::default(), None);
        membership.configure(Some(network), None, vec![]);
        let service = Service::new(membership);
        service.set(Some(issuer));

        let router = Router::builder(server.clone())
            .accept(ALPN, service.clone())
            .spawn();
        let invite = service
            .get()
            .unwrap()
            .invite(spec("a"), loopback_addr(&server), &[], cert::now())
            .unwrap();

        let client = bind().await;
        let chain = join(&client, &invite).await.unwrap();
        assert_eq!(chain.member.body.subject, client.id());

        // Renewal dials by id alone, so give the client the issuer's address.
        let lookup = iroh::address_lookup::MemoryLookup::new();
        lookup.add_endpoint_info(loopback_addr(&server));
        client.address_lookup().unwrap().add(lookup);
        let renewed = renew(&client, server.id(), network, chain.clone())
            .await
            .unwrap();
        assert_eq!(renewed.member.body.subject, client.id());
        // Asking again right away gives the same one, whichever it shows.
        for held in [&chain, &renewed] {
            let again = renew(&client, server.id(), network, held.clone());
            assert_eq!(again.await.unwrap(), renewed);
        }
        let other = bind().await;
        let lookup = iroh::address_lookup::MemoryLookup::new();
        lookup.add_endpoint_info(loopback_addr(&server));
        other.address_lookup().unwrap().add(lookup);
        let err = renew(&other, server.id(), network, renewed).await;
        assert!(err.is_err(), "somebody else's certificate");

        let err = join(&client, &invite).await.unwrap_err();
        assert!(format!("{err:#}").contains("refused"), "{err:#}");

        service.set(None);
        let invite = Invite {
            secret: [1; 32],
            ..invite
        };
        let err = join(&client, &invite).await.unwrap_err();
        assert!(format!("{err:#}").contains("isn't an issuer"), "{err:#}");
        router.shutdown().await.unwrap();
    }
}
