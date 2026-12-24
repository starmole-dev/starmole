//! Who may do what. Services ask a [`Policy`] before every request.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::{Arc, LazyLock, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use ipnet::IpNet;
use tokio::sync::watch;

use crate::EndpointId;
use crate::audit;
use crate::cert::{self, CertError, CertId, MAX_SKEW};
use crate::config::{AllowRule, CapName, Config, Selector};
use crate::forward::{ExposeRule, wide_rule_reaches};
use crate::identity::{Credential, Identity, Source, Trust, Verified};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capability {
    Shell,
    /// Running commands without a terminal. Granted by `exec` or `shell`.
    Exec,
    Forward(SocketAddr),
    /// Forwarding at all, wherever to: what a forward connection needs to stay open.
    AnyForward,
    Tun,
    Route(IpNet),
    /// Opening the service with this name.
    Service(String),
    /// Opening any service: what a service connection needs to stay open.
    AnyService,
}

pub trait Policy: Send + Sync + Debug + 'static {
    /// Whether `peer` may connect at all.
    fn is_member(&self, peer: &EndpointId) -> bool;

    /// Whether `peer` may use `cap`. Implies [`Policy::is_member`].
    fn authorize(&self, peer: &EndpointId, cap: &Capability) -> bool;

    /// The local users `peer` may use `cap` (shell or exec) as: the `as` lists of the
    /// entries granting it, in config order, so the first is the default.
    fn users(&self, peer: &EndpointId, cap: &Capability) -> Vec<String>;
}

/// How often a session is checked against what its peer may do now.
const RECHECK: Duration = Duration::from_secs(5);

/// Waits until `allowed` says no. A session is let in once, for one user, service or
/// destination, and runs next to this so it ends when that very right goes, also when the
/// peer still has another of the same kind.
pub async fn refused(allowed: impl Fn() -> bool) {
    loop {
        tokio::time::sleep(RECHECK).await;
        if !allowed() {
            return;
        }
    }
}

/// The `as` lists of the entries whose caps grant `cap`, without duplicates.
fn users_granted<'a>(
    entries: impl IntoIterator<Item = (&'a [CapName], &'a [String])>,
    cap: &Capability,
) -> Vec<String> {
    let mut users: Vec<String> = Vec::new();
    for (caps, listed) in entries {
        if grants(|test| caps.iter().any(test), cap, &[], &[]) {
            for user in listed {
                if !users.contains(user) {
                    users.push(user.clone());
                }
            }
        }
    }
    users
}

/// Whether holding the caps `has` grants `cap`, given what this node exposes. `has` says
/// whether any cap held matches a test.
fn grants(
    has: impl Fn(&dyn Fn(&CapName) -> bool) -> bool,
    cap: &Capability,
    expose: &[ExposeRule],
    routes: &[IpNet],
) -> bool {
    match cap {
        Capability::Shell => has(&|c| *c == CapName::Shell),
        Capability::Exec => has(&|c| matches!(c, CapName::Exec | CapName::Shell)),
        Capability::Forward(addr) => {
            has(&|c| *c == CapName::Forward) && expose.iter().any(|rule| rule.allows(addr))
        }
        Capability::AnyForward => has(&|c| *c == CapName::Forward),
        Capability::AnyService => has(&|c| matches!(c, CapName::Service(_))),
        Capability::Tun => has(&|c| *c == CapName::Tun),
        Capability::Route(net) => {
            has(&|c| *c == CapName::Tun)
                && routes
                    .iter()
                    .any(|r| r.contains(net) && wide_rule_reaches(r, net.addr()))
        }
        Capability::Service(name) => {
            has(&|c| matches!(c, CapName::Service(s) if s == "*" || s == name))
        }
    }
}

/// Phase 1 policy: the `[[peer]]` entries in `config.toml`, plus `[expose]` for forwards.
#[derive(Debug, Default, Clone)]
pub struct AllowlistPolicy {
    /// Each peer's caps and the users it may run as.
    peers: HashMap<EndpointId, (Vec<CapName>, Vec<String>)>,
    expose: Vec<ExposeRule>,
    routes: Vec<IpNet>,
}

impl AllowlistPolicy {
    pub fn from_config(config: &Config) -> Self {
        Self {
            peers: config
                .peers
                .iter()
                .map(|p| (p.node, (p.caps.clone(), p.users.clone())))
                .collect(),
            expose: config.expose.forward.clone(),
            routes: config.expose.routes.clone(),
        }
    }
}

impl Policy for AllowlistPolicy {
    fn is_member(&self, peer: &EndpointId) -> bool {
        self.peers.contains_key(peer)
    }

    fn authorize(&self, peer: &EndpointId, cap: &Capability) -> bool {
        let Some((caps, _)) = self.peers.get(peer) else {
            return false;
        };
        grants(
            |test| caps.iter().any(test),
            cap,
            &self.expose,
            &self.routes,
        )
    }

    fn users(&self, peer: &EndpointId, cap: &Capability) -> Vec<String> {
        let entry = self.peers.get(peer);
        users_granted(entry.map(|(caps, users)| (&caps[..], &users[..])), cap)
    }
}

/// What a peer's credential says about it, for status. See [`CertCache::standing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    pub tags: Vec<String>,
    /// Unix time, of the newest certificate: when it was last issued or renewed.
    pub issued: u64,
    /// Unix time it stops being valid.
    pub expires: u64,
}

/// A peer's credential and what verifying it gave.
struct Held {
    credential: Credential,
    verified: Verified,
    /// Of the credential, in bytes.
    size: usize,
}

impl Held {
    fn valid_at(&self, now: u64) -> bool {
        now <= self.verified.not_after.saturating_add(MAX_SKEW)
    }
}

/// The credentials held, by node, and which nodes have each name: every access check asks
/// whether a name was given to another key since, which mustn't take a look at all of them.
#[derive(Default)]
struct Known {
    by_node: HashMap<EndpointId, Held>,
    by_name: HashMap<String, HashSet<EndpointId>>,
}

/// This machine's own node and credential, when it has one.
type Own = Option<(EndpointId, Held)>;

impl Deref for Known {
    type Target = HashMap<EndpointId, Held>;

    fn deref(&self) -> &Self::Target {
        &self.by_node
    }
}

impl Known {
    fn insert(&mut self, node: EndpointId, new: Held) {
        let name = new.verified.identity.name.clone();
        if let Some(old) = self.by_node.insert(node, new) {
            forget_name(&mut self.by_name, &old.verified.identity.name, node);
        }
        self.by_name.entry(name).or_default().insert(node);
    }

    fn retain(&mut self, keep: impl Fn(&EndpointId, &Held) -> bool) {
        let Self { by_node, by_name } = self;
        by_node.retain(|node, held| {
            let kept = keep(node, held);
            if !kept {
                forget_name(by_name, &held.verified.identity.name, *node);
            }
            kept
        });
    }

    fn clear(&mut self) {
        self.by_node.clear();
        self.by_name.clear();
    }

    /// Every credential held, and this machine's own.
    fn with_own<'a>(&'a self, own: &'a Own) -> impl Iterator<Item = (EndpointId, &'a Held)> {
        let own = own.iter().map(|(node, h)| (*node, h));
        self.by_node.iter().map(|(node, h)| (*node, h)).chain(own)
    }

    /// Those of [`Known::with_own`] with name `name`.
    fn named<'a>(
        &'a self,
        own: &'a Own,
        name: &str,
    ) -> impl Iterator<Item = (EndpointId, &'a Held)> {
        let own = own
            .iter()
            .filter(move |(_, h)| h.verified.identity.name == name)
            .map(|(node, h)| (*node, h));
        let nodes = self.by_name.get(name).into_iter().flatten();
        nodes.map(|node| (*node, &self.by_node[node])).chain(own)
    }
}

fn forget_name(by_name: &mut HashMap<String, HashSet<EndpointId>>, name: &str, node: EndpointId) {
    if let Some(nodes) = by_name.get_mut(name) {
        nodes.remove(&node);
        if nodes.is_empty() {
            by_name.remove(name);
        }
    }
}

/// Credentials held at most, so a sync, which carries up to 16,384, can always carry them
/// all. An issuer can sign for as many keys as it likes, so without a limit one that went
/// bad could fill every member's memory and stop their syncs.
const MAX_HELD: usize = 16_000;
/// How many of those may come from other members passing them on. The rest is kept for
/// machines that connect and show theirs, which a flood passed on can't then keep out.
const MAX_RELAYED: usize = 12_000;
/// The biggest one taken, in bytes. Real ones are well under 1 KB, or a few with hundreds of
/// groups in them.
pub(crate) const MAX_CREDENTIAL: usize = 16 * 1024;
/// Bytes of credentials held at most, and how many of those passed on by others. Plenty for as
/// many as may be held of the usual size.
const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_RELAYED_BYTES: usize = 16 * 1024 * 1024;

/// Peers' verified credentials, by node.
pub struct CertCache {
    held: RwLock<Known>,
    /// Bumped whenever the credentials, the blocked keys or the signed rules change.
    changed: watch::Sender<u64>,
    /// Set when the network requires sign-in.
    sign_in: RwLock<Option<SignIn>>,
    /// Rules signed into the network policy for this machine, when it takes them.
    signed_rules: RwLock<Arc<Vec<AllowRule>>>,
    /// This machine's own credential, so rules can be checked for it as for a peer. Kept
    /// apart from `held`, which is what's known of others and passed on.
    own: RwLock<Own>,
    /// Keys the network key revoked for good.
    blocked: RwLock<HashSet<EndpointId>>,
}

/// A network's requirement that people sign in: from when, and at which auth services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignIn {
    /// Unix time it applies from.
    pub from: u64,
    /// The auth services' issuer certificates: only certificates signed under one of these
    /// count as signed in.
    pub auth: Vec<CertId>,
}

/// Whether a peer's user and groups count, which they don't when the network requires sign-in
/// and its credential isn't from an auth service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum People {
    Count,
    /// They count until this unix time, then not.
    CountUntil(u64),
    Ignored,
}

impl Default for CertCache {
    fn default() -> Self {
        Self {
            held: RwLock::default(),
            changed: watch::Sender::new(0),
            sign_in: RwLock::default(),
            signed_rules: RwLock::default(),
            own: RwLock::default(),
            blocked: RwLock::default(),
        }
    }
}

impl Debug for CertCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CertCache")
            .field(&self.read().len())
            .finish()
    }
}

impl CertCache {
    /// Verifies `credential` for `peer` and remembers it, unless the valid one held for
    /// `peer` should stay (see [`Credential::replaces`]).
    pub fn insert(
        &self,
        credential: Credential,
        source: Source,
        trust: &Trust<'_>,
        peer: &EndpointId,
        now: u64,
    ) -> Result<Identity, CertError> {
        let size = credential.size();
        if size > MAX_CREDENTIAL {
            return Err(CertError::TooLarge(size));
        }
        let verified = credential.verify(trust, peer, now)?;
        let identity = verified.identity.clone();
        let mut held = self.write();
        let keep_held = held.get(peer).is_some_and(|old| {
            old.valid_at(now) && !credential.replaces(&old.credential, source, trust.network)
        });
        if !keep_held {
            let (count, bytes) = match source {
                Source::Relayed => (MAX_RELAYED, MAX_RELAYED_BYTES),
                Source::Subject => (MAX_HELD, MAX_BYTES),
            };
            let full = |held: &Known| {
                let old = held.get(peer).map(|old| old.size);
                // One that takes the place of another as big always fits.
                if old.is_some_and(|old| old >= size) {
                    return false;
                }
                let sum: usize = held.values().map(|h| h.size).sum();
                let too_many = old.is_none() && held.len() >= count;
                too_many || sum - old.unwrap_or(0) + size > bytes
            };
            if full(&held) {
                held.retain(|_, old| old.valid_at(now));
                if full(&held) {
                    return Err(CertError::TooMany);
                }
            }
            held.insert(
                *peer,
                Held {
                    credential,
                    verified,
                    size,
                },
            );
            self.bump();
        }
        Ok(identity)
    }

    /// Runs `f` on `peer`'s identity, if it has a credential that counts at `now`: one that
    /// hasn't expired, and whose name its signer hasn't given to another key since.
    pub fn with_identity<T>(
        &self,
        peer: &EndpointId,
        now: u64,
        f: impl FnOnce(&Identity) -> T,
    ) -> Option<T> {
        let held = self.read();
        let own = self.own();
        let entry = counted(&held, &own, peer, now)?;
        Some(f(&entry.verified.identity))
    }

    /// Sets the signed rules this machine takes, after its own. Counts as a change, so
    /// connections are checked against them and the next check waits for the next to end.
    pub fn set_signed_rules(&self, rules: Vec<AllowRule>) {
        let mut held = self.signed_rules.write().expect("cert cache lock poisoned");
        let none_either_way = held.is_empty() && rules.is_empty();
        *held = Arc::new(rules);
        drop(held);
        if !none_either_way {
            self.bump();
        }
    }

    /// The signed rules this machine takes.
    pub fn signed_rules(&self) -> Arc<Vec<AllowRule>> {
        self.signed_rules
            .read()
            .expect("cert cache lock poisoned")
            .clone()
    }

    /// The soonest time after `now` that a signed rule ends or a credential runs out, when
    /// what a peer may do changes without anything new arriving.
    pub fn next_end(&self, now: u64) -> Option<u64> {
        let rules = self.signed_rules();
        let rule_ends = rules.iter().filter_map(|rule| rule.until);
        let held = self.read();
        let own = self.own();
        let credential_ends = held
            .values()
            .chain(own.iter().map(|(_, held)| held))
            .map(|held| held.verified.not_after.saturating_add(MAX_SKEW + 1));
        rule_ends
            .chain(credential_ends)
            .filter(|&end| end > now)
            .min()
    }

    /// Sets what the network requires of people, from its policy.
    pub fn set_sign_in(&self, sign_in: Option<SignIn>) {
        *self.sign_in.write().expect("cert cache lock poisoned") = sign_in;
    }

    /// Runs `f` on `peer`'s identity, whether its user and groups count, and a test of
    /// whether no other machine's credential has its name, if it has a credential that counts
    /// at `now` (see [`CertCache::with_identity`]).
    pub fn with_people<T>(
        &self,
        peer: &EndpointId,
        now: u64,
        f: impl FnOnce(&Identity, People, &dyn Fn() -> bool) -> T,
    ) -> Option<T> {
        let held = self.read();
        let own = self.own();
        let entry = counted(&held, &own, peer, now)?;
        let sign_in = self.sign_in.read().expect("cert cache lock poisoned");
        let people = people(sign_in.as_ref(), entry, now);
        let name = &entry.verified.identity.name;
        let unique_name = || {
            counting(held.named(&own, name), now)
                .iter()
                .all(|(node, _)| node == peer)
        };
        Some(f(&entry.verified.identity, people, &unique_name))
    }

    /// `peer`'s identity as rules see it: without user and groups when they don't
    /// count, as once the network requires sign-in and it hasn't signed in.
    pub fn counted_identity(&self, peer: &EndpointId, now: u64) -> Option<Identity> {
        self.with_people(peer, now, |identity, people, _| {
            let mut identity = identity.clone();
            if people == People::Ignored {
                identity.user = None;
                identity.groups.clear();
            }
            identity
        })
    }

    /// The other machines holding a credential that counts with name `name`. More than one
    /// means someone else claims the name too, as another issuer allowed any name can.
    pub fn find_name(&self, name: &str, now: u64) -> Vec<EndpointId> {
        let held = self.read();
        let own = self.own();
        counting(held.named(&own, name), now)
            .into_iter()
            .map(|(node, _)| node)
            .filter(|node| Some(*node) != me(&own))
            .collect()
    }

    /// Whether a machine other than `but` has a certificate that counts named `name`, this
    /// one included.
    pub fn name_taken(&self, name: &str, but: EndpointId, now: u64) -> bool {
        let held = self.read();
        let own = self.own();
        counting(held.named(&own, name), now)
            .iter()
            .any(|(node, _)| *node != but)
    }

    /// `peer`'s credential, for handing on to others.
    pub fn credential(&self, peer: &EndpointId) -> Option<Credential> {
        self.read().get(peer).map(|h| h.credential.clone())
    }

    /// `peer`'s tags, and when its credential was issued and ends, while it counts at `now`.
    pub fn standing(&self, peer: &EndpointId, now: u64) -> Option<Standing> {
        let held = self.read();
        let own = self.own();
        let entry = counted(&held, &own, peer, now)?;
        Some(Standing {
            tags: entry.verified.identity.tags.clone(),
            issued: entry.credential.issued(),
            expires: entry.verified.not_after,
        })
    }

    /// When `peer`'s credential ends.
    pub fn not_after(&self, peer: &EndpointId) -> Option<u64> {
        self.read().get(peer).map(|h| h.verified.not_after)
    }

    /// Every credential held, for saving and handing on.
    pub fn credentials(&self) -> Vec<Credential> {
        self.read().values().map(|h| h.credential.clone()).collect()
    }

    /// Other nodes with a credential that counts at `now`, and their identities.
    pub fn members(&self, now: u64) -> Vec<(EndpointId, Identity)> {
        let held = self.read();
        let own = self.own();
        let me = me(&own);
        identities(counting(held.with_own(&own), now))
            .filter(|(node, _)| Some(*node) != me)
            .collect()
    }

    /// Other machines whose credential matches any of `from` at `now`, with their names, the
    /// same way rules match them.
    pub fn matching(&self, from: &[Selector], now: u64) -> Vec<(EndpointId, String)> {
        let held = self.read();
        let own = self.own();
        let sign_in = self.sign_in.read().expect("cert cache lock poisoned");
        let me = me(&own);
        let everyone = counting(held.with_own(&own), now);
        let mut holders: HashMap<&str, usize> = HashMap::new();
        for (_, h) in &everyone {
            *holders
                .entry(h.verified.identity.name.as_str())
                .or_default() += 1;
        }
        everyone
            .iter()
            .filter(|(node, _)| Some(*node) != me)
            .filter_map(|(peer, h)| {
                let identity = &h.verified.identity;
                let count = people(sign_in.as_ref(), h, now) != People::Ignored;
                let unique_name = || holders[identity.name.as_str()] == 1;
                from.iter()
                    .any(|s| s.matches(peer, identity, count, &unique_name))
                    .then(|| (*peer, identity.name.clone()))
            })
            .collect()
    }

    /// [`CertCache::members`], and this node when its own credential counts.
    pub fn members_and_own(&self, now: u64) -> Vec<(EndpointId, Identity)> {
        let held = self.read();
        let own = self.own();
        identities(counting(held.with_own(&own), now)).collect()
    }

    /// Notified with a new version whenever credentials, blocked keys or signed rules change.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Forgets every credential known of others, and which keys are blocked. This machine's
    /// own credential stays.
    pub fn clear(&self) {
        let unblocked = self.set_blocked(HashSet::new());
        let mut held = self.write();
        if unblocked || !held.is_empty() {
            held.clear();
            self.bump();
        }
    }

    /// Whether the network key revoked `peer` for good, so nothing may let it in, a
    /// `[[peer]]` entry included.
    pub fn is_blocked(&self, peer: &EndpointId) -> bool {
        self.blocked
            .read()
            .expect("cert cache lock poisoned")
            .contains(peer)
    }

    /// Returns whether that changed anything.
    fn set_blocked(&self, keys: HashSet<EndpointId>) -> bool {
        let mut blocked = self.blocked.write().expect("cert cache lock poisoned");
        let changed = *blocked != keys;
        *blocked = keys;
        changed
    }

    /// Drops credentials that have run out, so they stop being passed around. Returns
    /// whether any were.
    pub fn drop_expired(&self, now: u64) -> bool {
        let mut held = self.write();
        let before = held.len();
        held.retain(|_, h| h.valid_at(now));
        let dropped = held.len() != before;
        if dropped {
            self.bump();
        }
        dropped
    }

    /// Drops credentials that no longer verify and blocks the keys revoked for good, after a
    /// revocation list or the network changed.
    pub fn revalidate(&self, trust: &Trust<'_>, now: u64) {
        let blocked_changed = self.set_blocked(trust.revocations.for_good().collect());
        self.own
            .write()
            .expect("cert cache lock poisoned")
            .take_if(|(me, h)| h.credential.verify(trust, me, now).is_err());
        let mut held = self.write();
        let before = held.len();
        held.retain(|peer, h| h.credential.verify(trust, peer, now).is_ok());
        if blocked_changed || held.len() != before {
            self.bump();
        }
    }

    fn bump(&self) {
        self.changed.send_modify(|version| *version += 1);
    }

    fn read(&self) -> RwLockReadGuard<'_, Known> {
        self.held.read().expect("cert cache lock poisoned")
    }

    fn write(&self) -> RwLockWriteGuard<'_, Known> {
        self.held.write().expect("cert cache lock poisoned")
    }

    /// Sets this machine's own credential, `me`'s, or forgets it. One that doesn't verify
    /// is forgotten too, and the error returned.
    pub fn set_own(
        &self,
        credential: Option<Credential>,
        trust: &Trust<'_>,
        me: &EndpointId,
        now: u64,
    ) -> Result<(), CertError> {
        let mut own = self.own.write().expect("cert cache lock poisoned");
        *own = None;
        if let Some(credential) = credential {
            let verified = credential.verify(trust, me, now)?;
            let size = credential.size();
            *own = Some((
                *me,
                Held {
                    credential,
                    verified,
                    size,
                },
            ));
        }
        Ok(())
    }

    /// Forgets this machine's own credential, as when it leaves the network.
    pub fn clear_own(&self) {
        *self.own.write().expect("cert cache lock poisoned") = None;
    }

    /// Taken after [`CertCache::read`] where both are needed: in two orders they can lock up.
    fn own(&self) -> RwLockReadGuard<'_, Own> {
        self.own.read().expect("cert cache lock poisoned")
    }
}

/// What's held for `peer`: a credential known of another machine, or this machine's own.
fn entry<'a>(held: &'a Known, own: &'a Own, peer: &EndpointId) -> Option<&'a Held> {
    held.get(peer)
        .or_else(|| own.as_ref().filter(|(me, _)| me == peer).map(|(_, h)| h))
}

/// What's held for `peer`, if it counts at `now` (see [`counting`]).
fn counted<'a>(held: &'a Known, own: &'a Own, peer: &EndpointId, now: u64) -> Option<&'a Held> {
    let entry = entry(held, own, peer).filter(|h| h.valid_at(now))?;
    let name = &entry.verified.identity.name;
    if name.is_empty() {
        return Some(entry);
    }
    let issued = entry.credential.issued();
    let signer = entry.credential.signer();
    let superseded = held.named(own, name).any(|(_, h)| {
        h.credential.issued() > issued && h.valid_at(now) && h.credential.signer() == signer
    });
    (!superseded).then_some(entry)
}

fn people(sign_in: Option<&SignIn>, entry: &Held, now: u64) -> People {
    let signed_in = |sign_in: &SignIn| {
        entry
            .verified
            .issued_under
            .is_some_and(|id| sign_in.auth.contains(&id))
    };
    match sign_in {
        None => People::Count,
        Some(sign_in) if signed_in(sign_in) => People::Count,
        Some(sign_in) if now < sign_in.from => People::CountUntil(sign_in.from),
        Some(_) => People::Ignored,
    }
}

/// Those of `every` that count at `now`: valid, and issued last of those with the same name
/// from the same signer (all of them, when issued in the same second). An issuer that gives a
/// name to a new key, as when a machine was reinstalled, so takes it from the old key, which
/// then counts for nothing until its certificate runs out.
fn counting<'a>(
    every: impl Iterator<Item = (EndpointId, &'a Held)>,
    now: u64,
) -> Vec<(EndpointId, &'a Held)> {
    let mut unnamed = Vec::new();
    let mut newest: HashMap<(&str, EndpointId), Vec<(EndpointId, &Held)>> = HashMap::new();
    for (node, h) in every.filter(|(_, h)| h.valid_at(now)) {
        let name = h.verified.identity.name.as_str();
        if name.is_empty() {
            unnamed.push((node, h));
            continue;
        }
        let kept = newest.entry((name, h.credential.signer())).or_default();
        let kept_issued = kept.first().map(|(_, k)| k.credential.issued());
        match kept_issued.map(|issued| h.credential.issued().cmp(&issued)) {
            Some(Ordering::Less) => {}
            Some(Ordering::Equal) => kept.push((node, h)),
            Some(Ordering::Greater) | None => *kept = vec![(node, h)],
        }
    }
    unnamed.extend(newest.into_values().flatten());
    unnamed
}

fn identities(counting: Vec<(EndpointId, &Held)>) -> impl Iterator<Item = (EndpointId, Identity)> {
    counting
        .into_iter()
        .map(|(node, h)| (node, h.verified.identity.clone()))
}

/// This machine's node, when it has a credential.
fn me(own: &Own) -> Option<EndpointId> {
    own.as_ref().map(|(me, _)| *me)
}

impl Selector {
    /// Whether this matches `peer`, with `identity` from its credential. Users and groups only
    /// match when `people` count, and names only when `unique_name` says no other machine holds
    /// the same one, so an issuer allowed any name can't pose as another.
    pub(crate) fn matches(
        &self,
        peer: &EndpointId,
        identity: &Identity,
        people: bool,
        unique_name: &dyn Fn() -> bool,
    ) -> bool {
        match self {
            Selector::Tag(tag) => identity.tags.contains(tag),
            Selector::Group(group) => people && identity.groups.contains(group),
            Selector::User(user) => people && identity.user.as_ref() == Some(user),
            Selector::Name(name) => identity.name == *name && unique_name(),
            Selector::Node(node) => node == peer,
            Selector::Member => true,
        }
    }
}

static WOULD_REFUSE: LazyLock<audit::Throttle> = LazyLock::new(audit::Throttle::default);

/// Grants caps by `[[allow]]` rules, this machine's own and then any signed ones it takes,
/// matched against peers' verified certificates. Any peer with a valid certificate is a
/// member; caps need a matching rule.
#[derive(Debug)]
pub struct CertPolicy {
    rules: Vec<AllowRule>,
    expose: Vec<ExposeRule>,
    routes: Vec<IpNet>,
    certs: Arc<CertCache>,
}

impl CertPolicy {
    pub fn from_config(config: &Config, certs: Arc<CertCache>) -> Self {
        Self {
            rules: config.allow.clone(),
            expose: config.expose.forward.clone(),
            routes: config.expose.routes.clone(),
            certs,
        }
    }

    /// This machine's own rules, then the signed ones, less those that have ended.
    fn in_force<'a>(
        &'a self,
        signed: &'a [AllowRule],
        now: u64,
    ) -> impl Iterator<Item = &'a AllowRule> {
        self.rules
            .iter()
            .chain(signed)
            .filter(move |rule| rule.in_force(now))
    }
}

impl Policy for CertPolicy {
    fn is_member(&self, peer: &EndpointId) -> bool {
        self.certs
            .with_identity(peer, cert::now(), |_| ())
            .is_some()
    }

    fn authorize(&self, peer: &EndpointId, cap: &Capability) -> bool {
        let signed = self.certs.signed_rules();
        let now = cert::now();
        self.certs
            .with_people(peer, now, |identity, people, unique_name| {
                let allowed = |count: bool| {
                    let has = |test: &dyn Fn(&CapName) -> bool| {
                        self.in_force(&signed, now).any(|rule| {
                            rule.caps.iter().any(test)
                                && rule
                                    .from
                                    .iter()
                                    .any(|s| s.matches(peer, identity, count, unique_name))
                        })
                    };
                    grants(has, cap, &self.expose, &self.routes)
                };
                match people {
                    People::Count => allowed(true),
                    People::Ignored => allowed(false),
                    People::CountUntil(from) => {
                        let allowed_now = allowed(true);
                        if allowed_now && !allowed(false) && WOULD_REFUSE.allow(peer) {
                            tracing::warn!(
                                target: audit::TARGET,
                                event = "policy.would_refuse",
                                %peer,
                                ?cap,
                                from,
                                "allowed, but won't be once sign-in is required"
                            );
                        }
                        allowed_now
                    }
                }
            })
            .unwrap_or(false)
    }

    fn users(&self, peer: &EndpointId, cap: &Capability) -> Vec<String> {
        let signed = self.certs.signed_rules();
        let now = cert::now();
        self.certs
            .with_people(peer, now, |identity, people, unique_name| {
                let count = people != People::Ignored;
                let matching = self
                    .in_force(&signed, now)
                    .filter(|rule| {
                        rule.from
                            .iter()
                            .any(|s| s.matches(peer, identity, count, unique_name))
                    })
                    .map(|rule| (&rule.caps[..], &rule.users[..]));
                users_granted(matching, cap)
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    fn node() -> EndpointId {
        SecretKey::generate().public()
    }

    fn policy(entries: &[(EndpointId, &str)]) -> AllowlistPolicy {
        policy_exposing(entries, r#"["127.0.0.1:22"]"#)
    }

    fn policy_exposing(entries: &[(EndpointId, &str)], expose: &str) -> AllowlistPolicy {
        let mut toml: String = entries
            .iter()
            .enumerate()
            .map(|(i, (node, caps))| {
                format!("[[peer]]\nname = \"p{i}\"\nnode = \"{node}\"\ncaps = {caps}\n")
            })
            .collect();
        toml.push_str(&format!("[expose]\nforward = {expose}\n"));
        AllowlistPolicy::from_config(&Config::parse(&toml).unwrap())
    }

    fn fwd() -> Capability {
        Capability::Forward("127.0.0.1:22".parse().unwrap())
    }

    #[test]
    fn peer_entries_list_users() {
        let (ops, other) = (node(), node());
        let toml = format!(
            "[[peer]]\nname = \"ops\"\nnode = \"{ops}\"\ncaps = [\"exec\"]\nas = [\"deploy\"]\n\
             [[peer]]\nname = \"other\"\nnode = \"{other}\"\ncaps = [\"exec\"]\n"
        );
        let p = AllowlistPolicy::from_config(&Config::parse(&toml).unwrap());
        assert_eq!(p.users(&ops, &Capability::Exec), ["deploy"]);
        assert!(p.users(&ops, &Capability::Shell).is_empty(), "exec only");
        assert!(p.users(&other, &Capability::Exec).is_empty());
        assert!(p.users(&node(), &Capability::Exec).is_empty());
    }

    #[test]
    fn a_service_cap_grants_that_service_and_star_grants_all() {
        let (one, all) = (node(), node());
        let p = policy(&[(one, r#"["service:grafana"]"#), (all, r#"["service:*"]"#)]);
        let service = |name: &str| Capability::Service(name.into());
        assert!(p.authorize(&one, &service("grafana")));
        assert!(!p.authorize(&one, &service("db")));
        assert!(!p.authorize(&one, &Capability::Shell));
        assert!(p.authorize(&all, &service("grafana")) && p.authorize(&all, &service("db")));
    }

    #[test]
    fn unknown_peer_is_denied_everything() {
        let p = policy(&[(node(), r#"["shell", "forward"]"#)]);
        let stranger = node();
        assert!(!p.is_member(&stranger));
        assert!(!p.authorize(&stranger, &Capability::Shell));
        assert!(!p.authorize(&stranger, &fwd()));
    }

    #[test]
    fn peer_without_caps_is_member_but_not_authorized() {
        let n = node();
        let p = policy(&[(n, "[]")]);
        assert!(p.is_member(&n));
        assert!(!p.authorize(&n, &Capability::Shell));
        assert!(!p.authorize(&n, &fwd()));
    }

    #[test]
    fn shell_only() {
        let n = node();
        let p = policy(&[(n, r#"["shell"]"#)]);
        assert!(p.authorize(&n, &Capability::Shell));
        assert!(!p.authorize(&n, &fwd()));
    }

    #[test]
    fn exec_is_granted_by_exec_or_shell() {
        let (e, s, f) = (node(), node(), node());
        let p = policy(&[
            (e, r#"["exec"]"#),
            (s, r#"["shell"]"#),
            (f, r#"["forward"]"#),
        ]);
        assert!(p.authorize(&e, &Capability::Exec));
        assert!(!p.authorize(&e, &Capability::Shell));
        assert!(p.authorize(&s, &Capability::Exec));
        assert!(!p.authorize(&f, &Capability::Exec));
    }

    #[test]
    fn forward_only() {
        let n = node();
        let p = policy(&[(n, r#"["forward"]"#)]);
        assert!(!p.authorize(&n, &Capability::Shell));
        assert!(p.authorize(&n, &fwd()));
    }

    #[test]
    fn tun_and_routes_need_the_tun_cap() {
        let n = node();
        let p = policy(&[(n, r#"["shell", "forward"]"#)]);
        assert!(!p.authorize(&n, &Capability::Tun));
        assert!(!p.authorize(&n, &Capability::Route("10.0.0.0/8".parse().unwrap())));
    }

    #[test]
    fn caps_are_per_peer() {
        let (a, b) = (node(), node());
        let p = policy(&[(a, r#"["shell"]"#), (b, r#"["forward"]"#)]);
        assert!(p.authorize(&a, &Capability::Shell));
        assert!(!p.authorize(&b, &Capability::Shell));
    }

    #[test]
    fn forward_needs_cap_and_matching_expose_rule() {
        let (fwd_peer, shell_peer) = (node(), node());
        let p = policy_exposing(
            &[(fwd_peer, r#"["forward"]"#), (shell_peer, r#"["shell"]"#)],
            r#"["127.0.0.1:8250", "10.0.0.0/8"]"#,
        );
        let to = |s: &str| Capability::Forward(s.parse().unwrap());
        assert!(p.authorize(&fwd_peer, &to("127.0.0.1:8250")));
        assert!(p.authorize(&fwd_peer, &to("10.1.2.3:443")));
        assert!(!p.authorize(&fwd_peer, &to("127.0.0.1:8251")));
        assert!(!p.authorize(&fwd_peer, &to("192.168.1.1:80")));
        assert!(!p.authorize(&shell_peer, &to("127.0.0.1:8250")));
    }

    #[test]
    fn nothing_is_exposed_by_default() {
        let n = node();
        let p = policy_exposing(&[(n, r#"["forward"]"#)], "[]");
        assert!(!p.authorize(&n, &Capability::Forward("127.0.0.1:22".parse().unwrap())));
    }

    #[test]
    fn routes_need_tun_cap_and_an_exposed_route() {
        let (tun, shell) = (node(), node());
        let config = Config::parse(&format!(
            "[[peer]]\nname = \"t\"\nnode = \"{tun}\"\ncaps = [\"tun\"]\n\
             [[peer]]\nname = \"s\"\nnode = \"{shell}\"\ncaps = [\"shell\"]\n\
             [expose]\nroutes = [\"192.168.1.0/24\"]"
        ))
        .unwrap();
        let p = AllowlistPolicy::from_config(&config);
        let route = |s: &str| Capability::Route(s.parse().unwrap());
        assert!(p.authorize(&tun, &Capability::Tun));
        assert!(p.authorize(&tun, &route("192.168.1.10/32")));
        assert!(p.authorize(&tun, &route("192.168.1.0/25")));
        assert!(!p.authorize(&tun, &route("192.168.0.0/16")));
        assert!(!p.authorize(&tun, &route("10.0.0.1/32")));
        assert!(!p.authorize(&shell, &Capability::Tun));
        assert!(!p.authorize(&shell, &route("192.168.1.10/32")));

        // Exposing everything still leaves out metadata and link-local addresses.
        let everything = Config::parse(&format!(
            "[[peer]]\nname = \"t\"\nnode = \"{tun}\"\ncaps = [\"tun\"]\n\
             [expose]\nroutes = [\"0.0.0.0/0\", \"169.254.10.0/24\"]"
        ))
        .unwrap();
        let p = AllowlistPolicy::from_config(&everything);
        assert!(p.authorize(&tun, &route("93.184.215.14/32")));
        assert!(!p.authorize(&tun, &route("169.254.169.254/32")));
        assert!(!p.authorize(&tun, &route("100.100.100.200/32")));
        assert!(p.authorize(&tun, &route("169.254.10.7/32")));
    }

    mod certs {
        use super::*;
        use crate::cert::{
            Cert, CertBody, Chain, Claims, IssuerLimits, Member, RevocationBody, RevocationList,
            Revocations, Revoked,
        };
        use crate::network::NetworkId;

        struct Net {
            key: SecretKey,
            id: NetworkId,
            certs: Arc<CertCache>,
        }

        impl Net {
            fn trust<'a>(&'a self, revocations: &'a Revocations) -> Trust<'a> {
                Trust {
                    network: &self.id,
                    revocations,
                }
            }
        }

        fn net() -> Net {
            let key = SecretKey::generate();
            let id = NetworkId::new(key.public());
            Net {
                key,
                id,
                certs: Arc::default(),
            }
        }

        fn chain(net: &Net, node: EndpointId, member: Member, not_before: u64, ttl: u64) -> Chain {
            let body = CertBody::new(
                net.id,
                net.key.public(),
                node,
                not_before,
                ttl,
                Claims::Member(member),
            );
            Chain {
                member: Cert::sign(body, &net.key).unwrap(),
                issuer: None,
            }
        }

        /// A node holding a day-long cert with `member`'s claims, verified into the cache.
        fn admit(net: &Net, member: Member) -> EndpointId {
            let node = node();
            let now = cert::now();
            let chain = chain(net, node, member, now - 60, 86_400);
            let revocations = Revocations::new(net.id);
            net.certs
                .insert(
                    Credential::Chain(chain),
                    Source::Subject,
                    &net.trust(&revocations),
                    &node,
                    now,
                )
                .unwrap();
            node
        }

        /// A node holding a cert with `member`'s claims from a new issuer allowed any name, as
        /// someone else claiming a name would.
        fn admit_elsewhere(net: &Net, member: Member) -> EndpointId {
            let node = node();
            let now = cert::now();
            let chain = issued_by(net, &SecretKey::generate(), "*", node, member, now - 60);
            insert(net, chain, node, now);
            node
        }

        fn insert(net: &Net, chain: Chain, node: EndpointId, now: u64) {
            let revocations = Revocations::new(net.id);
            net.certs
                .insert(
                    Credential::Chain(chain),
                    Source::Subject,
                    &net.trust(&revocations),
                    &node,
                    now,
                )
                .unwrap();
        }

        fn policy(net: &Net, rules: &str) -> CertPolicy {
            let config = Config::parse(&format!(
                "[network]\nid = \"{}\"\n{rules}\n[expose]\nforward = [\"127.0.0.1:22\"]\nroutes = [\"192.168.1.0/24\"]\n",
                net.id
            ))
            .unwrap();
            CertPolicy::from_config(&config, net.certs.clone())
        }

        fn tagged(tags: &[&str]) -> Member {
            Member {
                name: "n".into(),
                tags: tags.iter().map(|t| t.to_string()).collect(),
                ..Member::default()
            }
        }

        #[test]
        fn the_chain_issued_last_wins_and_changes_are_announced() {
            let net = net();
            let key = SecretKey::generate();
            let node = key.public();
            let revocations = Revocations::new(net.id);
            let now = cert::now();
            let mut changes = net.certs.changes();
            let named = |name: &str| Member {
                name: name.into(),
                ..Member::default()
            };
            let newer = chain(&net, node, named("new"), now - 10, 3_600);
            let older = chain(&net, node, named("old"), now - 20, 3_600);

            net.certs
                .insert(
                    Credential::Chain(newer.clone()),
                    Source::Subject,
                    &net.trust(&revocations),
                    &node,
                    now,
                )
                .unwrap();
            assert!(changes.has_changed().unwrap());
            changes.mark_unchanged();
            net.certs
                .insert(
                    Credential::Chain(older),
                    Source::Subject,
                    &net.trust(&revocations),
                    &node,
                    now,
                )
                .unwrap();
            net.certs
                .insert(
                    Credential::Chain(newer),
                    Source::Subject,
                    &net.trust(&revocations),
                    &node,
                    now,
                )
                .unwrap();
            assert!(!changes.has_changed().unwrap());
            assert_eq!(net.certs.find_name("new", now), [node]);

            net.certs.clear();
            assert!(changes.has_changed().unwrap());
        }

        #[test]
        fn of_two_chains_issued_together_every_node_keeps_the_same() {
            let net = net();
            let node = SecretKey::generate().public();
            let revocations = Revocations::new(net.id);
            let now = cert::now();
            let named = |name: &str| Member {
                name: name.into(),
                ..Member::default()
            };
            let a = Credential::Chain(chain(&net, node, named("a"), now - 10, 3_600));
            let b = Credential::Chain(chain(&net, node, named("b"), now - 10, 3_600));
            let kept = |first: &Credential, second: &Credential| {
                net.certs.clear();
                for credential in [first, second] {
                    let trust = net.trust(&revocations);
                    net.certs
                        .insert(credential.clone(), Source::Subject, &trust, &node, now)
                        .unwrap();
                }
                net.certs.credential(&node).unwrap()
            };
            assert_eq!(kept(&a, &b), kept(&b, &a));
        }

        /// A chain for `node` named `ci-x`, signed by an issuer limited to `ci-*`.
        fn from_issuer(net: &Net, issuer: &SecretKey, node: EndpointId, not_before: u64) -> Chain {
            let member = Member {
                name: "ci-x".into(),
                ..Member::default()
            };
            issued_by(net, issuer, "ci-*", node, member, not_before)
        }

        /// A chain for `node` with `member`'s claims, valid for an hour, signed by an issuer
        /// allowed the names `names` and any tags.
        fn issued_by(
            net: &Net,
            issuer: &SecretKey,
            names: &str,
            node: EndpointId,
            member: Member,
            not_before: u64,
        ) -> Chain {
            let limits = IssuerLimits {
                max_ttl: 86_400,
                names: vec![names.into()],
                tags: vec!["*".into()],
                ..IssuerLimits::default()
            };
            let issuer_body = CertBody::new(
                net.id,
                net.key.public(),
                issuer.public(),
                not_before,
                86_400,
                Claims::Issuer(limits),
            );
            let body = CertBody::new(
                net.id,
                issuer.public(),
                node,
                not_before,
                3_600,
                Claims::Member(member),
            );
            Chain {
                member: Cert::sign(body, issuer).unwrap(),
                issuer: Some(Cert::sign(issuer_body, &net.key).unwrap()),
            }
        }

        #[test]
        fn another_issuer_cannot_take_over_a_node_through_others() {
            let (net, ci) = (net(), SecretKey::generate());
            let node = node();
            let now = cert::now();
            let revocations = Revocations::new(net.id);
            let trust = net.trust(&revocations);
            let held =
                || Credential::Chain(chain(&net, node, tagged(&["server"]), now - 60, 3_600));
            let take = |credential: Chain, source| {
                net.certs.clear();
                net.certs
                    .insert(held(), Source::Subject, &trust, &node, now)
                    .unwrap();
                net.certs
                    .insert(Credential::Chain(credential), source, &trust, &node, now)
                    .unwrap();
                net.certs.credential(&node).unwrap() != held()
            };
            let forged = || from_issuer(&net, &ci, node, now - 10);
            // Passed on by others: refused, though newer.
            assert!(!take(forged(), Source::Relayed));
            // From the node itself, it's the node's choice.
            assert!(take(forged(), Source::Subject));
            // The same signer, or the network key, may replace it through others.
            assert!(take(
                chain(&net, node, tagged(&[]), now - 10, 3_600),
                Source::Relayed
            ));
            // But not with an older one.
            assert!(!take(
                chain(&net, node, tagged(&[]), now - 90, 3_600),
                Source::Relayed
            ));
        }

        #[test]
        fn an_issuers_newer_chain_replaces_its_own_through_others() {
            let (net, ci) = (net(), SecretKey::generate());
            let node = node();
            let now = cert::now();
            let revocations = Revocations::new(net.id);
            let trust = net.trust(&revocations);
            let older = Credential::Chain(from_issuer(&net, &ci, node, now - 60));
            let newer = Credential::Chain(from_issuer(&net, &ci, node, now - 10));
            net.certs
                .insert(older, Source::Subject, &trust, &node, now)
                .unwrap();
            net.certs
                .insert(newer.clone(), Source::Relayed, &trust, &node, now)
                .unwrap();
            assert_eq!(net.certs.credential(&node), Some(newer));
        }

        #[test]
        fn an_expired_chain_is_replaced_by_any_valid_one() {
            let (net, ci) = (net(), SecretKey::generate());
            let node = node();
            let now = cert::now();
            let revocations = Revocations::new(net.id);
            let trust = net.trust(&revocations);
            let expired = Credential::Chain(chain(&net, node, tagged(&[]), now - 7_200, 3_600));
            net.certs
                .insert(expired, Source::Subject, &trust, &node, now - 4_000)
                .unwrap();
            let other = Credential::Chain(from_issuer(&net, &ci, node, now - 10));
            net.certs
                .insert(other.clone(), Source::Relayed, &trust, &node, now)
                .unwrap();
            assert_eq!(net.certs.credential(&node), Some(other));
        }

        #[test]
        fn once_sign_in_is_required_only_signed_in_people_count() {
            let net = net();
            let p = policy(
                &net,
                "[[allow]]\nfrom = [\"group:eng\"]\ncaps = [\"exec\"]\n\
                 [[allow]]\nfrom = [\"tag:server\"]\ncaps = [\"tun\"]",
            );
            let member = Member {
                groups: vec!["eng".into()],
                ..tagged(&["server"])
            };
            let now = cert::now();
            // Signed under an issuer certificate, as a sign-in at an auth service is.
            let (auth_key, peer) = (SecretKey::generate(), node());
            let limits = IssuerLimits {
                max_ttl: 86_400,
                names: vec!["*".into()],
                tags: vec!["server".into()],
                groups: vec!["eng".into()],
                ..IssuerLimits::default()
            };
            let issuer_cert = |key: &SecretKey| {
                let body = CertBody::new(
                    net.id,
                    net.key.public(),
                    key.public(),
                    now - 60,
                    86_400,
                    Claims::Issuer(limits.clone()),
                );
                Cert::sign(body, &net.key).unwrap()
            };
            let issuer = issuer_cert(&auth_key);
            let body = CertBody::new(
                net.id,
                auth_key.public(),
                peer,
                now - 60,
                3_600,
                Claims::Member(member),
            );
            let chain = Chain {
                member: Cert::sign(body, &auth_key).unwrap(),
                issuer: Some(issuer.clone()),
            };
            let revocations = Revocations::new(net.id);
            net.certs
                .insert(
                    Credential::Chain(chain),
                    Source::Subject,
                    &net.trust(&revocations),
                    &peer,
                    now,
                )
                .unwrap();
            let require = |from, auth| net.certs.set_sign_in(Some(SignIn { from, auth }));

            // Not under an auth service's certificate: groups stop counting, tags don't.
            let unrelated = issuer_cert(&SecretKey::generate()).id();
            require(now - 1, vec![unrelated]);
            assert!(!p.authorize(&peer, &Capability::Exec));
            assert!(p.authorize(&peer, &Capability::Tun));
            let shown = net.certs.counted_identity(&peer, now).unwrap();
            assert!(shown.groups.is_empty() && shown.user.is_none(), "{shown:?}");
            assert!(!shown.tags.is_empty());

            // Before the date they still count.
            require(now + 3_600, vec![unrelated]);
            assert!(p.authorize(&peer, &Capability::Exec));
            assert!(
                !net.certs
                    .counted_identity(&peer, now)
                    .unwrap()
                    .groups
                    .is_empty()
            );

            // A credential from an auth service counts.
            require(now - 1, vec![issuer.id()]);
            assert!(p.authorize(&peer, &Capability::Exec));
            assert!(
                !net.certs
                    .counted_identity(&peer, now)
                    .unwrap()
                    .groups
                    .is_empty()
            );

            net.certs.set_sign_in(None);
            assert!(p.authorize(&peer, &Capability::Exec));
        }

        #[test]
        fn member_matches_anyone_with_a_certificate() {
            let net = net();
            let p = policy(
                &net,
                "[[allow]]\nfrom = [\"member\"]\ncaps = [\"service:status\"]",
            );
            let status = Capability::Service("status".into());
            assert!(p.authorize(&admit(&net, tagged(&[])), &status));
            assert!(!p.authorize(&admit(&net, tagged(&[])), &Capability::Shell));
            assert!(!p.authorize(&node(), &status), "no certificate");
        }

        #[test]
        fn a_name_rule_matches_nobody_while_two_machines_hold_the_name() {
            let net = net();
            let p = policy(&net, "[[allow]]\nfrom = [\"name:n\"]\ncaps = [\"exec\"]");
            let real = admit(&net, tagged(&[]));
            assert!(p.authorize(&real, &Capability::Exec));
            let impostor = admit_elsewhere(&net, tagged(&[]));
            assert!(!p.authorize(&impostor, &Capability::Exec));
            assert!(!p.authorize(&real, &Capability::Exec));
        }

        #[test]
        fn a_name_rule_doesnt_match_another_machine_with_this_ones_name() {
            let net = net();
            let p = policy(&net, "[[allow]]\nfrom = [\"name:n\"]\ncaps = [\"exec\"]");
            let now = cert::now();
            let me = node();
            net.certs
                .set_own(
                    Some(Credential::Chain(chain(
                        &net,
                        me,
                        tagged(&[]),
                        now - 60,
                        86_400,
                    ))),
                    &net.trust(&Revocations::new(net.id)),
                    &me,
                    now,
                )
                .unwrap();
            assert!(p.authorize(&me, &Capability::Exec));

            let impostor = admit_elsewhere(&net, tagged(&[]));
            assert!(!p.authorize(&impostor, &Capability::Exec));
            assert!(!p.authorize(&me, &Capability::Exec));
            let by_name = [Selector::Name("n".into())];
            assert!(net.certs.matching(&by_name, now).is_empty());
        }

        #[test]
        fn find_name_returns_every_holder() {
            let net = net();
            let real = admit(&net, tagged(&[]));
            assert_eq!(net.certs.find_name("n", cert::now()), [real]);
            let impostor = admit_elsewhere(&net, tagged(&[]));
            let mut holders = net.certs.find_name("n", cert::now());
            holders.sort();
            let mut both = [real, impostor];
            both.sort();
            assert_eq!(holders, both);
        }

        #[test]
        fn matching_finds_machines_as_rules_would() {
            let net = net();
            let cp = admit(&net, tagged(&["cp"]));
            admit_elsewhere(&net, tagged(&["laptop"]));
            let now = cert::now();
            let tag = [Selector::Tag("cp".into())];
            assert_eq!(net.certs.matching(&tag, now), [(cp, "n".to_string())]);
            assert!(net.certs.matching(&tag, now + 2 * 86_400).is_empty());
            // A name two machines hold matches neither, so nobody can step in by claiming it.
            assert!(
                net.certs
                    .matching(&[Selector::Name("n".into())], now)
                    .is_empty()
            );
        }

        #[test]
        fn a_name_its_signer_gives_a_new_key_leaves_the_old_key_nothing() {
            let net = net();
            let p = policy(
                &net,
                "[[allow]]\nfrom = [\"tag:server\"]\ncaps = [\"exec\"]\n\
                 [[allow]]\nfrom = [\"name:n\"]\ncaps = [\"shell\"]",
            );
            let now = cert::now();
            let (old, new) = (node(), node());
            let server = || tagged(&["server"]);
            insert(
                &net,
                chain(&net, old, server(), now - 600, 86_400),
                old,
                now,
            );
            assert!(p.authorize(&old, &Capability::Shell));

            insert(&net, chain(&net, new, server(), now - 60, 86_400), new, now);
            assert!(p.authorize(&new, &Capability::Exec));
            assert!(p.authorize(&new, &Capability::Shell));
            assert!(!p.is_member(&old));
            assert!(!p.authorize(&old, &Capability::Exec));
            assert_eq!(net.certs.find_name("n", now), [new]);
            let members: Vec<_> = net.certs.members(now).into_iter().map(|(n, _)| n).collect();
            assert_eq!(members, [new]);
            assert!(net.certs.standing(&old, now).is_none());
            // Still passed on, so every member comes to the same answer.
            assert!(net.certs.credential(&old).is_some());
        }

        #[test]
        fn the_old_key_counts_again_if_the_newer_certificate_runs_out_first() {
            let net = net();
            let now = cert::now();
            let (old, new) = (node(), node());
            insert(
                &net,
                chain(&net, old, tagged(&[]), now - 600, 86_400),
                old,
                now,
            );
            insert(&net, chain(&net, new, tagged(&[]), now - 60, 600), new, now);
            assert_eq!(net.certs.find_name("n", now), [new]);
            assert_eq!(net.certs.find_name("n", now + 3_600), [old]);
        }

        /// Names are looked up in an index, which has to follow what's held.
        #[test]
        fn a_machine_is_found_by_the_name_it_has_now() {
            let net = net();
            let now = cert::now();
            let named = |name: &str| Member {
                name: name.into(),
                ..Member::default()
            };
            let machine = node();
            let put = |name, not_before, ttl| {
                let chain = chain(&net, machine, named(name), not_before, ttl);
                insert(&net, chain, machine, now);
            };
            put("vega", now - 600, 86_400);
            put("altair", now - 300, 600);
            assert!(net.certs.find_name("vega", now).is_empty());
            assert_eq!(net.certs.find_name("altair", now), [machine]);

            let later = now + 3_600;
            assert!(net.certs.drop_expired(later));
            assert!(net.certs.find_name("altair", now).is_empty());
            assert!(net.certs.read().by_name.is_empty());

            put("vega", now - 60, 86_400);
            assert_eq!(net.certs.find_name("vega", now), [machine]);
            net.certs.clear();
            assert!(net.certs.find_name("vega", now).is_empty());
            assert!(net.certs.read().by_name.is_empty());
        }

        #[test]
        fn a_name_signed_twice_in_the_same_second_is_held_by_both() {
            let net = net();
            let now = cert::now();
            let (a, b) = (node(), node());
            insert(&net, chain(&net, a, tagged(&[]), now - 60, 86_400), a, now);
            insert(&net, chain(&net, b, tagged(&[]), now - 60, 86_400), b, now);
            let mut holders = net.certs.find_name("n", now);
            holders.sort();
            let mut both = [a, b];
            both.sort();
            assert_eq!(holders, both);
        }

        #[test]
        fn a_newer_claim_from_another_signer_takes_nothing() {
            let net = net();
            let p = policy(
                &net,
                "[[allow]]\nfrom = [\"tag:server\"]\ncaps = [\"exec\"]",
            );
            let now = cert::now();
            let real = node();
            insert(
                &net,
                chain(&net, real, tagged(&["server"]), now - 600, 86_400),
                real,
                now,
            );
            let other = admit_elsewhere(&net, tagged(&["server"]));
            let mut holders = net.certs.find_name("n", now);
            holders.sort();
            let mut both = [real, other];
            both.sort();
            assert_eq!(holders, both);
            assert!(p.authorize(&real, &Capability::Exec));
            assert!(p.authorize(&other, &Capability::Exec));
        }

        #[test]
        fn find_name_skips_expired_chains() {
            let net = net();
            let laptop = admit(
                &net,
                Member {
                    name: "laptop".into(),
                    ..tagged(&[])
                },
            );
            let now = cert::now();
            assert_eq!(net.certs.find_name("laptop", now), [laptop]);
            assert!(net.certs.find_name("desktop", now).is_empty());
            assert!(net.certs.find_name("laptop", now + 2 * 86_400).is_empty());
        }

        #[test]
        fn rules_match_each_kind_of_claim() {
            let net = net();
            let by_tag = admit(&net, tagged(&["server"]));
            let by_group = admit(
                &net,
                Member {
                    groups: vec!["ops".into()],
                    ..tagged(&[])
                },
            );
            let by_user = admit(
                &net,
                Member {
                    user: Some("alice@corp".into()),
                    ..tagged(&[])
                },
            );
            let by_name = admit(
                &net,
                Member {
                    name: "laptop".into(),
                    ..tagged(&[])
                },
            );
            let by_node = admit(&net, tagged(&[]));
            let nobody = admit(&net, tagged(&["printer"]));
            let p = policy(
                &net,
                &format!(
                    "[[allow]]\nfrom = [\"tag:server\", \"group:ops\", \"user:alice@corp\", \"name:laptop\", \"node:{by_node}\"]\ncaps = [\"shell\"]\n"
                ),
            );
            for peer in [by_tag, by_group, by_user, by_name, by_node] {
                assert!(p.is_member(&peer));
                assert!(p.authorize(&peer, &Capability::Shell));
                assert!(p.authorize(&peer, &Capability::Exec), "shell implies exec");
                assert!(!p.authorize(&peer, &Capability::Tun));
            }
            assert!(p.is_member(&nobody), "any valid cert makes a member");
            assert!(!p.authorize(&nobody, &Capability::Shell));
        }

        #[test]
        fn caps_add_up_across_rules() {
            let net = net();
            let peer = admit(
                &net,
                Member {
                    groups: vec!["ops".into()],
                    ..tagged(&["ci"])
                },
            );
            let p = policy(
                &net,
                "[[allow]]\nfrom = [\"tag:ci\"]\ncaps = [\"exec\"]\n\
                 [[allow]]\nfrom = [\"group:ops\"]\ncaps = [\"forward\", \"tun\"]\n",
            );
            assert!(p.authorize(&peer, &Capability::Exec));
            assert!(!p.authorize(&peer, &Capability::Shell));
            assert!(p.authorize(&peer, &Capability::Tun));
            assert!(p.authorize(&peer, &Capability::Route("192.168.1.0/24".parse().unwrap())));
            assert!(!p.authorize(&peer, &Capability::Route("10.0.0.0/8".parse().unwrap())));
            let fwd = |s: &str| Capability::Forward(s.parse().unwrap());
            assert!(p.authorize(&peer, &fwd("127.0.0.1:22")));
            assert!(
                !p.authorize(&peer, &fwd("127.0.0.1:23")),
                "[expose] still applies"
            );
        }

        #[test]
        fn users_come_from_the_rules_granting_the_cap() {
            let net = net();
            let admin = admit(&net, tagged(&["admin", "ci"]));
            let ci = admit(&net, tagged(&["ci"]));
            let p = policy(
                &net,
                r#"
                [[allow]]
                from = ["tag:admin"]
                caps = ["shell"]
                as = ["alice", "root"]

                [[allow]]
                from = ["tag:ci"]
                caps = ["exec"]
                as = ["ci", "alice"]
                "#,
            );
            assert_eq!(p.users(&admin, &Capability::Shell), ["alice", "root"]);
            assert_eq!(
                p.users(&admin, &Capability::Exec),
                ["alice", "root", "ci"],
                "shell rules count for exec, in order, without repeats"
            );
            assert_eq!(p.users(&ci, &Capability::Exec), ["ci", "alice"]);
            assert!(p.users(&ci, &Capability::Shell).is_empty());
            assert!(p.users(&ci, &Capability::Tun).is_empty());
            assert!(p.users(&node(), &Capability::Exec).is_empty(), "no cert");
        }

        #[test]
        fn no_cert_means_nothing() {
            let net = net();
            let p = policy(
                &net,
                "[[allow]]\nfrom = [\"tag:server\"]\ncaps = [\"shell\"]\n",
            );
            let stranger = node();
            assert!(!p.is_member(&stranger));
            assert!(!p.authorize(&stranger, &Capability::Shell));
        }

        #[test]
        fn expired_cert_stops_counting() {
            let net = net();
            let node = node();
            let hour_ago = cert::now() - 3_600 - MAX_SKEW;
            let chain = chain(&net, node, tagged(&["server"]), hour_ago - 60, 120);
            net.certs
                .insert(
                    Credential::Chain(chain),
                    Source::Subject,
                    &net.trust(&Revocations::new(net.id)),
                    &node,
                    hour_ago,
                )
                .unwrap();
            let p = policy(
                &net,
                "[[allow]]\nfrom = [\"tag:server\"]\ncaps = [\"shell\"]\n",
            );
            assert!(!p.is_member(&node));
            assert!(!p.authorize(&node, &Capability::Shell));
        }

        #[test]
        fn expired_credentials_are_dropped() {
            let net = net();
            let revocations = Revocations::new(net.id);
            let trust = net.trust(&revocations);
            let (gone, here) = (node(), node());
            let hour_ago = cert::now() - 3_600 - MAX_SKEW;
            let expired = chain(&net, gone, tagged(&[]), hour_ago - 60, 120);
            let valid = chain(&net, here, tagged(&[]), cert::now() - 60, 3_600);
            net.certs
                .insert(
                    Credential::Chain(expired),
                    Source::Subject,
                    &trust,
                    &gone,
                    hour_ago,
                )
                .unwrap();
            net.certs
                .insert(
                    Credential::Chain(valid),
                    Source::Subject,
                    &trust,
                    &here,
                    cert::now(),
                )
                .unwrap();

            assert!(net.certs.drop_expired(cert::now()));
            assert!(net.certs.credential(&gone).is_none());
            assert!(net.certs.credential(&here).is_some());
            assert!(!net.certs.drop_expired(cert::now()));
        }

        #[test]
        fn invalid_chain_is_not_cached() {
            let (net, other) = (net(), net());
            let node = node();
            let chain = chain(&other, node, tagged(&[]), cert::now() - 60, 3_600);
            let revocations = Revocations::new(net.id);
            assert_eq!(
                net.certs.insert(
                    Credential::Chain(chain),
                    Source::Subject,
                    &net.trust(&revocations),
                    &node,
                    cert::now()
                ),
                Err(CertError::WrongNetwork)
            );
            assert!(net.certs.credential(&node).is_none());
        }

        #[test]
        fn revocation_drops_cached_chains() {
            let net = net();
            let (kept, revoked) = (admit(&net, tagged(&[])), admit(&net, tagged(&[])));
            let mut revocations = Revocations::new(net.id);
            let body = RevocationBody {
                network: net.id,
                serial: 1,
                entries: vec![(Revoked::Key(revoked), cert::now() + 86_400)],
            };
            revocations
                .update(RevocationList::sign(body, &net.key).unwrap())
                .unwrap();
            net.certs.revalidate(&net.trust(&revocations), cert::now());
            assert!(net.certs.credential(&kept).is_some());
            assert!(net.certs.credential(&revoked).is_none());
            let p = policy(&net, "");
            assert!(p.is_member(&kept));
            assert!(!p.is_member(&revoked));
        }
    }
}
