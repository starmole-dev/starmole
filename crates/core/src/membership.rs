//! Membership by credential: peers swap credentials (certificate chains, or SSH
//! certificates from a trusted CA) on first contact (`starmole/cert/2`), and members keep
//! each other up to date on every credential and the revocation list
//! (`starmole/certsync/6`). What a node knows is saved, so names and access survive
//! restarts.
//!
//! In `starmole/cert/2` the asker sends its network id and credential. The responder
//! verifies it against the connection's peer, remembers it, and answers with its own. A
//! node without a valid credential learns nothing about the responder.
//!
//! In `starmole/certsync/6` the asker sends a digest of what it knows. If the responder's
//! digest matches, it says so and they're done. Otherwise each side sends its revocation
//! list and network policy, which the other takes right away, then a fingerprint of every
//! credential it holds, and then only the credentials the other lacks, in frames of a
//! bounded size. The responder takes what it gets before it answers.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointId};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};

use crate::cert::{self, CertError, RevocationList, Revocations};
use crate::config::AllowRule;
use crate::endpoint;
use crate::framing::{read_frame, read_frame_within, write_frame};
use crate::identity::{Credential, Identity, Source, Trust};
use crate::keyfile;
use crate::limits::STRANGER_FRAME;
use crate::network::NetworkId;
use crate::network_policy::NetworkPolicy;
use crate::policy::CertCache;
use crate::sshcert::SshCa;

pub const ALPN: &[u8] = b"starmole/cert/2";
/// Members swapping every credential they hold and their revocation list.
pub const SYNC_ALPN: &[u8] = b"starmole/certsync/6";

/// A peer's reason for not taking this node's credential.
#[derive(Debug, thiserror::Error)]
#[error("peer refused: {0}")]
pub struct Refused(pub String);

/// Limit for a whole exchange, dial included.
const TIMEOUT: Duration = Duration::from_secs(3);
/// Longest wait for the others before signing on top of a list or policy held already.
const CATCH_UP: Duration = Duration::from_secs(1);
/// How long to leave a peer alone after an exchange with it failed.
const BACKOFF: Duration = Duration::from_secs(60);
/// Time between sync rounds.
const SYNC_INTERVAL: Duration = Duration::from_secs(300);
/// Wait before the first retry when nobody could be synced with, as on a machine that
/// started before its network was up. Doubles on each failure, up to [`BACKOFF`].
const FIRST_RETRY: Duration = Duration::from_secs(1);
/// Members picked at random per round, besides the next one, see [`Membership::sync_round`].
const SYNC_RANDOM: usize = 2;
/// Members tried per round to find the next one that's up.
const MAX_NEXT: usize = 31;
/// Credentials taken from one sync, or loaded from disk; a peer sending more is cut off.
const MAX_CREDENTIALS: usize = 16_384;
/// Limit for a whole sync once both sides know they differ.
const SYNC_TIMEOUT: Duration = Duration::from_secs(30);
/// Rough size of each frame of fingerprints or credentials in a sync.
const CHUNK_BYTES: usize = 256 * 1024;

#[derive(Debug, Serialize, Deserialize)]
struct Hello {
    network: NetworkId,
    credential: Credential,
}

#[derive(Debug, Serialize, Deserialize)]
enum Reply {
    Credential(Box<Credential>),
    Refused(String),
}

fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    postcard::to_stdvec(value).expect("known credentials always serialize")
}

/// What a node knows about its network: sent in a sync, and saved to disk.
#[derive(Debug, Serialize, Deserialize)]
struct Known {
    network: NetworkId,
    credentials: Vec<Credential>,
    revocations: Option<RevocationList>,
    policy: Option<NetworkPolicy>,
}

impl Known {
    /// The same for two nodes that know the same, whatever order they hold it in.
    fn digest(&self) -> [u8; 32] {
        let mut credentials: Vec<Vec<u8>> = self.credentials.iter().map(encode).collect();
        credentials.sort_unstable();
        let mut hasher = blake3::Hasher::new();
        hasher.update(&encode(&self.network));
        hasher.update(&encode(&self.revocations));
        hasher.update(&encode(&self.policy));
        for credential in &credentials {
            hasher.update(&(credential.len() as u64).to_be_bytes());
            hasher.update(credential);
        }
        *hasher.finalize().as_bytes()
    }

    fn head(&self) -> Head {
        Head {
            revocations: self.revocations.clone(),
            policy: self.policy.clone(),
        }
    }

    fn fingerprints(&self) -> impl Iterator<Item = Fingerprint> + '_ {
        self.credentials.iter().map(fingerprint)
    }

    /// The credentials whose fingerprints aren't in `theirs`.
    fn missing_from<'a>(
        &'a self,
        theirs: &'a HashSet<Fingerprint>,
    ) -> impl Iterator<Item = &'a Credential> + 'a {
        self.credentials
            .iter()
            .filter(|credential| !theirs.contains(&fingerprint(credential)))
    }
}

/// What a sync sends before any credentials, so it takes effect even when they don't arrive.
#[derive(Debug, Serialize, Deserialize)]
struct Head {
    revocations: Option<RevocationList>,
    policy: Option<NetworkPolicy>,
}

/// Names a revocation list and policy together, to tell whether a node still holds the ones
/// something was signed on top of.
pub fn signed_digest(
    revocations: Option<&RevocationList>,
    policy: Option<&NetworkPolicy>,
) -> [u8; 32] {
    *blake3::hash(&encode(&(revocations, policy))).as_bytes()
}

/// Names a credential in a sync, to tell which ones the other side lacks.
type Fingerprint = [u8; 16];

fn fingerprint(credential: &Credential) -> Fingerprint {
    let hash = blake3::hash(&encode(credential));
    let mut fingerprint = [0; 16];
    fingerprint.copy_from_slice(&hash.as_bytes()[..16]);
    fingerprint
}

/// Sends `items` in frames of about [`CHUNK_BYTES`], then an empty one.
async fn send_chunks<T: Serialize>(
    send: &mut SendStream,
    items: impl IntoIterator<Item = T>,
) -> Result<()> {
    let mut chunk = Vec::new();
    let mut size = 0;
    for item in items {
        let len = postcard::to_stdvec(&item)?.len();
        if size + len > CHUNK_BYTES && !chunk.is_empty() {
            write_frame(send, &chunk).await?;
            chunk.clear();
            size = 0;
        }
        chunk.push(item);
        size += len;
    }
    if !chunk.is_empty() {
        write_frame(send, &chunk).await?;
    }
    write_frame(send, &Vec::<T>::new()).await?;
    Ok(())
}

/// Reads what [`send_chunks`] sent, passing each frame to `take`. Fails once the peer sent
/// more than [`MAX_CREDENTIALS`] items.
async fn recv_chunks<T: DeserializeOwned>(
    recv: &mut RecvStream,
    mut take: impl FnMut(Vec<T>) -> Result<()>,
) -> Result<()> {
    let mut total = 0;
    loop {
        let chunk: Vec<T> = read_frame(recv)
            .await?
            .context("peer closed in the middle of a sync")?;
        if chunk.is_empty() {
            return Ok(());
        }
        total += chunk.len();
        if total > MAX_CREDENTIALS {
            bail!("peer sent more than {MAX_CREDENTIALS} credentials");
        }
        take(chunk)?;
    }
}

async fn recv_fingerprints(recv: &mut RecvStream) -> Result<HashSet<Fingerprint>> {
    let mut all = HashSet::new();
    recv_chunks(recv, |chunk: Vec<Fingerprint>| {
        all.extend(chunk);
        Ok(())
    })
    .await?;
    Ok(all)
}

/// Opens a sync.
#[derive(Debug, Serialize, Deserialize)]
struct Offer {
    network: NetworkId,
    digest: [u8; 32],
}

#[derive(Debug, Serialize, Deserialize)]
enum Answer {
    /// The responder knows the same; nothing more is sent.
    Same,
    /// The asker should send what it knows.
    Differs,
}

/// How a sync went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Synced {
    /// Both knew the same already.
    Same,
    /// They swapped what they know.
    Swapped,
}

/// This node's side of membership: its own credential, the ones it has learned and the
/// newest revocation list.
#[derive(Debug, Clone)]
pub struct Membership(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    endpoint: Endpoint,
    certs: Arc<CertCache>,
    /// Where what this node knows is saved, if anywhere.
    path: Option<PathBuf>,
    state: RwLock<Option<State>>,
    failed: Mutex<HashMap<EndpointId, Instant>>,
    /// Peers that took this node's current certificate since it started.
    introduced: Mutex<HashSet<EndpointId>>,
    /// Cert cache version last saved.
    saved: AtomicU64,
    /// The node to meet the others through, from [`Config::first_contact`]: rounds include
    /// it until its own certificate is known.
    issuer: Mutex<Option<EndpointId>>,
    sync_now: Arc<Notify>,
    /// Whether to act on the network policy: `[policy] follow`.
    follow: AtomicBool,
    /// Whether to take the rules signed into it: `[policy] signed_rules`.
    signed_rules: AtomicBool,
    /// Told when a peer passes on a newer certificate for this node, for saving.
    own_changed: Arc<Notify>,
}

/// Set while the node is configured for a network.
#[derive(Debug)]
struct State {
    network: NetworkId,
    /// Without it, the node neither asks nor answers.
    own: Option<Credential>,
    revocations: Revocations,
    ssh_cas: Vec<SshCa>,
    /// The newest network policy seen, passed on to others.
    policy: Option<NetworkPolicy>,
    /// The newest one this build understands, which it acts on.
    usable: Option<NetworkPolicy>,
}

impl State {
    fn known(&self, credentials: Vec<Credential>) -> Known {
        Known {
            network: self.network,
            credentials,
            revocations: self.revocations.list().cloned(),
            policy: self.policy.clone(),
        }
    }

    /// Takes `policy` if it's newer than the one held. Returns whether it was taken.
    fn take_policy(&mut self, policy: NetworkPolicy) -> Result<bool, CertError> {
        let newer = policy.replaces(&self.network, self.policy.as_ref())?;
        if newer {
            self.use_if_understood(&policy);
            self.policy = Some(policy);
        }
        Ok(newer)
    }

    fn use_if_understood(&mut self, policy: &NetworkPolicy) {
        if policy.understood() {
            self.usable = Some(policy.clone());
        } else {
            tracing::warn!(
                "network policy version {} needs a newer starmole; still using version {}",
                policy.body().version,
                self.usable
                    .as_ref()
                    .map_or(0, |usable| usable.body().version)
            );
        }
    }

    fn trust(&self) -> Trust<'_> {
        Trust {
            network: &self.network,
            revocations: &self.revocations,
            ssh_cas: &self.ssh_cas,
        }
    }
}

impl Membership {
    /// Membership for `endpoint`, saving what it learns to `path` if given.
    pub fn new(endpoint: Endpoint, certs: Arc<CertCache>, path: Option<PathBuf>) -> Self {
        Self(Arc::new(Inner {
            endpoint,
            certs,
            path,
            state: RwLock::default(),
            failed: Mutex::default(),
            introduced: Mutex::default(),
            saved: AtomicU64::new(0),
            issuer: Mutex::default(),
            sync_now: Arc::default(),
            follow: AtomicBool::new(true),
            signed_rules: AtomicBool::new(false),
            own_changed: Arc::default(),
        }))
    }

    /// Sets this node's network, own credential and trusted SSH CAs, on start and reload.
    /// Credentials and revocations for a newly configured network are loaded from disk;
    /// learned credentials that no longer verify are dropped. Returns whether this node has
    /// a new credential. Peers need to see it from this node itself: when it comes from
    /// another signer than the old one, they don't take it from anybody else.
    pub fn configure(
        &self,
        network: Option<NetworkId>,
        own: Option<Credential>,
        ssh_cas: Vec<SshCa>,
    ) -> bool {
        let Some(network) = network else {
            *self.0.state.write().expect("membership lock poisoned") = None;
            self.0.certs.clear();
            self.0.certs.clear_own();
            self.clear_failures();
            return false;
        };
        let (fresh, new_own) = {
            let mut state = self.0.state.write().expect("membership lock poisoned");
            let kept = state.take().filter(|old| old.network == network);
            let fresh = kept.is_none();
            let new_own = own.is_some() && kept.as_ref().is_none_or(|old| old.own != own);
            let (revocations, policy, usable) = kept.map_or_else(
                || (Revocations::new(network), None, None),
                |old| (old.revocations, old.policy, old.usable),
            );
            let state = state.insert(State {
                network,
                own,
                revocations,
                ssh_cas,
                policy,
                usable,
            });
            self.cache_own(state);
            if fresh || new_own {
                self.lock_introduced().clear();
            }
            (fresh, new_own)
        };
        if fresh {
            self.0.certs.clear();
            if let Some((known, usable)) = self.load() {
                let _ = self.merge(known, None);
                self.restore_usable(usable);
            }
        }
        self.revalidate();
        self.clear_failures();
        self.apply_policy();
        // A new certificate of its own, as after a sign-in, should reach the others now.
        if new_own {
            self.sync_soon();
        }
        new_own
    }

    /// Whether to act on the network policy, as `[policy] follow` says.
    pub fn set_follow(&self, follow: bool) {
        self.0.follow.store(follow, Ordering::Relaxed);
        self.apply_policy();
    }

    /// Whether to take the rules signed into the network policy, as `[policy] signed_rules`
    /// says.
    pub fn set_signed_rules(&self, take: bool) {
        self.0.signed_rules.store(take, Ordering::Relaxed);
        self.apply_policy();
    }

    /// Hands what the network policy requires of people, and the signed rules for this node
    /// if it takes them, to the cert cache. Nothing, if this node doesn't follow the policy.
    fn apply_policy(&self) {
        let state = self.0.state.read().expect("membership lock poisoned");
        let state = state.as_ref();
        let follow = self.0.follow.load(Ordering::Relaxed);
        let policy = state
            .and_then(|state| state.usable.as_ref())
            .filter(|_| follow);
        self.0
            .certs
            .set_sign_in(policy.and_then(NetworkPolicy::sign_in));
        let rules = match (state, policy) {
            (Some(state), Some(policy)) if self.0.signed_rules.load(Ordering::Relaxed) => {
                self.rules_for_me(state, policy)
            }
            _ => Vec::new(),
        };
        self.0.certs.set_signed_rules(rules);
    }

    /// The rules in `policy` that are `on` this node, matched against its own certificate.
    /// Rules this node can't read, such as ones with a cap it doesn't know, are skipped.
    fn rules_for_me(&self, state: &State, policy: &NetworkPolicy) -> Vec<AllowRule> {
        let me = self.0.endpoint.id();
        let Some(identity) = state
            .own
            .as_ref()
            .and_then(|own| own.verify(&state.trust(), &me, cert::now()).ok())
            .map(|verified| verified.identity)
        else {
            return Vec::new();
        };
        policy
            .body()
            .rules
            .iter()
            .filter_map(|signed| match signed.parse() {
                Ok((on, rule)) => on
                    .iter()
                    .any(|s| s.matches(&me, &identity, true, &|| true))
                    .then_some(rule),
                Err(e) => {
                    tracing::warn!("skipping signed rule \"{signed}\": {e:#}");
                    None
                }
            })
            .collect()
    }

    /// Hands this node's own credential to the cache, so rules are checked for it as for a
    /// peer when it opens its own services.
    fn cache_own(&self, state: &State) {
        let me = self.0.endpoint.id();
        let own = state.own.clone();
        if let Err(e) = self.0.certs.set_own(own, &state.trust(), &me, cert::now()) {
            tracing::warn!("this node's own certificate doesn't verify: {e}");
        }
    }

    /// This node's network and credential, if it has both.
    pub fn own(&self) -> Option<(NetworkId, Credential)> {
        let state = self.0.state.read().expect("membership lock poisoned");
        let state = state.as_ref()?;
        Some((state.network, state.own.clone()?))
    }

    /// Machines with a valid certificate, this one included, and what it says about them.
    pub fn identities(&self) -> Vec<(EndpointId, Identity)> {
        self.0.certs.members_and_own(cert::now())
    }

    /// The credential this node holds for `peer`, another machine.
    pub(crate) fn credential(&self, peer: &EndpointId) -> Option<Credential> {
        self.0.certs.credential(peer)
    }

    /// The newest revocation list this node has.
    pub fn revocations(&self) -> Option<RevocationList> {
        let state = self.0.state.read().expect("membership lock poisoned");
        state.as_ref()?.revocations.list().cloned()
    }

    /// The network policy this node acts on: the newest it understands.
    pub fn policy(&self) -> Option<NetworkPolicy> {
        let state = self.0.state.read().expect("membership lock poisoned");
        state.as_ref()?.usable.clone()
    }

    /// The newest network policy this node has, understood or not.
    pub fn newest_policy(&self) -> Option<NetworkPolicy> {
        let state = self.0.state.read().expect("membership lock poisoned");
        state.as_ref()?.policy.clone()
    }

    /// Takes `policy` if it's newer than the one held and tells other members soon. Returns
    /// whether it was taken.
    pub fn update_policy(&self, policy: NetworkPolicy) -> Result<bool> {
        let taken = {
            let mut state = self.0.state.write().expect("membership lock poisoned");
            let state = state.as_mut().context("no network configured")?;
            state.take_policy(policy)?
        };
        if taken {
            self.apply_policy();
            self.save();
            self.sync_soon();
        }
        Ok(taken)
    }

    /// Takes `list` if it is newer than the one held, drops what it revokes and tells
    /// other members soon. Returns whether it was taken.
    pub fn update_revocations(&self, list: RevocationList) -> Result<bool> {
        let taken = {
            let mut state = self.0.state.write().expect("membership lock poisoned");
            let state = state.as_mut().context("no network configured")?;
            state.revocations.update(list)?
        };
        if taken {
            self.revalidate();
            self.save();
            self.sync_soon();
        }
        Ok(taken)
    }

    /// Takes a list and policy signed on top of the ones held, whose [`signed_digest`] is
    /// `on`, and tells other members soon. Fails when others came in since.
    pub(crate) fn take_signed(
        &self,
        on: &[u8; 32],
        list: Option<RevocationList>,
        policy: Option<NetworkPolicy>,
    ) -> Result<()> {
        let taken = {
            let mut state = self.0.state.write().expect("membership lock poisoned");
            let state = state.as_mut().context("no network configured")?;
            let held = signed_digest(state.revocations.list(), state.policy.as_ref());
            if held != *on {
                bail!("this machine has a newer revocation list or network policy by now");
            }
            let list = list.map(|list| state.revocations.update(list)).transpose();
            let policy = policy.map(|policy| state.take_policy(policy)).transpose();
            list.and(policy)
        };
        // Also when only the list was any good, since it's in use now.
        self.revalidate();
        self.apply_policy();
        self.save();
        self.sync_soon();
        taken?;
        Ok(())
    }

    /// Swaps credentials with `peer` unless that failed recently. Failures are logged; the
    /// caller asks its policy afterwards either way.
    pub async fn learn_peer(&self, peer: EndpointId) {
        {
            let mut failed = self.0.failed.lock().expect("membership lock poisoned");
            if failed.get(&peer).is_some_and(|at| at.elapsed() < BACKOFF) {
                return;
            }
            failed.remove(&peer);
        }
        match self.check(peer).await {
            Ok(()) => tracing::debug!(peer = %peer.fmt_short(), "learned certificate"),
            Err(e) => {
                tracing::debug!(peer = %peer.fmt_short(), "no certificate exchange: {e:#}");
                self.0
                    .failed
                    .lock()
                    .expect("membership lock poisoned")
                    .insert(peer, Instant::now());
            }
        }
    }

    /// Whether `peer` took this node's current certificate since it started, so it can let
    /// this node in.
    pub fn introduced(&self, peer: &EndpointId) -> bool {
        self.lock_introduced().contains(peer)
    }

    fn lock_introduced(&self) -> MutexGuard<'_, HashSet<EndpointId>> {
        self.0.introduced.lock().expect("membership lock poisoned")
    }

    /// Swaps credentials with `peer` now. Fails with [`Refused`] when the peer won't take this
    /// node's credential.
    pub async fn check(&self, peer: EndpointId) -> Result<()> {
        let result = tokio::time::timeout(TIMEOUT, self.exchange(peer))
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("timed out")));
        self.save_if_changed();
        result
    }

    /// Sets the issuer or auth service to sync with while this node doesn't know it as a
    /// member yet, as after a start with nothing saved. Syncs soon when it changes.
    pub fn set_issuer(&self, issuer: Option<EndpointId>) {
        let mut current = self.0.issuer.lock().expect("membership lock poisoned");
        if *current != issuer {
            *current = issuer;
            self.sync_soon();
        }
    }

    /// Takes a credential this node made for another, like one its issuer just signed,
    /// and passes it on now.
    pub fn spread(&self, credential: Credential) -> Result<()> {
        let subject = credential
            .subject()
            .context("the credential names no node")?;
        {
            let state = self.0.state.read().expect("membership lock poisoned");
            let state = state.as_ref().context("this node has no network")?;
            self.0.certs.insert(
                credential,
                Source::Subject,
                &state.trust(),
                &subject,
                cert::now(),
            )?;
        }
        self.save_if_changed();
        self.sync_soon();
        Ok(())
    }

    /// Notified when a peer passed on a newer certificate for this node, which
    /// [`Membership::own`] now returns. Whoever keeps the node's certificate should save it.
    pub fn own_changed(&self) -> Arc<Notify> {
        self.0.own_changed.clone()
    }

    /// Starts a sync round now instead of at the next interval.
    pub fn sync_soon(&self) {
        self.0.sync_now.notify_one();
    }

    /// Syncs with a few members every few minutes, and when asked to, until dropped.
    pub fn spawn_sync(&self) -> SyncTask {
        SyncTask(tokio::spawn(sync_loop(Arc::downgrade(&self.0))))
    }

    /// Swaps everything known with `peer`, unless it already knows the same.
    pub async fn sync_with(&self, peer: EndpointId) -> Result<Synced> {
        let ours = self.known().context("this node has no certificate")?;
        if self.0.certs.is_blocked(&peer) {
            bail!("{} was revoked", peer.fmt_short());
        }
        let offer = Offer {
            network: ours.network,
            digest: ours.digest(),
        };
        // Sync is for members only, and peers only know this node once it has presented itself.
        if !self.introduced(&peer) {
            self.check(peer).await?;
        }
        let conn = tokio::time::timeout(TIMEOUT, endpoint::ask(&self.0.endpoint, peer, SYNC_ALPN))
            .await
            .map_err(|_| anyhow::anyhow!("timed out"))??;
        let swap = async {
            let (mut send, mut recv) = conn.open_bi().await?;
            write_frame(&mut send, &offer).await?;
            let answer: Answer = tokio::time::timeout(TIMEOUT, read_frame(&mut recv))
                .await
                .map_err(|_| anyhow::anyhow!("timed out"))??
                .context("peer closed without answering")?;
            if let Answer::Same = answer {
                return Ok(Synced::Same);
            }
            write_frame(&mut send, &ours.head()).await?;
            send_chunks(&mut send, ours.fingerprints()).await?;
            let head: Head = read_frame(&mut recv)
                .await?
                .context("peer closed without replying")?;
            self.take(peer, ours.network, Some(head), Vec::new())?;
            let theirs = recv_fingerprints(&mut recv).await?;
            self.recv_credentials(&mut recv, peer, ours.network).await?;
            send_chunks(&mut send, ours.missing_from(&theirs)).await?;
            send.finish()?;
            send.stopped().await?;
            anyhow::Ok(Synced::Swapped)
        };
        let synced = tokio::time::timeout(SYNC_TIMEOUT, swap)
            .await
            .map_err(|_| anyhow::anyhow!("timed out"))?;
        conn.close(0u32.into(), b"done");
        synced
    }

    /// Takes the credentials `peer` sends in a sync, one for each machine at most.
    async fn recv_credentials(
        &self,
        recv: &mut RecvStream,
        peer: EndpointId,
        network: NetworkId,
    ) -> Result<()> {
        let mut seen = HashSet::new();
        recv_chunks(recv, |chunk: Vec<Credential>| {
            let mut subjects = chunk.iter().filter_map(Credential::subject);
            if !subjects.all(|subject| seen.insert(subject)) {
                bail!("peer sent two certificates for one machine");
            }
            self.take(peer, network, None, chunk)
        })
        .await
    }

    /// Takes what `peer` sent in a sync: its revocation list and policy, or credentials.
    fn take(
        &self,
        peer: EndpointId,
        network: NetworkId,
        head: Option<Head>,
        credentials: Vec<Credential>,
    ) -> Result<()> {
        let (revocations, policy) = head.map_or((None, None), |h| (h.revocations, h.policy));
        let known = Known {
            network,
            credentials,
            revocations,
            policy,
        };
        self.merge(known, Some(peer))
            .context("peer passed on a certificate it can't have checked")
    }

    /// Syncs with a few members now, before the network key signs a new revocation list or
    /// policy, which replaces what the others hold. For at most `limit` when this node holds
    /// neither, as on a machine the key was restored to, and else for [`CATCH_UP`]: another
    /// machine with the key may have signed one while this one slept.
    pub async fn catch_up(&self, limit: Duration) {
        let has_some = self.revocations().is_some() || self.newest_policy().is_some();
        let limit = if has_some { limit.min(CATCH_UP) } else { limit };
        let _ = tokio::time::timeout(limit, self.sync_round()).await;
    }

    /// Syncs with the next member that's up, in the order of their ids and starting over
    /// after the last, and with a few random ones. Everyone who learns something does, so
    /// news gets to most machines fast through the random ones, and to the rest in order.
    ///
    /// Returns whether to try again soon: there was someone to sync with, but nobody
    /// could be reached.
    async fn sync_round(&self) -> bool {
        if self.own().is_none() {
            return false;
        }
        if self.0.certs.drop_expired(cert::now()) {
            self.save();
        }
        let me = self.0.endpoint.id();
        let mut members: Vec<EndpointId> = self
            .0
            .certs
            .members(cert::now())
            .into_iter()
            .map(|(peer, _)| peer)
            .filter(|peer| *peer != me)
            .collect();
        let issuer = *self.0.issuer.lock().expect("membership lock poisoned");
        let issuer = issuer.filter(|i| *i != me && !members.contains(i));
        members.sort_unstable();
        let after_me = members.partition_point(|peer| *peer < me);
        members.rotate_left(after_me);

        let issuer_reached = self.sync_with_any(issuer.as_slice()).await;
        let random = pick_random(members.get(1..).unwrap_or_default(), SYNC_RANDOM);
        let (next, others) =
            tokio::join!(self.sync_with_next(&members), self.sync_with_any(&random));
        let reached = issuer_reached || next || others;
        let tried = issuer.is_some() || !members.is_empty();
        tried && !reached
    }

    /// Syncs with the first of `members` that's up. Tries twice as many at once each time
    /// nobody answers, as many machines may be off. Returns whether anyone did.
    async fn sync_with_next(&self, members: &[EndpointId]) -> bool {
        let mut rest = &members[..members.len().min(MAX_NEXT)];
        let mut at_once = 1;
        while !rest.is_empty() {
            let (now, later) = rest.split_at(at_once.min(rest.len()));
            if self.sync_with_any(now).await {
                return true;
            }
            rest = later;
            at_once *= 2;
        }
        false
    }

    /// Syncs with all of `peers` at once. Returns whether that worked with any.
    async fn sync_with_any(&self, peers: &[EndpointId]) -> bool {
        let mut syncs = JoinSet::new();
        for &peer in peers {
            let membership = self.clone();
            syncs.spawn(async move {
                let synced = membership.sync_with(peer).await;
                if let Err(e) = &synced {
                    tracing::debug!(peer = %peer.fmt_short(), "sync failed: {e:#}");
                }
                synced.is_ok()
            });
        }
        syncs.join_all().await.contains(&true)
    }

    /// Everything this node knows, own credential included, if it may share it.
    fn known(&self) -> Option<Known> {
        let state = self.0.state.read().expect("membership lock poisoned");
        let state = state.as_ref()?;
        let mut credentials = self.0.certs.credentials();
        credentials.push(state.own.clone()?);
        Some(state.known(credentials))
    }

    /// Takes the revocation list and credentials from `known`, keeping whichever credential
    /// per node was issued last. Credentials that don't verify are skipped. The one for
    /// `from`, the peer it came from, is that machine's own choice.
    ///
    /// Stops and fails at a bad signature from a peer. Peers check those before they pass a
    /// certificate on, so it's making them up, and each costs time to check.
    fn merge(&self, known: Known, from: Option<EndpointId>) -> Result<(), CertError> {
        let me = self.0.endpoint.id();
        let before = self.certs_version();
        let mut made_up = false;
        let (revoked, new_policy, new_own) = {
            let mut state = self.0.state.write().expect("membership lock poisoned");
            let Some(state) = state.as_mut().filter(|s| s.network == known.network) else {
                return Ok(());
            };
            let new_policy = known.policy.is_some_and(|policy| {
                state.take_policy(policy).unwrap_or_else(|e| {
                    tracing::warn!("ignoring a network policy from a peer: {e}");
                    false
                })
            });
            let revoked = known.revocations.is_some_and(|list| {
                state.revocations.update(list).unwrap_or_else(|e| {
                    tracing::warn!("ignoring a revocation list from a peer: {e}");
                    false
                })
            });
            let now = cert::now();
            let trust = state.trust();
            let mut own = None;
            for credential in known.credentials.into_iter().take(MAX_CREDENTIALS) {
                match credential.subject() {
                    Some(subject) if subject != me => {
                        let source = if from == Some(subject) {
                            Source::Subject
                        } else {
                            Source::Relayed
                        };
                        let taken = self
                            .0
                            .certs
                            .insert(credential, source, &trust, &subject, now);
                        if from.is_some() && matches!(taken, Err(CertError::BadSignature)) {
                            made_up = true;
                            break;
                        }
                    }
                    Some(_) => {
                        let held = own.as_ref().or(state.own.as_ref());
                        if newer_own(&credential, held, &trust, &me, now) {
                            own = Some(credential);
                        }
                    }
                    None => {}
                }
            }
            let new_own = own.is_some();
            if new_own {
                state.own = own;
                self.cache_own(state);
            }
            (revoked, new_policy, new_own)
        };
        let learned = self.certs_version() != before;
        if revoked {
            self.revalidate();
        }
        if new_own {
            tracing::info!("took a newer certificate for this node from a peer");
            self.0.own_changed.notify_one();
        }
        if revoked || new_policy || new_own {
            self.apply_policy();
            self.save();
        } else {
            self.save_if_changed();
        }
        // Pass news on now, so new members and revocations spread in seconds rather than
        // sync rounds. It stops once the members synced with already know the same.
        if revoked || new_policy || learned {
            self.sync_soon();
        }
        if made_up {
            return Err(CertError::BadSignature);
        }
        Ok(())
    }

    /// Goes back to acting on the policy saved as the one in use, when the newest one known
    /// needs a newer starmole.
    fn restore_usable(&self, saved: Option<NetworkPolicy>) {
        let mut state = self.0.state.write().expect("membership lock poisoned");
        if let (Some(state), Some(saved)) = (state.as_mut(), saved)
            && saved.understood()
            && saved
                .replaces(&state.network, state.usable.as_ref())
                .unwrap_or(false)
        {
            state.usable = Some(saved);
        }
    }

    fn revalidate(&self) {
        let state = self.0.state.read().expect("membership lock poisoned");
        if let Some(state) = state.as_ref() {
            self.0.certs.revalidate(&state.trust(), cert::now());
        }
    }

    /// What was saved, and the policy this node acted on then. Files from before it saved
    /// that policy hold only what it knew.
    fn load(&self) -> Option<(Known, Option<NetworkPolicy>)> {
        let path = self.0.path.as_ref()?;
        let bytes = std::fs::read(path).ok()?;
        postcard::from_bytes(&bytes)
            .or_else(|_| postcard::from_bytes(&bytes).map(|known| (known, None)))
            .inspect_err(|e| tracing::warn!("ignoring {}: {e}", path.display()))
            .ok()
    }

    fn certs_version(&self) -> u64 {
        *self.0.certs.changes().borrow()
    }

    fn save_if_changed(&self) {
        if self.certs_version() != self.0.saved.load(Ordering::Relaxed) {
            self.save();
        }
    }

    fn save(&self) {
        let Some(path) = &self.0.path else { return };
        let version = self.certs_version();
        let saved = {
            let state = self.0.state.read().expect("membership lock poisoned");
            let Some(state) = state.as_ref() else { return };
            (
                state.known(self.0.certs.credentials()),
                state.usable.clone(),
            )
        };
        let bytes = postcard::to_stdvec(&saved).expect("known credentials always serialize");
        match keyfile::write_private(path, &bytes) {
            Ok(()) => self.0.saved.store(version, Ordering::Relaxed),
            Err(e) => tracing::warn!("saving learned certificates: {e:#}"),
        }
    }

    fn clear_failures(&self) {
        self.0
            .failed
            .lock()
            .expect("membership lock poisoned")
            .clear();
    }

    /// Takes the credential `peer` showed for itself, and passes it on now if it's news.
    fn take_shown(
        &self,
        state: &State,
        peer: &EndpointId,
        credential: Credential,
    ) -> Result<(), CertError> {
        let before = self.certs_version();
        self.0.certs.insert(
            credential,
            Source::Subject,
            &state.trust(),
            peer,
            cert::now(),
        )?;
        if self.certs_version() != before {
            self.sync_soon();
        }
        Ok(())
    }

    async fn exchange(&self, peer: EndpointId) -> Result<()> {
        let hello = {
            let state = self.0.state.read().expect("membership lock poisoned");
            let state = state.as_ref().context("no network configured")?;
            Hello {
                network: state.network,
                credential: state.own.clone().context("this node has no certificate")?,
            }
        };
        let network = hello.network;
        let conn = endpoint::ask(&self.0.endpoint, peer, ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        write_frame(&mut send, &hello).await?;
        send.finish()?;
        let reply: Reply = read_frame(&mut recv)
            .await?
            .context("peer closed without replying")?;
        conn.close(0u32.into(), b"done");
        let credential = match reply {
            Reply::Credential(credential) => *credential,
            Reply::Refused(why) => return Err(Refused(why).into()),
        };
        let state = self.0.state.read().expect("membership lock poisoned");
        let state = state
            .as_ref()
            .filter(|s| s.network == network)
            .context("network changed meanwhile")?;
        self.take_shown(state, &peer, credential)?;
        // Unless this node got another one meanwhile, which the peer hasn't seen.
        if state.own.as_ref() == Some(&hello.credential) {
            self.lock_introduced().insert(peer);
        }
        Ok(())
    }

    async fn serve(&self, conn: &Connection) -> Result<()> {
        let peer = conn.remote_id();
        let (mut send, mut recv) = conn.accept_bi().await?;
        let hello: Hello = read_frame_within(&mut recv, STRANGER_FRAME)
            .await?
            .context("peer closed without hello")?;
        let reply = self.answer(peer, hello);
        if let Reply::Refused(why) = &reply {
            tracing::debug!(peer = %peer.fmt_short(), "refused certificate exchange: {why}");
        }
        write_frame(&mut send, &reply).await?;
        send.finish()?;
        send.stopped().await?;
        Ok(())
    }

    fn answer(&self, peer: EndpointId, hello: Hello) -> Reply {
        let state = self.0.state.read().expect("membership lock poisoned");
        let Some((state, own)) = state.as_ref().and_then(|s| Some((s, s.own.as_ref()?))) else {
            return Reply::Refused(
                "it has no certificate itself, so only its [[peer]] entries get in".into(),
            );
        };
        if hello.network != state.network {
            return Reply::Refused(refusal(&CertError::WrongNetwork));
        }
        match self.take_shown(state, &peer, hello.credential) {
            Ok(()) => Reply::Credential(Box::new(own.clone())),
            Err(e) => Reply::Refused(refusal(&e)),
        }
    }

    async fn serve_sync(&self, conn: &Connection) -> Result<()> {
        let peer = conn.remote_id();
        let (mut send, mut recv) = conn.accept_bi().await?;
        let offer: Offer =
            tokio::time::timeout(TIMEOUT, read_frame_within(&mut recv, STRANGER_FRAME))
                .await
                .context("timed out waiting for sync")??
                .context("peer closed without syncing")?;
        let ours = self.known().context("this node has no certificate")?;
        if offer.network != ours.network {
            bail!("peer is in another network");
        }
        if offer.digest == ours.digest() {
            write_frame(&mut send, &Answer::Same).await?;
            send.finish()?;
            send.stopped().await?;
            return Ok(());
        }
        write_frame(&mut send, &Answer::Differs).await?;
        let swap = async {
            let head: Head = read_frame(&mut recv)
                .await?
                .context("peer closed without syncing")?;
            self.take(peer, ours.network, Some(head), Vec::new())?;
            let theirs = recv_fingerprints(&mut recv).await?;
            write_frame(&mut send, &ours.head()).await?;
            send_chunks(&mut send, ours.fingerprints()).await?;
            send_chunks(&mut send, ours.missing_from(&theirs)).await?;
            self.recv_credentials(&mut recv, peer, ours.network).await?;
            send.finish()?;
            anyhow::Ok(())
        };
        tokio::time::timeout(SYNC_TIMEOUT, swap)
            .await
            .context("timed out waiting for sync")??;
        // The asker closes once it knows everything arrived. Returning closes the connection
        // too, which it would take for a failure if it came first.
        let _ = tokio::time::timeout(TIMEOUT, conn.closed()).await;
        Ok(())
    }
}

/// Up to `count` of `peers`, picked at random.
fn pick_random(peers: &[EndpointId], count: usize) -> Vec<EndpointId> {
    let mut peers = peers.to_vec();
    let count = count.min(peers.len());
    for i in 0..count {
        // Without randomness, the order of the ids has to do.
        let random = getrandom::u64().unwrap_or_default() as usize;
        let picked = i + random % (peers.len() - i);
        peers.swap(i, picked);
    }
    peers.truncate(count);
    peers
}

/// Whether `credential`, passed on by a peer, should replace the certificate this node
/// holds, as when its issuer retagged it. Only certificate chains replace chains: an SSH
/// certificate comes from this node's own helper. Only its own issuer or the network key
/// can, or another issuer could take the node over.
fn newer_own(
    credential: &Credential,
    held: Option<&Credential>,
    trust: &Trust<'_>,
    me: &EndpointId,
    now: u64,
) -> bool {
    let Some(held @ Credential::Chain(_)) = held else {
        return false;
    };
    matches!(credential, Credential::Chain(_))
        && credential.replaces(held, Source::Relayed, trust.network)
        && credential.verify(trust, me, now).is_ok()
}

/// Why a peer's credential was refused, as its owner should read it.
fn refusal(e: &CertError) -> String {
    match e {
        CertError::Expired => "this machine's certificate has expired".into(),
        CertError::NotYetValid => {
            "this machine's certificate isn't valid yet; check its clock".into()
        }
        CertError::Revoked(_) => "this machine's certificate is revoked".into(),
        CertError::RevokedKey(_) => "this machine's key is revoked".into(),
        CertError::WrongNetwork => "this machine's certificate is for another network".into(),
        other => format!("this machine's certificate doesn't check out: {other}"),
    }
}

async fn sync_loop(inner: Weak<Inner>) {
    let mut retry_in = FIRST_RETRY;
    loop {
        let Some(strong) = inner.upgrade() else {
            return;
        };
        let membership = Membership(strong);
        let retry = membership.sync_round().await;
        let wake = membership.0.sync_now.clone();
        drop(membership);
        let wait = if retry {
            let wait = retry_in;
            retry_in = (retry_in * 2).min(BACKOFF);
            wait
        } else {
            retry_in = FIRST_RETRY;
            SYNC_INTERVAL
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = wake.notified() => {}
        }
    }
}

/// The background sync task; stops when dropped.
#[derive(Debug)]
pub struct SyncTask(JoinHandle<()>);

impl Drop for SyncTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl ProtocolHandler for Membership {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        // Anyone can connect here, so every wait for the peer counts.
        let served = tokio::time::timeout(TIMEOUT, self.serve(&conn))
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("timed out")));
        if let Err(e) = served {
            tracing::debug!(peer = %conn.remote_id().fmt_short(), "certificate exchange: {e:#}");
        }
        self.save_if_changed();
        Ok(())
    }
}

/// Serves `starmole/certsync/6`. Guard it: only members should sync.
#[derive(Debug, Clone)]
pub struct SyncHandler(pub Membership);

impl ProtocolHandler for SyncHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if let Err(e) = self.0.serve_sync(&conn).await {
            tracing::debug!(peer = %conn.remote_id().fmt_short(), "certificate sync: {e:#}");
        }
        Ok(())
    }
}

/// Reads `data` as each message of the two protocols here.
#[cfg(fuzzing)]
pub(crate) fn fuzz_messages(data: &[u8]) {
    use crate::fuzzing::message;

    let Some((kind, bytes)) = data.split_first() else {
        return;
    };
    match kind % 7 {
        0 => drop(message::<Hello>(bytes)),
        1 => drop(message::<Reply>(bytes)),
        2 => drop(message::<Offer>(bytes)),
        3 => drop(message::<Answer>(bytes)),
        4 => drop(message::<Vec<Fingerprint>>(bytes)),
        5 => {
            if let Some(credentials) = message::<Vec<Credential>>(bytes) {
                credentials.iter().map(fingerprint).for_each(drop);
            }
        }
        _ => {
            if let Some(head) = message::<Head>(bytes) {
                signed_digest(head.revocations.as_ref(), head.policy.as_ref());
                if let Some(policy) = head.policy {
                    policy.understood();
                    for rule in &policy.body().rules {
                        let _ = (rule.parse(), rule.to_string());
                    }
                }
            }
        }
    }
}

/// Something real for [`fuzz_messages`] to start from.
#[cfg(fuzzing)]
pub(crate) fn fuzz_seeds(
    network: NetworkId,
    network_key: &iroh::SecretKey,
    chain: &cert::Chain,
) -> Vec<Vec<u8>> {
    use crate::cert::{RevocationBody, Revoked};
    use crate::network_policy::{AuthService, PolicyBody, SignedRule};

    let peer = chain.member.body.subject;
    let revocations = RevocationBody {
        network,
        serial: 1,
        entries: vec![
            (Revoked::Key(peer), 5),
            (Revoked::Cert(chain.member.id()), 6),
        ],
    };
    let rule = SignedRule {
        on: vec!["tag:a".into()],
        from: vec!["name:b".into()],
        caps: vec!["exec".into(), "service:web".into()],
        users: vec!["alice".into()],
        until: Some(7),
    };
    let policy = PolicyBody {
        network,
        version: 1,
        needs_format: 1,
        auth: vec![AuthService {
            node: peer,
            kinds: vec!["ssh".into()],
            cert: chain.issuer.clone().expect("signed by an issuer"),
        }],
        require_sign_in: Some(1),
        rules: vec![rule],
    };
    let head = Head {
        revocations: Some(RevocationList::sign(revocations, network_key).unwrap()),
        policy: Some(NetworkPolicy::sign(policy, network_key).unwrap()),
    };
    let credential = Credential::Chain(chain.clone());
    let hello = Hello {
        network,
        credential: credential.clone(),
    };
    let with_kind = |kind: u8, message: Vec<u8>| [vec![kind], message].concat();
    vec![
        with_kind(0, encode(&hello)),
        with_kind(4, encode(&vec![fingerprint(&credential); 3])),
        with_kind(5, encode(&vec![credential; 2])),
        with_kind(6, encode(&head)),
    ]
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;
    use iroh::address_lookup::MemoryLookup;
    use iroh::protocol::Router;

    use super::*;
    use crate::cert::{
        Cert, CertBody, Chain, Claims, IssuerLimits, Member, RevocationBody, Revoked,
    };
    use crate::network_policy::PolicyBody;
    use crate::testing::{bind_with, loopback_addr};

    struct Net {
        key: SecretKey,
        id: NetworkId,
    }

    impl Net {
        fn new() -> Self {
            let key = SecretKey::generate();
            Self {
                id: NetworkId::new(key.public()),
                key,
            }
        }

        fn chain(&self, node: &SecretKey, name: &str) -> Chain {
            let member = Member {
                name: name.into(),
                ..Member::default()
            };
            let body = CertBody::new(
                self.id,
                self.key.public(),
                node.public(),
                cert::now() - 60,
                3_600,
                Claims::Member(member),
            );
            Chain {
                member: Cert::sign(body, &self.key).unwrap(),
                issuer: None,
            }
        }

        fn revoke(&self, serial: u64, node: &SecretKey) -> RevocationList {
            let body = RevocationBody {
                network: self.id,
                serial,
                entries: vec![(Revoked::Key(node.public()), cert::now() + 3_600)],
            };
            RevocationList::sign(body, &self.key).unwrap()
        }

        fn policy(&self, version: u64) -> NetworkPolicy {
            let body = PolicyBody {
                network: self.id,
                version,
                needs_format: 1,
                auth: Vec::new(),
                require_sign_in: None,
                rules: Vec::new(),
            };
            NetworkPolicy::sign(body, &self.key).unwrap()
        }
    }

    /// A configured member serving sync, with its state saved under `dir`.
    struct Node {
        key: SecretKey,
        membership: Membership,
        router: Router,
    }

    impl Node {
        async fn start(net: &Net, dir: &tempfile::TempDir, name: &str) -> Self {
            let key = SecretKey::generate();
            let endpoint = bind_with(key.clone()).await;
            let membership = Membership::new(
                endpoint.clone(),
                Arc::default(),
                Some(dir.path().join(name)),
            );
            membership.configure(
                Some(net.id),
                Some(Credential::Chain(net.chain(&key, name))),
                vec![],
            );
            let router = Router::builder(endpoint)
                .accept(ALPN, membership.clone())
                .accept(SYNC_ALPN, SyncHandler(membership.clone()))
                .spawn();
            Self {
                key,
                membership,
                router,
            }
        }

        fn id(&self) -> EndpointId {
            self.key.public()
        }

        fn knows(&self, other: &Node) -> bool {
            self.membership.0.certs.credential(&other.id()).is_some()
        }

        fn reach(&self, other: &Node) {
            let lookup = MemoryLookup::new();
            lookup.add_endpoint_info(loopback_addr(other.router.endpoint()));
            self.router.endpoint().address_lookup().unwrap().add(lookup);
        }
    }

    #[tokio::test]
    async fn sync_spreads_chains_and_revocations() {
        let (net, dir) = (Net::new(), tempfile::tempdir().unwrap());
        let home = Node::start(&net, &dir, "home").await;
        let work = Node::start(&net, &dir, "work").await;
        let laptop = Node::start(&net, &dir, "laptop").await;
        work.reach(&home);
        laptop.reach(&home);

        // Home learns both from their syncs; work then learns the laptop through home.
        work.membership.sync_with(home.id()).await.unwrap();
        laptop.membership.sync_with(home.id()).await.unwrap();
        assert!(home.knows(&work) && home.knows(&laptop));
        work.membership.sync_with(home.id()).await.unwrap();
        assert!(work.knows(&laptop));

        let list = net.revoke(1, &laptop.key);
        assert!(home.membership.update_revocations(list.clone()).unwrap());
        assert!(!home.knows(&laptop));
        work.membership.sync_with(home.id()).await.unwrap();
        assert!(!work.knows(&laptop));
        assert_eq!(work.membership.revocations(), Some(list));
        // An older list doesn't replace it.
        assert!(
            !home
                .membership
                .update_revocations(net.revoke(0, &work.key))
                .unwrap()
        );

        // The network policy spreads the same way, and only forward.
        assert!(home.membership.update_policy(net.policy(2)).unwrap());
        work.membership.sync_with(home.id()).await.unwrap();
        assert_eq!(work.membership.policy(), Some(net.policy(2)));
        assert!(!work.membership.update_policy(net.policy(1)).unwrap());
    }

    /// Also when it's the configured issuer, which is synced with whoever else is known.
    #[tokio::test]
    async fn a_key_revoked_for_good_is_not_synced_with() {
        let (net, dir) = (Net::new(), tempfile::tempdir().unwrap());
        let home = Node::start(&net, &dir, "home").await;
        let work = Node::start(&net, &dir, "work").await;
        work.reach(&home);
        work.membership.sync_with(home.id()).await.unwrap();
        let body = RevocationBody {
            network: net.id,
            serial: 1,
            entries: vec![(Revoked::Key(home.id()), cert::FOR_GOOD)],
        };
        let list = RevocationList::sign(body, &net.key).unwrap();
        work.membership.update_revocations(list).unwrap();
        let err = work.membership.sync_with(home.id()).await.unwrap_err();
        assert!(err.to_string().contains("revoked"), "{err:#}");
        assert_eq!(home.membership.revocations(), None);
    }

    #[tokio::test]
    async fn a_new_revocation_list_is_passed_on_right_away() {
        let (net, dir) = (Net::new(), tempfile::tempdir().unwrap());
        let home = Node::start(&net, &dir, "home").await;
        let work = Node::start(&net, &dir, "work").await;
        let laptop = Node::start(&net, &dir, "laptop").await;
        work.reach(&home);
        work.reach(&laptop);
        laptop.reach(&home);
        laptop.membership.sync_with(home.id()).await.unwrap();
        work.membership.sync_with(home.id()).await.unwrap();
        assert!(work.knows(&laptop));

        // Work passes home's new list to the laptop without waiting for a round.
        let _sync = work.membership.spawn_sync();
        // Let its first round finish; the next one is minutes away unless something wakes it.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let gone = SecretKey::generate();
        home.membership
            .update_revocations(net.revoke(1, &gone))
            .unwrap();
        work.membership.sync_with(home.id()).await.unwrap();
        for _ in 0..50 {
            if laptop.membership.revocations().is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the laptop never got the list");
    }

    #[test]
    fn digest_ignores_order_and_sees_changes() {
        let net = Net::new();
        let (a, b) = (SecretKey::generate(), SecretKey::generate());
        let known = |credentials: Vec<Chain>, revocations| Known {
            network: net.id,
            credentials: credentials.into_iter().map(Credential::Chain).collect(),
            revocations,
            policy: None,
        };
        let (ca, cb) = (net.chain(&a, "a"), net.chain(&b, "b"));
        let digest = known(vec![ca.clone(), cb.clone()], None).digest();
        assert_eq!(digest, known(vec![cb.clone(), ca.clone()], None).digest());
        assert_ne!(digest, known(vec![ca.clone()], None).digest());
        assert_ne!(
            digest,
            known(vec![ca.clone(), cb.clone()], Some(net.revoke(1, &a))).digest()
        );
        let with_policy = Known {
            policy: Some(net.policy(1)),
            ..known(vec![ca.clone(), cb.clone()], None)
        };
        assert_ne!(digest, with_policy.digest());
        let other = Known {
            network: Net::new().id,
            ..known(vec![ca, cb], None)
        };
        assert_ne!(digest, other.digest());
    }

    #[tokio::test]
    async fn sync_carries_more_credentials_than_fit_in_one_frame() {
        let (net, dir) = (Net::new(), tempfile::tempdir().unwrap());
        let home = Node::start(&net, &dir, "home").await;
        let work = Node::start(&net, &dir, "work").await;
        work.reach(&home);
        let many: Vec<Credential> = (0..6_000)
            .map(|i| Credential::Chain(net.chain(&SecretKey::generate(), &format!("node-{i}"))))
            .collect();
        let size: usize = many
            .iter()
            .map(|c| postcard::to_stdvec(c).unwrap().len())
            .sum();
        assert!(
            size > crate::framing::MAX_FRAME,
            "{size} bytes fit in one frame"
        );
        for chunk in many.chunks(1_000) {
            home.membership
                .take(home.id(), net.id, None, chunk.to_vec())
                .unwrap();
        }

        assert_eq!(
            work.membership.sync_with(home.id()).await.unwrap(),
            Synced::Swapped
        );
        assert_eq!(work.membership.0.certs.credentials().len(), 6_001);
        // Home learned work's from the same sync, so they know the same now.
        assert_eq!(
            work.membership.sync_with(home.id()).await.unwrap(),
            Synced::Same
        );
    }

    /// Checking a signature takes time, and one frame has room for thousands of them.
    #[tokio::test]
    async fn a_peer_that_makes_certificates_up_is_cut_off() {
        let (net, dir) = (Net::new(), tempfile::tempdir().unwrap());
        let home = Node::start(&net, &dir, "home").await;
        let work = Node::start(&net, &dir, "work").await;
        work.reach(&home);
        let real = |name: &str| net.chain(&SecretKey::generate(), name);
        let mut made_up = real("vega");
        made_up.member.body.not_after += 1;
        let (before, after) = (real("before"), real("after"));
        let subject = |chain: &Chain| chain.member.body.subject;
        let chunk = [&before, &made_up, &after].map(|c| Credential::Chain(c.clone()));
        let took = home
            .membership
            .take(work.id(), net.id, None, chunk.to_vec());
        assert!(took.is_err());
        let holds = |chain: &Chain| home.membership.credential(&subject(chain)).is_some();
        assert!(holds(&before) && !holds(&made_up) && !holds(&after));

        // Nor does one get far that sends the same machine's again and again.
        let conn = endpoint::ask(work.router.endpoint(), home.id(), SYNC_ALPN)
            .await
            .unwrap();
        work.membership.sync_with(home.id()).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let offer = Offer {
            network: net.id,
            digest: [0; 32],
        };
        write_frame(&mut send, &offer).await.unwrap();
        let _: Answer = read_frame(&mut recv).await.unwrap().unwrap();
        let ours = work.membership.known().unwrap();
        write_frame(&mut send, &ours.head()).await.unwrap();
        send_chunks(&mut send, ours.fingerprints()).await.unwrap();
        for _ in 0..2 {
            let chunk = vec![Credential::Chain(after.clone())];
            write_frame(&mut send, &chunk).await.unwrap();
        }
        let closed = tokio::time::timeout(TIMEOUT, conn.closed()).await;
        assert!(closed.is_ok(), "home goes on listening");
        assert!(holds(&after));
    }

    #[tokio::test]
    async fn members_that_know_the_same_only_swap_digests() {
        let (net, dir) = (Net::new(), tempfile::tempdir().unwrap());
        let home = Node::start(&net, &dir, "home").await;
        let work = Node::start(&net, &dir, "work").await;
        let laptop = Node::start(&net, &dir, "laptop").await;
        work.reach(&home);
        laptop.reach(&home);

        let home_id = home.id();
        let sync = |node: &Node| {
            let membership = node.membership.clone();
            async move { membership.sync_with(home_id).await }
        };
        assert_eq!(sync(&work).await.unwrap(), Synced::Swapped);
        assert_eq!(sync(&work).await.unwrap(), Synced::Same);

        // The laptop joining changes what home knows, so work swaps once more.
        assert_eq!(sync(&laptop).await.unwrap(), Synced::Swapped);
        assert_eq!(sync(&work).await.unwrap(), Synced::Swapped);
        assert!(work.knows(&laptop));
        assert_eq!(sync(&work).await.unwrap(), Synced::Same);

        home.membership
            .update_revocations(net.revoke(1, &SecretKey::generate()))
            .unwrap();
        assert_eq!(sync(&work).await.unwrap(), Synced::Swapped);
        assert!(work.membership.revocations().is_some());
    }

    /// A certificate for `node` from `net`, with `tags`, issued `ago` seconds back.
    fn tagged(net: &Net, node: &SecretKey, tags: &[&str], ago: u64) -> Credential {
        let member = Member {
            name: "work".into(),
            tags: tags.iter().map(|tag| tag.to_string()).collect(),
            ..Member::default()
        };
        let body = CertBody::new(
            net.id,
            net.key.public(),
            node.public(),
            cert::now() - ago,
            3_600,
            Claims::Member(member),
        );
        Credential::Chain(Chain {
            member: Cert::sign(body, &net.key).unwrap(),
            issuer: None,
        })
    }

    /// A certificate for `node` from an issuer `net` delegated to.
    fn delegated(net: &Net, node: &SecretKey) -> Credential {
        let issuer = SecretKey::generate();
        let limits = IssuerLimits {
            max_ttl: 3_600,
            names: vec!["*".into()],
            ..IssuerLimits::default()
        };
        let body = |issuer: &SecretKey, subject: &SecretKey, claims| {
            let (issuer, subject) = (issuer.public(), subject.public());
            CertBody::new(net.id, issuer, subject, cert::now() - 5, 3_600, claims)
        };
        let member = Member {
            name: "other".into(),
            ..Member::default()
        };
        Credential::Chain(Chain {
            member: Cert::sign(body(&issuer, node, Claims::Member(member)), &issuer).unwrap(),
            issuer: Some(
                Cert::sign(body(&net.key, &issuer, Claims::Issuer(limits)), &net.key).unwrap(),
            ),
        })
    }

    #[tokio::test]
    async fn a_nodes_own_certificate_counts_in_a_sync_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let net = Net::new();
        let home = Node::start(&net, &dir, "home").await;
        let laptop = Node::start(&net, &dir, "laptop").await;
        for (a, b) in [(&home, &laptop), (&laptop, &home)] {
            a.reach(b);
            a.membership.check(b.id()).await.unwrap();
        }
        let new = delegated(&net, &laptop.key);
        laptop
            .membership
            .configure(Some(net.id), Some(new.clone()), vec![]);
        let held = |node: &Node| node.membership.0.certs.credential(&laptop.id());
        // It asks home to sync, and home asks it.
        home.membership.sync_with(laptop.id()).await.unwrap();
        assert_eq!(held(&home), Some(new.clone()), "asking");
        let newer = delegated(&net, &laptop.key);
        laptop
            .membership
            .configure(Some(net.id), Some(newer.clone()), vec![]);
        laptop.membership.sync_with(home.id()).await.unwrap();
        assert_eq!(held(&home), Some(newer.clone()), "asked");
    }

    #[tokio::test]
    async fn a_node_takes_a_newer_certificate_for_itself_from_a_peer() {
        let (net, dir) = (Net::new(), tempfile::tempdir().unwrap());
        let home = Node::start(&net, &dir, "home").await;
        let work = Node::start(&net, &dir, "work").await;
        work.reach(&home);
        let own_changed = work.membership.own_changed();

        let retagged = tagged(&net, &work.key, &["storage"], 30);
        home.membership.spread(retagged.clone()).unwrap();
        assert!(home.knows(&work));
        work.membership.sync_with(home.id()).await.unwrap();
        assert_eq!(work.membership.own().unwrap().1, retagged);
        tokio::time::timeout(Duration::from_secs(1), own_changed.notified())
            .await
            .expect("told about it");
    }

    #[test]
    fn which_certificates_replace_a_nodes_own() {
        let (net, node) = (Net::new(), SecretKey::generate());
        let revocations = Revocations::new(net.id);
        let trust = Trust {
            network: &net.id,
            revocations: &revocations,
            ssh_cas: &[],
        };
        let me = node.public();
        let held = tagged(&net, &node, &[], 60);
        let newer = |credential: &Credential, held: Option<&Credential>| {
            newer_own(credential, held, &trust, &me, cert::now())
        };
        assert!(newer(&tagged(&net, &node, &["storage"], 30), Some(&held)));
        assert!(!newer(&tagged(&net, &node, &["storage"], 90), Some(&held)));
        assert!(!newer(&held, Some(&held)));
        // Only a node with a certificate replaces it.
        assert!(!newer(&tagged(&net, &node, &[], 30), None));
        // Not one for another key, or from another network.
        let other = SecretKey::generate();
        assert!(!newer(&tagged(&net, &other, &[], 30), Some(&held)));
        assert!(!newer(&tagged(&Net::new(), &node, &[], 30), Some(&held)));
        // Not one from another issuer, however new.
        let issuer = SecretKey::generate();
        let limits = IssuerLimits {
            max_ttl: 3_600,
            names: vec!["*".into()],
            ..IssuerLimits::default()
        };
        let issuer_body = CertBody::new(
            net.id,
            net.key.public(),
            issuer.public(),
            cert::now() - 30,
            3_600,
            Claims::Issuer(limits),
        );
        let body = CertBody::new(
            net.id,
            issuer.public(),
            me,
            cert::now() - 10,
            3_600,
            Claims::Member(Member {
                name: "ci-x".into(),
                ..Member::default()
            }),
        );
        let forged = Credential::Chain(Chain {
            member: Cert::sign(body, &issuer).unwrap(),
            issuer: Some(Cert::sign(issuer_body, &net.key).unwrap()),
        });
        assert!(forged.verify(&trust, &me, cert::now()).is_ok());
        assert!(!newer(&forged, Some(&held)));
    }

    #[tokio::test]
    async fn sync_ignores_another_network() {
        let (net, other, dir) = (Net::new(), Net::new(), tempfile::tempdir().unwrap());
        let home = Node::start(&net, &dir, "home").await;
        let stranger = Node::start(&other, &dir, "stranger").await;
        stranger.reach(&home);
        assert!(stranger.membership.sync_with(home.id()).await.is_err());
        assert!(!home.knows(&stranger));
    }

    #[tokio::test]
    async fn learned_chains_and_revocations_survive_a_restart() {
        let (net, dir) = (Net::new(), tempfile::tempdir().unwrap());
        let home = Node::start(&net, &dir, "home").await;
        let work = Node::start(&net, &dir, "work").await;
        let gone = SecretKey::generate();
        let known = Known {
            network: net.id,
            credentials: vec![
                Credential::Chain(net.chain(&work.key, "work")),
                Credential::Chain(net.chain(&gone, "gone")),
            ],
            revocations: Some(net.revoke(1, &gone)),
            policy: Some(net.policy(1)),
        };
        home.membership.merge(known, None).unwrap();
        assert!(home.knows(&work));

        let endpoint = bind_with(home.key.clone()).await;
        let again = Membership::new(endpoint, Arc::default(), Some(dir.path().join("home")));
        again.configure(Some(net.id), None, vec![]);
        assert!(again.0.certs.credential(&work.id()).is_some());
        assert!(again.0.certs.credential(&gone.public()).is_none());
        assert_eq!(again.revocations().unwrap().body.serial, 1);
        assert_eq!(again.policy().unwrap().body().version, 1);

        // Configured for another network, nothing carries over.
        again.configure(Some(Net::new().id), None, vec![]);
        assert!(again.0.certs.credentials().is_empty());
    }

    #[tokio::test]
    async fn a_policy_needing_a_newer_starmole_is_passed_on_but_not_used() {
        let (net, dir) = (Net::new(), tempfile::tempdir().unwrap());
        let home = Node::start(&net, &dir, "home").await;
        let work = Node::start(&net, &dir, "work").await;
        work.reach(&home);
        assert!(home.membership.update_policy(net.policy(1)).unwrap());
        let json = format!(
            r#"{{"network":{},"version":2,"needs_format":{}}}"#,
            serde_json::to_string(&net.id).unwrap(),
            crate::network_policy::FORMAT + 1
        );
        let newer = crate::network_policy::sign_json(json.into_bytes(), &net.key);
        assert!(home.membership.update_policy(newer.clone()).unwrap());
        assert_eq!(home.membership.policy(), Some(net.policy(1)));
        assert_eq!(home.membership.newest_policy(), Some(newer.clone()));

        work.membership.sync_with(home.id()).await.unwrap();
        assert_eq!(work.membership.newest_policy(), Some(newer.clone()));
        assert_eq!(work.membership.policy(), None);

        // After a restart home still acts on the one it understood.
        let endpoint = bind_with(home.key.clone()).await;
        let again = Membership::new(endpoint, Arc::default(), Some(dir.path().join("home")));
        again.configure(Some(net.id), None, vec![]);
        assert_eq!(again.policy(), Some(net.policy(1)));
        assert_eq!(again.newest_policy(), Some(newer));
    }
}
