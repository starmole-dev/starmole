//! `x/enroll/1`: nodes get certificates from the network's issuer, by redeeming an
//! invite or by renewing a certificate that is still valid.
//!
//! The issuer holds the network key. An invite is a one-time secret it remembers along
//! with the claims to grant, so a token can't be edited to ask for more. A joining node's
//! private key never leaves it: the issuer certifies the key the node connected with.

use std::collections::{BTreeMap, HashMap};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use serde::{Deserialize, Serialize};

use crate::cert::{self, Cert, CertBody, Chain, Claims, Member, Revocations};
use crate::framing::{read_frame, write_frame};
use crate::hex;
use crate::network::NetworkId;

pub const ALPN: &[u8] = b"x/enroll/1";

const TOKEN_PREFIX: &str = "x1:";
/// Limit for a whole request, dial included.
const TIMEOUT: Duration = Duration::from_secs(15);

/// The token `x invite` prints and `x join` takes.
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
            .context("not an invite: expected x1: and hex")?;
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
}

/// What a node gets back from the issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrolled {
    pub chain: Chain,
    /// Other nodes the issuer has certified.
    pub peers: Vec<Peer>,
}

impl Enrolled {
    /// The member name in the certificate.
    pub fn name(&self) -> &str {
        match &self.chain.member.body.claims {
            Claims::Member(member) => &member.name,
            Claims::Issuer(_) => "",
        }
    }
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
    },
    Renew {
        network: NetworkId,
        chain: Box<Chain>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
enum Reply {
    Enrolled(Box<Enrolled>),
    Refused(String),
}

/// When `chain` is due for renewal: two thirds into the member cert's lifetime.
pub fn renew_at(chain: &Chain) -> u64 {
    chain.member.body.not_before + lifetime(chain) * 2 / 3
}

fn lifetime(chain: &Chain) -> u64 {
    let body = &chain.member.body;
    body.not_after.saturating_sub(body.not_before)
}

/// Redeems `invite` with the issuer, as this endpoint.
pub async fn join(endpoint: &Endpoint, invite: &Invite) -> Result<Enrolled> {
    if invite.expires < cert::now() {
        bail!("the invite has expired");
    }
    let request = Request::Join {
        network: invite.network,
        secret: invite.secret,
    };
    call(endpoint, invite.issuer.clone(), invite.network, &request).await
}

/// Asks `issuer` for a fresh certificate in place of `chain`, which must still be valid.
pub async fn renew(
    endpoint: &Endpoint,
    issuer: EndpointId,
    network: NetworkId,
    chain: Chain,
) -> Result<Enrolled> {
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
) -> Result<Enrolled> {
    let exchange = async {
        let conn = endpoint.connect(issuer, ALPN).await?;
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
    let enrolled = match reply {
        Reply::Enrolled(enrolled) => *enrolled,
        Reply::Refused(why) => bail!("the issuer refused: {why}"),
    };
    enrolled
        .chain
        .verify(
            &network,
            &endpoint.id(),
            cert::now(),
            &Revocations::new(network),
        )
        .context("the issuer sent a certificate that doesn't verify")?;
    Ok(enrolled)
}

/// Signs certificates with the network key, for invites and renewals. Its state (open
/// invites and the name each node holds) is kept in a file.
#[derive(Debug)]
pub struct Issuer {
    key: SecretKey,
    network: NetworkId,
    path: PathBuf,
    state: Mutex<State>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    /// By BLAKE3 hash of the secret.
    invites: HashMap<[u8; 32], Pending>,
    /// By name.
    issued: BTreeMap<String, Issued>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Pending {
    member: Member,
    cert_ttl: u64,
    expires: u64,
    replace: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct Issued {
    node: EndpointId,
    member: Member,
    cert_ttl: u64,
}

impl State {
    fn prune(&mut self, now: u64) {
        self.invites.retain(|_, pending| pending.expires >= now);
    }

    /// Records `member`'s name as `node`'s, its only name.
    fn assign(&mut self, node: EndpointId, member: Member, cert_ttl: u64) {
        self.issued.retain(|_, issued| issued.node != node);
        let issued = Issued {
            node,
            member,
            cert_ttl,
        };
        self.issued.insert(issued.member.name.clone(), issued);
    }

    /// Everyone on record, except `node` if given.
    fn peers(&self, except: Option<EndpointId>) -> Vec<Peer> {
        self.issued
            .iter()
            .filter(|(_, issued)| Some(issued.node) != except)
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
        let state = match std::fs::read(&path) {
            Ok(bytes) => postcard::from_bytes(&bytes).map_err(anyhow::Error::from),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(e.into()),
        }
        .with_context(|| format!("reading {}", path.display()))?;
        Ok(Self {
            network: NetworkId::new(key.public()),
            key,
            path,
            state: Mutex::new(state),
        })
    }

    pub fn network(&self) -> NetworkId {
        self.network
    }

    /// Creates an invite for `spec`, to be redeemed at `addr` (this node).
    pub fn invite(&self, spec: InviteSpec, addr: EndpointAddr, now: u64) -> Result<Invite> {
        let name = &spec.member.name;
        if name.is_empty() {
            bail!("an invite needs a name");
        }
        let mut state = self.lock();
        state.prune(now);
        if !spec.replace && state.issued.contains_key(name) {
            bail!("{name} is taken; pass --replace to give the name to the new node");
        }
        if state.invites.values().any(|p| p.member.name == *name) {
            bail!("an invite for {name} is already open");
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
        state
            .invites
            .insert(*blake3::hash(&secret).as_bytes(), pending);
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
        self.lock().peers(None)
    }

    fn redeem(&self, node: EndpointId, secret: &[u8; 32], now: u64) -> Result<Enrolled> {
        let mut state = self.lock();
        state.prune(now);
        let pending = state
            .invites
            .remove(blake3::hash(secret).as_bytes())
            .context("unknown, used or expired invite")?;
        let name = &pending.member.name;
        if let Some(holder) = state.issued.get(name)
            && holder.node != node
            && !pending.replace
        {
            bail!("{name} was taken meanwhile");
        }
        let chain = self.sign(node, &pending.member, pending.cert_ttl, now)?;
        state.assign(node, pending.member, pending.cert_ttl);
        let peers = state.peers(Some(node));
        self.save(&state)?;
        Ok(Enrolled { chain, peers })
    }

    /// Re-signs a node's certificate with the claims on record for its name. A valid
    /// certificate for a name with no record (signed by hand) creates the record.
    pub fn renew(&self, node: EndpointId, chain: &Chain, now: u64) -> Result<Enrolled> {
        let member = chain
            .verify(&self.network, &node, now, &Revocations::new(self.network))?
            .clone();
        let mut state = self.lock();
        let (member, cert_ttl) = match state.issued.get(&member.name) {
            Some(issued) if issued.node == node => (issued.member.clone(), issued.cert_ttl),
            Some(_) => bail!("{} belongs to another node now", member.name),
            None => {
                let cert_ttl = lifetime(chain);
                state.assign(node, member.clone(), cert_ttl);
                self.save(&state)?;
                (member, cert_ttl)
            }
        };
        let chain = self.sign(node, &member, cert_ttl, now)?;
        Ok(Enrolled {
            chain,
            peers: state.peers(Some(node)),
        })
    }

    fn sign(&self, node: EndpointId, member: &Member, ttl: u64, now: u64) -> Result<Chain> {
        let body = CertBody::new(
            self.network,
            self.key.public(),
            node,
            now,
            ttl,
            Claims::Member(member.clone()),
        );
        Ok(Chain {
            member: Cert::sign(body, &self.key)?,
            issuer: None,
        })
    }

    /// Writes the state through a temporary file, so a crash leaves the old one whole.
    fn save(&self, state: &State) -> Result<()> {
        let tmp = self.path.with_extension("tmp");
        let bytes = postcard::to_stdvec(state).expect("issuer state always serializes");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, &self.path)
            .with_context(|| format!("writing {}", self.path.display()))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("issuer lock poisoned")
    }

    fn answer(&self, node: EndpointId, request: Request) -> Result<Enrolled> {
        let now = cert::now();
        match request {
            Request::Join { network, .. } | Request::Renew { network, .. }
                if network != self.network =>
            {
                bail!("this issuer is for another network")
            }
            Request::Join { secret, .. } => self.redeem(node, &secret, now),
            Request::Renew { chain, .. } => self.renew(node, &chain, now),
        }
    }
}

/// Serves `x/enroll/1` for this node's issuer, while it has one.
#[derive(Debug, Clone, Default)]
pub struct Service(Arc<RwLock<Option<Arc<Issuer>>>>);

impl Service {
    pub fn set(&self, issuer: Option<Issuer>) {
        *self.0.write().expect("issuer lock poisoned") = issuer.map(Arc::new);
    }

    pub fn get(&self) -> Option<Arc<Issuer>> {
        self.0.read().expect("issuer lock poisoned").clone()
    }

    async fn serve(&self, conn: &Connection) -> Result<()> {
        let node = conn.remote_id();
        let (mut send, mut recv) = conn.accept_bi().await?;
        let request: Request = tokio::time::timeout(TIMEOUT, read_frame(&mut recv))
            .await
            .context("timed out waiting for request")??
            .context("peer closed without a request")?;
        let result = match self.get() {
            Some(issuer) => issuer.answer(node, request),
            None => Err(anyhow!("this node isn't an issuer")),
        };
        let reply = match result {
            Ok(enrolled) => {
                tracing::info!(node = %node.fmt_short(), name = enrolled.name(), "issued certificate");
                Reply::Enrolled(Box::new(enrolled))
            }
            Err(e) => {
                tracing::info!(node = %node.fmt_short(), "refused enrollment: {e:#}");
                Reply::Refused(format!("{e:#}"))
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
        if let Err(e) = self.serve(&conn).await {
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
        }
    }

    fn issuer(dir: &TempDir) -> Issuer {
        Issuer::open(SecretKey::generate(), dir.path().join("issuer")).unwrap()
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

    fn member(enrolled: &Enrolled) -> &Member {
        match &enrolled.chain.member.body.claims {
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
        assert!(Invite::from_text("x1:zz").is_err());
        assert!(Invite::from_text("xcert1:00").is_err());
    }

    #[test]
    fn redeem_signs_the_invited_claims_once() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(spec("build-01"), addr(), 1_000).unwrap();
        assert_eq!(invite.expires, 1_000 + 3_600);

        let n = node();
        let enrolled = issuer.redeem(n, &invite.secret, 1_100).unwrap();
        let body = &enrolled.chain.member.body;
        assert_eq!(body.subject, n);
        assert_eq!(body.not_after - body.not_before, 30 * DAY);
        assert_eq!(member(&enrolled).tags, ["server"]);
        enrolled
            .chain
            .verify(
                &issuer.network(),
                &n,
                1_100,
                &Revocations::new(issuer.network()),
            )
            .unwrap();

        let again = issuer.redeem(node(), &invite.secret, 1_200).unwrap_err();
        assert!(again.to_string().contains("unknown"), "{again}");
    }

    #[test]
    fn expired_or_unknown_invites_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(spec("a"), addr(), 1_000).unwrap();
        assert!(
            issuer
                .redeem(node(), &invite.secret, 1_000 + 3_601)
                .is_err()
        );
        assert!(issuer.redeem(node(), &[0; 32], 1_000).is_err());
    }

    #[test]
    fn names_are_unique_unless_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(spec("a"), addr(), 0).unwrap();
        // A second open invite for the same name.
        assert!(issuer.invite(spec("a"), addr(), 0).is_err());
        let first = node();
        issuer.redeem(first, &invite.secret, 0).unwrap();
        // The name is now taken.
        let err = issuer.invite(spec("a"), addr(), 0).unwrap_err();
        assert!(err.to_string().contains("--replace"), "{err}");

        let mut replace = spec("a");
        replace.replace = true;
        let invite = issuer.invite(replace, addr(), 0).unwrap();
        let second = node();
        let enrolled = issuer.redeem(second, &invite.secret, 0).unwrap();
        assert_eq!(issuer.peers(), [peer("a", second)]);
        assert!(enrolled.peers.is_empty());
    }

    #[test]
    fn rejoining_keeps_one_name_per_node() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        let invite = issuer.invite(spec("old"), addr(), 0).unwrap();
        issuer.redeem(n, &invite.secret, 0).unwrap();
        let invite = issuer.invite(spec("new"), addr(), 0).unwrap();
        issuer.redeem(n, &invite.secret, 0).unwrap();
        assert_eq!(issuer.peers(), [peer("new", n)]);
    }

    #[test]
    fn redeem_lists_the_other_peers() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let (a, b) = (node(), node());
        let invite = issuer.invite(spec("a"), addr(), 0).unwrap();
        issuer.redeem(a, &invite.secret, 0).unwrap();
        let invite = issuer.invite(spec("b"), addr(), 0).unwrap();
        let enrolled = issuer.redeem(b, &invite.secret, 0).unwrap();
        assert_eq!(enrolled.peers, [peer("a", a)]);
    }

    #[test]
    fn renew_uses_the_claims_on_record() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        let invite = issuer.invite(spec("a"), addr(), 0).unwrap();
        let first = issuer.redeem(n, &invite.secret, 0).unwrap();

        let renewed = issuer.renew(n, &first.chain, 20 * DAY).unwrap();
        let body = &renewed.chain.member.body;
        assert_eq!(body.not_before, 20 * DAY);
        assert_eq!(body.not_after, 50 * DAY);
        assert_eq!(member(&renewed), member(&first));
    }

    #[test]
    fn renew_refuses_expired_foreign_and_replaced_certs() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let n = node();
        let invite = issuer.invite(spec("a"), addr(), 0).unwrap();
        let first = issuer.redeem(n, &invite.secret, 0).unwrap();

        let expired = issuer.renew(n, &first.chain, 31 * DAY).unwrap_err();
        assert!(expired.to_string().contains("expired"), "{expired}");
        // Someone else presenting the chain.
        assert!(issuer.renew(node(), &first.chain, DAY).is_err());

        let mut replace = spec("a");
        replace.replace = true;
        let invite = issuer.invite(replace, addr(), DAY).unwrap();
        issuer.redeem(node(), &invite.secret, DAY).unwrap();
        let replaced = issuer.renew(n, &first.chain, 2 * DAY).unwrap_err();
        assert!(replaced.to_string().contains("another node"), "{replaced}");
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
        let renewed = issuer.renew(n, &chain, 5 * DAY).unwrap();
        assert_eq!(renewed.chain.member.body.not_after, 12 * DAY);
        assert_eq!(issuer.peers(), [peer("home", n)]);
    }

    #[test]
    fn state_survives_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let key = SecretKey::generate();
        let path = dir.path().join("issuer");
        let invite = {
            let issuer = Issuer::open(key.clone(), path.clone()).unwrap();
            issuer.invite(spec("a"), addr(), 0).unwrap()
        };
        let issuer = Issuer::open(key, path).unwrap();
        issuer.redeem(node(), &invite.secret, 0).unwrap();
        assert_eq!(issuer.peers().len(), 1);
    }

    #[test]
    fn renew_at_is_two_thirds_in() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let invite = issuer.invite(spec("a"), addr(), 0).unwrap();
        let enrolled = issuer.redeem(node(), &invite.secret, 300).unwrap();
        assert_eq!(renew_at(&enrolled.chain), 300 + 20 * DAY);
    }

    #[tokio::test]
    async fn join_and_renew_over_the_network() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(&dir);
        let network = issuer.network();
        let service = Service::default();
        service.set(Some(issuer));

        let server = bind().await;
        let router = Router::builder(server.clone())
            .accept(ALPN, service.clone())
            .spawn();
        let invite = service
            .get()
            .unwrap()
            .invite(spec("a"), loopback_addr(&server), cert::now())
            .unwrap();

        let client = bind().await;
        let enrolled = join(&client, &invite).await.unwrap();
        assert_eq!(enrolled.chain.member.body.subject, client.id());

        // Renewal dials by id alone, so give the client the issuer's address.
        let lookup = iroh::address_lookup::MemoryLookup::new();
        lookup.add_endpoint_info(loopback_addr(&server));
        client.address_lookup().unwrap().add(lookup);
        let renewed = renew(&client, server.id(), network, enrolled.chain)
            .await
            .unwrap();
        assert_eq!(renewed.chain.member.body.subject, client.id());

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
