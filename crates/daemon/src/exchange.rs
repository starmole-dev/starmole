//! The auth service's side of `starmole/exchange/1`. A machine shows a proof, this node
//! runs the verifier configured for its kind, passes the conversation back and forth, and
//! signs the machine a certificate with what the verifier says it's worth, cut down to
//! what the network key lets this node sign.
//!
//! A verifier is any program. It gets `{"proof": "..."}` as its first line on stdin and
//! `STARMOLE_PEER`, `STARMOLE_NETWORK` and `STARMOLE_KIND` in its environment, and answers
//! with one JSON object per line:
//!
//! | line | meaning |
//! |---|---|
//! | `{"show": "text"}` | shown to the person signing in |
//! | `{"ask": {"text": "...", "secret": true}}` | asked of them; the answer comes back as `{"answer": "..."}` |
//! | `{"claims": {"user": "...", "groups": [...], ...}}` | the proof checks out |
//! | `{"refuse": "reason"}` | it doesn't |

use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{EndpointId, SecretKey};
use serde::{Deserialize, Serialize};
use starmole_core::audit;
use starmole_core::cert::{
    self, Cert, CertBody, Chain, Claims as CertClaims, IssuerLimits, Member, Revocations,
};
use starmole_core::config::ExchangeConfig;
use starmole_core::exchange::{Answer, Hello, OlderHello, Step};
use starmole_core::framing::{read_frame_or, read_frame_within, write_frame};
use starmole_core::identity::{Credential, Source, Trust};
use starmole_core::limits::STRANGER_FRAME;
use starmole_core::membership::Membership;
use starmole_core::naming;
use starmole_core::network::NetworkId;
use starmole_core::network_policy::AuthService;
use starmole_core::policy::CertCache;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Notify;
use tokio::task::JoinSet;

/// How long a whole sign-in may take, a sign-in at an identity provider included.
const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(600);
/// How long a machine may take to send its proof, or to start another sign-in.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// What a verifier says a proof is worth.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    /// The machine's name, in place of the one on its current certificate.
    name: Option<String>,
    user: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    /// Seconds.
    ttl: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum FromVerifier {
    Show(String),
    Ask {
        text: String,
        #[serde(default)]
        secret: bool,
    },
    Claims(Claims),
    Refuse(String),
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum ToVerifier<'a> {
    Proof(&'a str),
    Answer(&'a str),
}

/// Why a sign-in was refused, as the machine signing in is told.
struct Refusal(String);

impl Refusal {
    fn new(why: impl Into<String>) -> Self {
        Self(why.into())
    }

    /// For failures on this side: logged in full, reported vaguely.
    fn internal(e: anyhow::Error) -> Self {
        tracing::warn!("sign-in failed: {e:#}");
        Self::new("the auth service couldn't check the proof")
    }
}

/// Sign-ins at once. Anyone may start one, and each runs a program, so there's a cap.
const MAX_SIGN_INS: usize = 16;

/// The sign-ins under way, oldest first.
#[derive(Debug, Default)]
struct Slots(Mutex<VecDeque<Entry>>);

#[derive(Debug)]
struct Entry {
    peer: EndpointId,
    /// Whether it was a member already when it started.
    member: bool,
    /// Told when the sign-in has to make room for another.
    ended: Arc<Notify>,
}

/// A place among the [`Slots`], given back when dropped.
struct Slot<'a> {
    slots: &'a Slots,
    ended: Arc<Notify>,
}

impl Slots {
    /// Takes a place for `peer`, ending the sign-in it had under way, if any. When all are
    /// taken it ends the oldest one by a stranger: refusing the new one instead would let
    /// strangers who never finish keep everyone else out. Members aren't ended for others, so
    /// `None` when they have all the places.
    fn take(&self, peer: EndpointId, member: bool) -> Option<Slot<'_>> {
        let mut entries = self.0.lock().expect("sign-in slots lock poisoned");
        let own = entries.iter().position(|entry| entry.peer == peer);
        let ending = match own {
            None if entries.len() >= MAX_SIGN_INS => {
                Some(entries.iter().position(|entry| !entry.member)?)
            }
            own => own,
        };
        if let Some(entry) = ending.and_then(|at| entries.remove(at)) {
            entry.ended.notify_one();
        }
        let ended = Arc::new(Notify::new());
        entries.push_back(Entry {
            peer,
            member,
            ended: ended.clone(),
        });
        Some(Slot { slots: self, ended })
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut entries = self.slots.0.lock().expect("sign-in slots lock poisoned");
        entries.retain(|entry| !Arc::ptr_eq(&entry.ended, &self.ended));
    }
}

/// What a sign-in goes by.
struct Terms {
    /// This node's issuer certificate from the network policy.
    issuer: Cert,
    limits: IssuerLimits,
    /// The command that checks the proof.
    verifier: String,
    /// The longest certificate the config allows, in seconds.
    ttl: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct ExchangeServer {
    key: SecretKey,
    membership: Membership,
    certs: Arc<CertCache>,
    config: Arc<RwLock<ExchangeConfig>>,
    slots: Arc<Slots>,
}

impl ProtocolHandler for ExchangeServer {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let peer = conn.remote_id();
        // Ended with the connection, and their verifiers with them.
        let mut sign_ins = JoinSet::new();
        loop {
            tokio::select! {
                accepted = conn.accept_bi() => {
                    let Ok((send, recv)) = accepted else {
                        return Ok(());
                    };
                    let server = self.clone();
                    sign_ins.spawn(async move {
                        if let Err(e) = server.serve(peer, send, recv).await {
                            tracing::debug!(peer = %peer.fmt_short(), "sign-in ended: {e:#}");
                        }
                    });
                }
                Some(_) = sign_ins.join_next() => {}
                () = tokio::time::sleep(HELLO_TIMEOUT), if sign_ins.is_empty() => {
                    conn.close(0u32.into(), b"idle");
                    return Ok(());
                }
            }
        }
    }
}

impl ExchangeServer {
    pub(crate) fn new(
        key: SecretKey,
        membership: Membership,
        certs: Arc<CertCache>,
        config: Arc<RwLock<ExchangeConfig>>,
    ) -> Self {
        Self {
            key,
            membership,
            certs,
            config,
            slots: Arc::default(),
        }
    }

    async fn serve(&self, peer: EndpointId, send: SendStream, recv: RecvStream) -> Result<()> {
        let mut stream = tokio::io::join(recv, send);
        let hello: Hello = tokio::time::timeout(
            HELLO_TIMEOUT,
            read_frame_or::<_, _, OlderHello>(&mut stream, STRANGER_FRAME),
        )
        .await
        .context("timed out waiting for a sign-in")??
        .context("stream closed before a sign-in")?;
        let signed = self.sign_in_within_limits(peer, &hello, &mut stream).await;
        let kind = &hello.kind;
        let step = match signed {
            Ok(chain) => {
                let name = chain.name().to_string();
                tracing::info!(target: audit::TARGET, event = "exchange.issued", %peer, kind, name, "signed in");
                Step::Done(Box::new(chain))
            }
            Err(Refusal(reason)) => {
                tracing::warn!(target: audit::TARGET, event = "exchange.refused", %peer, kind, reason, "sign-in refused");
                Step::Refused(reason)
            }
        };
        write_frame(&mut stream, &step).await?;
        // Wait for the machine to have it before the connection goes.
        let (_, mut send) = stream.into_inner();
        send.finish()?;
        tokio::time::timeout(HELLO_TIMEOUT, send.stopped()).await??;
        Ok(())
    }

    /// Signs `peer` in, in one of the [`Slots`]. What can't succeed anyway doesn't get one.
    async fn sign_in_within_limits(
        &self,
        peer: EndpointId,
        hello: &Hello,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> Result<Chain, Refusal> {
        let terms = self.terms(hello)?;
        let member = self
            .certs
            .with_identity(&peer, cert::now(), |_| ())
            .is_some();
        let too_many = || Refusal::new("too many sign-ins at once; try again shortly");
        let slot = self.slots.take(peer, member).ok_or_else(too_many)?;
        tokio::select! {
            signed = self.sign_in(peer, hello, terms, stream) => signed,
            () = slot.ended.notified() => Err(too_many()),
            () = tokio::time::sleep(SIGN_IN_TIMEOUT) => {
                Err(Refusal::new("the sign-in took too long"))
            }
        }
    }

    /// Signs `peer`, which signed in here, a certificate like `held`, the one it has, but with
    /// `tags`, issued at `now`. It ends when that one does. The next sign-in goes by the new one.
    pub(crate) fn retag(
        &self,
        peer: EndpointId,
        held: &Chain,
        tags: Vec<String>,
        now: u64,
    ) -> Result<Chain> {
        let CertClaims::Member(member) = &held.member.body.claims else {
            bail!("{} has no member certificate", peer.fmt_short());
        };
        let member = Member {
            tags,
            ..member.clone()
        };
        let service = self
            .service(held.member.body.network)
            .context("this node isn't an auth service any more")?;
        self.sign(
            peer,
            member,
            held.ends().saturating_sub(now),
            now,
            &service.cert,
        )
    }

    /// What the network policy says of this node as an auth service for `network`.
    fn service(&self, network: NetworkId) -> Option<AuthService> {
        let me = self.key.public();
        let policy = self
            .membership
            .policy()
            .filter(|policy| policy.body().network == network)?;
        let mut services = policy.body().auth.iter();
        services.find(|service| service.node == me).cloned()
    }

    /// What this node goes by for `hello`, if it's an auth service that takes it.
    fn terms(&self, hello: &Hello) -> Result<Terms, Refusal> {
        let me = self.key.public();
        let now = cert::now();
        let service = self
            .service(hello.network)
            .ok_or_else(|| Refusal::new("this node isn't an auth service for that network"))?;
        let limits = service
            .cert
            .verify_issuer(&hello.network, &me, now)
            .map_err(|e| {
                Refusal::internal(anyhow::Error::new(e).context("this node's issuer certificate"))
            })?
            .clone();
        let (verifier, ttl) = {
            let config = self.config.read().expect("exchange config lock poisoned");
            let verifier = config
                .verifiers
                .get(&hello.kind)
                .filter(|_| service.kinds.contains(&hello.kind))
                .cloned();
            (verifier, config.ttl)
        };
        let verifier = verifier.ok_or_else(|| {
            Refusal::new(format!(
                "this auth service doesn't take {} proofs",
                hello.kind
            ))
        })?;
        Ok(Terms {
            issuer: service.cert.clone(),
            limits,
            verifier,
            ttl,
        })
    }

    async fn sign_in(
        &self,
        peer: EndpointId,
        hello: &Hello,
        terms: Terms,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> Result<Chain, Refusal> {
        let Terms {
            issuer,
            limits,
            verifier,
            ttl,
        } = terms;
        let now = cert::now();
        let claims = run_verifier(&verifier, peer, hello, stream).await?;
        match claims.name.as_deref() {
            Some("") => return Err(Refusal::new("the verifier gave the machine an empty name")),
            Some(name) if name.parse::<EndpointId>().is_ok() => {
                return Err(Refusal::new(format!(
                    "the verifier named the machine {name:?}, which looks like a node id"
                )));
            }
            _ => {}
        }
        let ttl = [
            ttl,
            limits.max_ttl,
            issuer.body.not_after.saturating_sub(now),
        ]
        .into_iter()
        .chain(claims.ttl)
        .min()
        .expect("not empty");
        let host = hello.host.as_deref();
        let member =
            limits.cut(self.member(peer, host, claims, |name| limits.allows_name(name), now));
        if !limits.allows_name(&member.name) {
            return Err(Refusal::new(format!(
                "this auth service may not sign certificates named {}; whoever holds the \
                 network key can allow it with `starmole net auth add ... --names`",
                member.name
            )));
        }
        self.sign(peer, member, ttl, now, &issuer)
            .map_err(Refusal::internal)
    }

    /// The member claims for `peer`: the name, user, groups and tags the verifier gave, plus
    /// the name, tags and addresses of the certificate it holds now, so the machine keeps
    /// them. A name from the verifier still has to be one the issuer certificate allows.
    ///
    /// A machine with no name of its own, or only its short id, is named `host.user` from the
    /// host name it sent and the user signing in, with a number added when another machine has
    /// that; its short id when it sent no host name or `allowed` refuses the name.
    fn member(
        &self,
        peer: EndpointId,
        host: Option<&str>,
        claims: Claims,
        allowed: impl Fn(&str) -> bool,
        now: u64,
    ) -> Member {
        let current = self
            .certs
            .with_identity(&peer, now, |_| ())
            .and_then(|()| match self.certs.credential(&peer)? {
                Credential::Chain(chain) => match chain.member.body.claims {
                    CertClaims::Member(member) => Some(member),
                    CertClaims::Issuer(_) => None,
                },
                Credential::Ssh(_) => None,
            })
            .unwrap_or_default();
        let mut tags = current.tags;
        for tag in claims.tags {
            if !tags.contains(&tag) {
                tags.push(tag);
            }
        }
        let short = peer.fmt_short().to_string();
        let own = Some(current.name).filter(|name| !name.is_empty() && *name != short);
        let name = claims.name.or(own).unwrap_or_else(|| {
            host.and_then(|host| naming::signed_in(host, claims.user.as_deref()))
                .map(|name| naming::unused(&name, |name| self.certs.name_taken(name, peer, now)))
                .filter(|name| allowed(name))
                .unwrap_or(short)
        });
        Member {
            name,
            tags,
            user: claims.user,
            groups: claims.groups,
            ipv4: current.ipv4,
            routes: current.routes,
        }
    }

    fn sign(
        &self,
        peer: EndpointId,
        member: Member,
        ttl: u64,
        now: u64,
        issuer: &Cert,
    ) -> Result<Chain> {
        let network = issuer.body.network;
        let body = CertBody::new(
            network,
            self.key.public(),
            peer,
            now,
            ttl,
            CertClaims::Member(member),
        );
        let chain = Chain {
            member: Cert::sign(body, &self.key)?,
            issuer: Some(issuer.clone()),
        };
        let mut revocations = Revocations::new(network);
        if let Some(list) = self.membership.revocations() {
            revocations.update(list)?;
        }
        // Taking it now lets the machine use it here right away, before any sync.
        let trust = Trust {
            network: &network,
            revocations: &revocations,
            ssh_cas: &[],
        };
        self.certs.insert(
            Credential::Chain(chain.clone()),
            Source::Subject,
            &trust,
            &peer,
            now,
        )?;
        Ok(chain)
    }
}

/// Runs `command` on `hello`'s proof, passing what it shows and asks to the machine on
/// `stream` and the answers back, until it hands out claims or refuses.
async fn run_verifier(
    command: &str,
    peer: EndpointId,
    hello: &Hello,
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> Result<Claims, Refusal> {
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(command)
        .env("STARMOLE_PEER", peer.to_string())
        .env("STARMOLE_NETWORK", hello.network.to_string())
        .env("STARMOLE_KIND", &hello.kind)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("running {command:?}"))
        .map_err(Refusal::internal)?;
    let mut stdin = child.stdin.take().expect("piped");
    let mut lines = BufReader::new(child.stdout.take().expect("piped")).lines();
    send(&mut stdin, &ToVerifier::Proof(&hello.proof)).await?;
    loop {
        let line = lines
            .next_line()
            .await
            .context("reading from the verifier")
            .map_err(Refusal::internal)?
            .ok_or_else(|| Refusal::new("the verifier ended without an answer"))?;
        let message: FromVerifier = serde_json::from_str(&line)
            .with_context(|| format!("the verifier said {line:?}"))
            .map_err(Refusal::internal)?;
        match message {
            FromVerifier::Show(text) => to_machine(stream, &Step::Show(text)).await?,
            FromVerifier::Ask { text, secret } => {
                to_machine(stream, &Step::Ask { text, secret }).await?;
                let Some(Answer(answer)) = read_frame_within(stream, STRANGER_FRAME)
                    .await
                    .map_err(|e| Refusal::internal(e.into()))?
                else {
                    return Err(Refusal::new("no answer"));
                };
                send(&mut stdin, &ToVerifier::Answer(&answer)).await?;
            }
            FromVerifier::Claims(claims) => return Ok(claims),
            FromVerifier::Refuse(why) => return Err(Refusal(why)),
        }
    }
}

async fn send(
    stdin: &mut tokio::process::ChildStdin,
    message: &ToVerifier<'_>,
) -> Result<(), Refusal> {
    let mut line = serde_json::to_vec(message).expect("verifier messages always serialize");
    line.push(b'\n');
    stdin
        .write_all(&line)
        .await
        .context("writing to the verifier")
        .map_err(Refusal::internal)
}

async fn to_machine(stream: &mut (impl AsyncWrite + Unpin), step: &Step) -> Result<(), Refusal> {
    write_frame(stream, step)
        .await
        .map_err(|e| Refusal::internal(e.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> EndpointId {
        SecretKey::generate().public()
    }

    /// Whether `slot` was told to make room.
    async fn ended(slot: &Slot<'_>) -> bool {
        let told = tokio::time::timeout(Duration::ZERO, slot.ended.notified());
        told.await.is_ok()
    }

    #[tokio::test]
    async fn a_full_house_ends_the_oldest_stranger_and_no_member() {
        let slots = Slots::default();
        let member = slots.take(peer(), true).unwrap();
        let mut strangers: Vec<_> = (1..MAX_SIGN_INS)
            .map(|_| slots.take(peer(), false).unwrap())
            .collect();
        assert!(!ended(&strangers[0]).await, "there was room");

        let newest = slots.take(peer(), false).unwrap();
        assert!(ended(&strangers[0]).await);
        assert!(!ended(&strangers[1]).await);
        assert!(!ended(&member).await);

        // The one ended gives back nothing, as its place is taken; another does.
        strangers.remove(0);
        strangers.remove(0);
        let _more = slots.take(peer(), false).unwrap();
        assert!(!ended(&strangers[0]).await, "there was room");
        assert!(!ended(&newest).await);
    }

    #[test]
    fn members_with_all_the_places_keep_them() {
        let slots = Slots::default();
        let mut members: Vec<_> = (0..MAX_SIGN_INS)
            .map(|_| slots.take(peer(), true).unwrap())
            .collect();
        assert!(slots.take(peer(), false).is_none());
        assert!(slots.take(peer(), true).is_none());
        members.pop();
        assert!(slots.take(peer(), false).is_some());
    }

    #[tokio::test]
    async fn a_machine_has_one_sign_in_at_a_time() {
        let slots = Slots::default();
        let (machine, other) = (peer(), slots.take(peer(), false).unwrap());
        let first = slots.take(machine, true).unwrap();
        let _second = slots.take(machine, true).unwrap();
        assert!(ended(&first).await);
        assert!(!ended(&other).await);
        assert_eq!(slots.0.lock().unwrap().len(), 2);
    }
}
