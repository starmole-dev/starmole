//! Invites, joins and certificate renewal: the daemon's side of `starmole/enroll/1`.

use std::sync::Weak;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use starmole_core::cert::{self, Cert, Chain, Revocations};
use starmole_core::config::ConfigDir;
use starmole_core::enroll::{self, Invite, InviteSpec, Issuer};
use starmole_core::exchange::{self, Hello};
use starmole_core::identity::Credential;
use starmole_core::install;
use starmole_core::network::NetworkId;
use starmole_core::{EndpointId, SecretKey};

use crate::ipc::Response;
use crate::{Inner, Task};

/// Longest wait between checks of whether the certificate is due for renewal.
const CHECK: Duration = Duration::from_secs(3_600);
/// Wait after a failed renewal.
const RETRY: Duration = Duration::from_secs(300);
/// How often to look at the clock while it keeps this node's certificate from counting.
const CLOCK_POLL: Duration = Duration::from_secs(5);

/// The issuer for the configured network, from `issuer.cert` signing with this node's
/// `key`. The daemon never reads `network.key`: what needs it, the CLI signs.
pub(crate) fn load_issuer(
    dir: &ConfigDir,
    network: Option<NetworkId>,
    key: &SecretKey,
) -> Option<Issuer> {
    let cert = read_issuer_cert(dir, network?)?;
    Issuer::delegated(key.clone(), cert, dir.issuer_state(), cert::now())
        .inspect_err(|e| tracing::warn!("not issuing certificates: {e:#}"))
        .ok()
}

/// The certificate in `issuer.cert`, if there is one for `network`.
fn read_issuer_cert(dir: &ConfigDir, network: NetworkId) -> Option<Cert> {
    let issuer_cert = dir.issuer_cert();
    if !issuer_cert.exists() {
        if dir.network_key().exists() {
            tracing::warn!(
                "not issuing certificates: the daemon no longer signs with network.key. To \
                 keep inviting and renewing from here, run: starmole net sign-issuer --any \
                 | starmole cert install -"
            );
        }
        return None;
    }
    std::fs::read_to_string(&issuer_cert)
        .with_context(|| format!("reading {}", issuer_cert.display()))
        .and_then(|text| {
            let cert = Cert::from_issuer_text(&text)?;
            if cert.body.network != network {
                bail!("{} is for another network", issuer_cert.display());
            }
            Ok(cert)
        })
        .inspect_err(|e| tracing::warn!("not issuing certificates: {e:#}"))
        .ok()
}

/// Renews this node's certificate when it is due, until dropped. Rechecks on reload.
pub(crate) fn spawn_renewal(inner: Weak<Inner>) -> Task {
    Task(tokio::spawn(async move {
        loop {
            let Some(this) = inner.upgrade() else {
                return;
            };
            let wait = this.renew_if_due().await;
            let (wake, own) = (this.cert_changed.clone(), this.membership.own_changed());
            drop(this);
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = wake.notified() => {}
                () = own.notified() => {
                    if let Some(this) = inner.upgrade() {
                        this.keep_newer_own().await;
                    }
                }
            }
        }
    }))
}

impl Inner {
    pub(crate) fn invite(&self, spec: InviteSpec) -> Result<Invite> {
        let issuer = self
            .issuer
            .get()
            .context("this node isn't an issuer: it needs [network] id and issuer.cert")?;
        let members = self.membership.identities();
        issuer.invite(spec, self.endpoint.addr(), &members, cert::now())
    }

    /// Issues under what `issuer.cert` holds now, or stops when that's gone or no good.
    pub(crate) fn use_issuer_cert(&self, network: Option<NetworkId>) {
        let running = self.issuer.get().filter(|i| Some(i.network()) == network);
        // The same issuer goes on, so an invite being made or redeemed now isn't lost.
        if let Some(issuer) = running
            && let Some(cert) = read_issuer_cert(&self.dir, issuer.network())
            && issuer.set_cert(cert, cert::now()).is_ok()
        {
            return;
        }
        let issuer = load_issuer(&self.dir, network, self.endpoint.secret_key());
        self.issuer.set(issuer);
    }

    /// Retags a member through this node's issuer, or as the auth service it signed in at.
    /// Its new certificate goes to the others now; the member takes it from them, or installs
    /// it here if it's this node.
    pub(crate) async fn retag(&self, name_or_node: &str, tags: Vec<String>) -> Result<Chain> {
        let signed_in = self.signed_in_here(name_or_node)?;
        let now = self.newer_than_held(name_or_node);
        let chain = match signed_in {
            Some((node, held)) => self.exchange.retag(node, &held, tags, now)?,
            None => self.issuer.retag(name_or_node, tags, now)?,
        };
        if chain.member.body.subject == self.endpoint.id() {
            self.install(&chain).await?;
        } else {
            self.membership.spread(Credential::Chain(chain.clone()))?;
        }
        Ok(chain)
    }

    /// The time to issue `name_or_node` a new certificate at: now, or right after the one it
    /// has when this machine's clock isn't past that yet. The newest one counts, by the second.
    fn newer_than_held(&self, name_or_node: &str) -> u64 {
        let held = self
            .resolve(name_or_node)
            .ok()
            .and_then(|node| self.policy.cache.credential(&node));
        held.map_or(0, |held| held.issued() + 1).max(cert::now())
    }

    /// The machine and its certificate, if it got that by signing in here and isn't on record
    /// with the issuer. Fails when somebody else signed the one it uses: members only take a
    /// new one from the same signer, so one from here would change nothing.
    fn signed_in_here(&self, name_or_node: &str) -> Result<Option<(EndpointId, Chain)>> {
        let me = self.endpoint.id();
        let Some(node) = self.resolve(name_or_node).ok().filter(|node| *node != me) else {
            return Ok(None);
        };
        let chain = match self.policy.cache.credential(&node) {
            Some(Credential::Chain(chain)) if chain.ends() > cert::now() => chain,
            _ => return Ok(None),
        };
        let signer = chain.member.body.issuer;
        if signer == *chain.member.body.network.public_key() {
            bail!(
                "{name_or_node}'s certificate was signed with the network key, so one from here \
                 wouldn't replace it. Sign it a new one there with `starmole net sign`"
            );
        }
        if signer != me {
            let signer = self
                .cert_name(&signer)
                .unwrap_or_else(|| signer.fmt_short().to_string());
            bail!(
                "{name_or_node} got the certificate it uses from {signer}, so one from here \
                 wouldn't replace it. Run `starmole retag` there"
            );
        }
        let on_record = self
            .issuer
            .get()
            .is_some_and(|issuer| issuer.peers().iter().any(|p| p.node == node));
        Ok((!on_record).then_some((node, chain)))
    }

    /// Saves the newer certificate a peer passed on for this node, as after a retag.
    async fn keep_newer_own(&self) {
        if let Some((_, Credential::Chain(chain))) = self.membership.own()
            && let Err(e) = self.install(&chain).await
        {
            tracing::warn!("couldn't save this node's new certificate: {e:#}");
        }
    }

    pub(crate) async fn join(&self, token: &str) -> Result<Response> {
        let invite = Invite::from_text(token)?;
        let current = self.config.read().expect("config lock poisoned").network.id;
        if let Some(current) = current
            && current != invite.network
        {
            bail!("this node is already in network {current}");
        }
        if let Some(lookup) = &self.static_addrs {
            lookup.add_endpoint_info(invite.issuer.clone());
        }
        let chain = enroll::join(&self.endpoint, &invite).await?;
        let issuer = invite.issuer.id;
        self.dir.join_network(invite.network, issuer)?;
        self.install(&chain).await?;
        tracing::info!(network = %invite.network, "joined network");
        // The invite is used up, so the certificate is kept: it counts once the clock is
        // right, which the renewal loop watches for.
        if let Some(behind) = cert::clock_behind(chain.member.body.not_before, cert::now()) {
            bail!(
                "joined network {} as {}, but {behind}, so its certificate doesn't count \
                 yet. Set the clock right (is NTP running?) and it will within seconds.",
                invite.network,
                chain.name()
            );
        }

        // The issuer knows every member; syncing with it makes their names resolve.
        let membership = self.membership.clone();
        tokio::spawn(async move {
            membership.learn_peer(issuer).await;
            if let Err(e) = membership.sync_with(issuer).await {
                tracing::debug!("first sync with the issuer failed: {e:#}");
            }
        });
        Ok(Response::Joined {
            network: invite.network,
            name: chain.name().to_string(),
        })
    }

    /// While the saved certificate doesn't count because this machine's clock is behind,
    /// as on a machine that joined before NTP set its clock, checks often and reloads
    /// once it does.
    async fn wait_for_the_clock(&self) -> Duration {
        let saved = std::fs::read_to_string(self.dir.cert_file())
            .ok()
            .and_then(|text| Chain::from_text(&text).ok());
        let Some(saved) = saved else { return CHECK };
        if cert::clock_behind(saved.member.body.not_before, cert::now()).is_some() {
            return CLOCK_POLL;
        }
        // Only once it verifies: a reload wakes this loop again.
        let network = self.config.read().expect("config lock poisoned").network.id;
        if crate::own_chain(&self.dir, &self.endpoint.id(), network).is_some()
            && let Err(e) = self.refresh().await
        {
            tracing::warn!("reload failed: {e:#}");
        }
        CHECK
    }

    /// Renews the certificate if it is due. Returns how long to wait before checking
    /// again.
    async fn renew_if_due(&self) -> Duration {
        let helper = {
            let config = self.config.read().expect("config lock poisoned");
            let credential = &config.credential;
            credential.helper.clone().filter(|_| credential.renew)
        };
        let signed_in = |chain: &Chain| {
            self.membership
                .policy()
                .is_some_and(|policy| policy.signed_in(chain))
        };
        let (due, helper) = match (self.membership.own(), helper) {
            (Some((network, Credential::Chain(chain))), _) if !signed_in(&chain) => {
                return self.renew_when_due(network, chain).await;
            }
            // Without the helper, a credential from a sign-in isn't renewed: when it runs
            // out, the person signs in again.
            (Some((_, Credential::Chain(_))), None) => return CHECK,
            (_, None) => return self.wait_for_the_clock().await,
            (Some((_, Credential::Chain(chain))), Some(helper)) => {
                (enroll::renew_at(&chain), helper)
            }
            (Some((_, Credential::Ssh(ssh))), Some(helper)) => {
                let (after, before) = (ssh.valid_after(), ssh.valid_before());
                (after + before.saturating_sub(after) * 2 / 3, helper)
            }
            (None, Some(helper)) => {
                let wait = self.wait_for_the_clock().await;
                if wait == CLOCK_POLL {
                    return wait;
                }
                if self.membership.own().is_some() {
                    return Duration::ZERO;
                }
                (0, helper)
            }
        };
        let now = cert::now();
        if now < due {
            return Duration::from_secs(due - now).min(CHECK);
        }
        match self.sign_in(&helper).await {
            Ok(()) => {
                tracing::info!("signed in with the credential helper");
                self.renewal_failed(None);
                Duration::ZERO
            }
            Err(e) => {
                tracing::warn!("signing in with the credential helper failed: {e:#}");
                self.renewal_failed(Some(format!("{e:#}")));
                RETRY
            }
        }
    }

    async fn renew_when_due(&self, network: NetworkId, chain: Chain) -> Duration {
        let (now, due) = (cert::now(), enroll::renew_at(&chain));
        if now < due {
            return Duration::from_secs(due - now).min(CHECK);
        }
        match self.renew(network, chain).await {
            Ok(()) => {
                tracing::info!("renewed certificate");
                self.renewal_failed(None);
                Duration::ZERO
            }
            Err(e) => {
                tracing::warn!("certificate renewal failed: {e:#}");
                self.renewal_failed(Some(format!("{e:#}")));
                RETRY
            }
        }
    }

    /// Runs the credential helper and trades what it prints for a certificate at the
    /// network's auth service (the one in config, until there's a network policy), or
    /// installs it as it is when there's none, as `starmole login` does. Nobody is there to
    /// answer questions, so a verifier asking one fails it.
    async fn sign_in(&self, helper: &str) -> Result<()> {
        let me = self.endpoint.id();
        let (network, hint) = {
            let config = self.config.read().expect("config lock poisoned");
            (config.network.id, config.credential.service.clone())
        };
        let network = network.context("set [network] id in config.toml first")?;
        let proof = exchange::run_helper(helper, &me, Some(network)).await?;
        let policy = self.membership.policy();
        let picked = exchange::pick(policy.as_ref(), hint.as_ref(), None, &proof);
        let Some((service, kind)) = picked else {
            install::install(&self.dir, &proof, &me, Some(network))?;
            return self.refresh().await;
        };
        let (send, recv) = self
            .connection(service, exchange::ALPN)
            .await?
            .open_bi()
            .await?;
        let hello = Hello::new(network, kind, proof);
        let chain = exchange::sign_in(
            &mut tokio::io::join(recv, send),
            &hello,
            |text| tracing::info!("the auth service says: {text}"),
            |question, _| {
                bail!("the auth service asked {question:?}, and nobody is here to answer")
            },
        )
        .await?;
        // As of when it was issued if this machine's clock is behind: it's kept, and counts
        // once the clock is right.
        let now = cert::now().max(chain.member.body.not_before);
        chain
            .verify(&network, &me, now, &Revocations::new(network))
            .context("the auth service sent a certificate that doesn't verify")?;
        self.install(&chain).await
    }

    /// Renews with this node's own issuer if it has one and it can, or else with the
    /// configured `[network] issuer`. An issuer only renews certs it signed, so a delegated
    /// issuer's own cert, signed by the network key, is renewed by the key's holder.
    async fn renew(&self, network: NetworkId, chain: Chain) -> Result<()> {
        let me = self.endpoint.id();
        let local = self
            .issuer
            .get()
            .filter(|issuer| issuer.network() == network)
            .map(|issuer| issuer.renew(me, &chain, self.membership.revocations(), cert::now()));
        let remote = self
            .config
            .read()
            .expect("config lock poisoned")
            .network
            .issuer
            .filter(|issuer| *issuer != me);
        let renewed = match (local, remote) {
            (Some(Ok(renewed)), _) => renewed,
            (Some(Err(e)), Some(issuer)) => {
                tracing::debug!("own issuer can't renew this node's certificate: {e:#}");
                enroll::renew(&self.endpoint, issuer, network, chain).await?
            }
            (Some(Err(e)), None) => return Err(e),
            (None, Some(issuer)) => enroll::renew(&self.endpoint, issuer, network, chain).await?,
            (None, None) => bail!("no [network] issuer to renew with"),
        };
        self.install(&renewed).await
    }

    async fn install(&self, chain: &Chain) -> Result<()> {
        self.dir.save_cert(chain)?;
        self.refresh().await
    }
}
