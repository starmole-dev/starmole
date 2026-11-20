//! Invites, joins and certificate renewal: the daemon's side of `x/enroll/1`.

use std::sync::Weak;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tailormesh_core::cert::{self, Chain};
use tailormesh_core::config::{Config, ConfigDir};
use tailormesh_core::enroll::{self, Enrolled, Invite, InviteSpec, Issuer};
use tailormesh_core::keyfile;
use tailormesh_core::network::NetworkId;
use tokio::task::JoinHandle;

use crate::Inner;
use crate::ipc::Response;

/// Longest wait between checks of whether the certificate is due for renewal.
const CHECK: Duration = Duration::from_secs(3_600);
/// Wait after a failed renewal.
const RETRY: Duration = Duration::from_secs(300);

/// The issuer for the configured network, if `network.key` in `dir` is its key.
pub(crate) fn load_issuer(dir: &ConfigDir, config: &Config) -> Option<Issuer> {
    let network = config.network.id?;
    let path = dir.network_key();
    if !path.exists() {
        return None;
    }
    let opened = keyfile::read(&path).and_then(|key| {
        if NetworkId::new(key.public()) != network {
            bail!("{} is the key of another network", path.display());
        }
        Issuer::open(key, dir.issuer_state())
    });
    opened
        .inspect_err(|e| tracing::warn!("not issuing certificates: {e:#}"))
        .ok()
}

/// Renews this node's certificate when it is due, until dropped. Rechecks on reload.
pub(crate) struct Renewal(JoinHandle<()>);

impl Renewal {
    pub(crate) fn spawn(inner: Weak<Inner>) -> Self {
        Self(tokio::spawn(async move {
            loop {
                let Some(this) = inner.upgrade() else {
                    return;
                };
                let wait = this.renew_if_due().await;
                let wake = this.cert_changed.clone();
                drop(this);
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    () = wake.notified() => {}
                }
            }
        }))
    }
}

impl Drop for Renewal {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Inner {
    pub(crate) fn invite(&self, spec: InviteSpec) -> Result<Response> {
        let issuer = self
            .issuer
            .get()
            .context("this node isn't an issuer: it needs network.key and [network] id")?;
        let invite = issuer.invite(spec, self.endpoint.addr(), cert::now())?;
        Ok(Response::Invite(invite.to_text()))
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
        let enrolled = enroll::join(&self.endpoint, &invite).await?;
        let issuer = invite.issuer.id;
        self.dir.join_network(invite.network, issuer)?;
        self.install(&enrolled)?;
        tracing::info!(network = %invite.network, "joined network");

        // Learn the others' certificates, so their names resolve.
        if let Some(inner) = self.this.upgrade() {
            let peers: Vec<_> = enrolled.peers.iter().map(|p| p.node).collect();
            tokio::spawn(async move {
                for peer in std::iter::once(issuer).chain(peers) {
                    inner.membership.learn_peer(peer).await;
                }
            });
        }
        Ok(Response::Joined {
            network: invite.network,
            name: enrolled.name().to_string(),
        })
    }

    /// Renews the certificate if it is due. Returns how long to wait before checking
    /// again.
    async fn renew_if_due(&self) -> Duration {
        let Some((network, chain)) = self.membership.own() else {
            return CHECK;
        };
        let (now, due) = (cert::now(), enroll::renew_at(&chain));
        if now < due {
            return Duration::from_secs(due - now).min(CHECK);
        }
        match self.renew(network, chain).await {
            Ok(()) => {
                tracing::info!("renewed certificate");
                Duration::ZERO
            }
            Err(e) => {
                tracing::warn!("certificate renewal failed: {e:#}");
                RETRY
            }
        }
    }

    async fn renew(&self, network: NetworkId, chain: Chain) -> Result<()> {
        let me = self.endpoint.id();
        let enrolled = match self.issuer.get().filter(|i| i.network() == network) {
            Some(issuer) => issuer.renew(me, &chain, cert::now())?,
            None => {
                let issuer = self
                    .config
                    .read()
                    .expect("config lock poisoned")
                    .network
                    .issuer
                    .context("no [network] issuer to renew with")?;
                enroll::renew(&self.endpoint, issuer, network, chain).await?
            }
        };
        self.install(&enrolled)
    }

    fn install(&self, enrolled: &Enrolled) -> Result<()> {
        self.dir.save_cert(&enrolled.chain)?;
        self.reload()
    }
}
