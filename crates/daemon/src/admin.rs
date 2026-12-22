//! What only the network key can do: revoke machines, add and remove auth services, require
//! sign-in and sign rules. It's signed here, with `network.key` read from disk, and handed to
//! the daemon on the socket, which spreads it. The daemon never holds the key.

use std::fs::File;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use starmole_core::cert::{self, IssuerLimits, RevocationList};
use starmole_core::config::ConfigDir;
use starmole_core::enroll::Issuer;
use starmole_core::network_policy::{NetworkPolicy, SignedRule};
use starmole_core::{EndpointId, SecretKey, keyfile, membership};

use crate::ipc::{self, Request, Response};

/// Signs with the network key in a config directory, building on the newest revocation list
/// and policy the daemon at `socket` has.
pub struct Admin {
    key: SecretKey,
    dir: ConfigDir,
    socket: PathBuf,
}

impl Admin {
    /// Reads the network key from `dir`, to sign for the daemon at `socket`. For a key with a
    /// passphrase, use [`Admin::open_with`].
    pub async fn open(dir: &ConfigDir, socket: &Path) -> Result<Self> {
        Self::open_with(dir, socket, || {
            bail!("the network key needs its passphrase")
        })
        .await
    }

    /// As [`Admin::open`], asking `passphrase` for one if the key is sealed with it.
    pub async fn open_with(
        dir: &ConfigDir,
        socket: &Path,
        passphrase: impl FnOnce() -> Result<String>,
    ) -> Result<Self> {
        let path = dir.network_key();
        keyfile::require(&path, || {
            format!(
                "no network key at {}; run this on the machine that ran `starmole net init`",
                path.display()
            )
        })?;
        let key = keyfile::read_with(&path, passphrase)?;
        Ok(Self {
            key,
            dir: dir.clone(),
            socket: socket.to_path_buf(),
        })
    }

    /// Revokes the machine's key for good, so its certificates and any `[[peer]]` entries for
    /// it stop working everywhere once the new list spreads. Returns its node id.
    pub async fn revoke(&self, peer: &str) -> Result<EndpointId> {
        self.revoke_until(peer, cert::FOR_GOOD).await
    }

    /// Revokes `peer` until `until` (unix seconds). See [`Issuer::revoke_until`].
    pub async fn revoke_until(&self, peer: &str, until: u64) -> Result<EndpointId> {
        let node = self.resolve(peer).await?;
        let revoke = |issuer: &Issuer| issuer.revoke_until(&node.to_string(), until, cert::now());
        // Revoking twice is the same as once, so it can start over on a newer list.
        self.sign(5, revoke).await
    }

    /// Takes a key off the revocation list, by node id: a name means nothing for a machine
    /// that's out. See [`Issuer::unrevoke`].
    pub async fn unrevoke(&self, node: EndpointId) -> Result<()> {
        self.sign(1, |issuer| issuer.unrevoke(node, cert::now()))
            .await
    }

    /// Makes `peer` an auth service. See [`Issuer::add_auth`].
    pub async fn add_auth(
        &self,
        peer: &str,
        kinds: Vec<String>,
        limits: IssuerLimits,
        ttl: u64,
    ) -> Result<NetworkPolicy> {
        let node = self.resolve(peer).await?;
        self.sign(1, |issuer| {
            issuer.add_auth(node, kinds.clone(), limits.clone(), ttl, cert::now())
        })
        .await
    }

    /// Stops `peer` being an auth service. See [`Issuer::remove_auth`].
    pub async fn remove_auth(&self, peer: &str) -> Result<NetworkPolicy> {
        let node = self.resolve(peer).await?;
        self.sign(1, |issuer| issuer.remove_auth(node, cert::now()))
            .await
    }

    /// Requires sign-in from `from`, or stops. See [`Issuer::require_sign_in`].
    pub async fn require_sign_in(&self, from: Option<u64>) -> Result<NetworkPolicy> {
        self.sign(1, |issuer| issuer.require_sign_in(from, cert::now()))
            .await
    }

    /// Adds a signed rule. See [`Issuer::add_rule`].
    pub async fn add_rule(&self, rule: SignedRule) -> Result<NetworkPolicy> {
        self.sign(1, |issuer| issuer.add_rule(rule.clone(), cert::now()))
            .await
    }

    /// Removes the `number`th signed rule. See [`Issuer::remove_rule`].
    pub async fn remove_rule(&self, number: usize) -> Result<NetworkPolicy> {
        self.sign(1, |issuer| issuer.remove_rule(number, cert::now()))
            .await
    }

    async fn resolve(&self, peer: &str) -> Result<EndpointId> {
        resolve(&self.socket, peer).await
    }

    /// Runs `sign` on the newest list and policy there are and hands the result to the daemon.
    /// When the daemon took something newer meanwhile, signed on another machine, starts over
    /// with that, up to `tries` times in all.
    async fn sign<T>(&self, tries: usize, sign: impl Fn(&Issuer) -> Result<T>) -> Result<T> {
        let _lock = self.lock().await?;
        let issuer = Issuer::open(self.key.clone(), self.dir.network_state())?;
        let mut newest = self.newest().await?;
        for _ in 0..tries {
            let (revocations, policy) = newest.clone();
            let on = Box::new(membership::signed_digest(
                revocations.as_ref(),
                policy.as_ref(),
            ));
            issuer.catch_up(revocations, policy)?;
            let before = issuer.snapshot();
            let signed = sign(&issuer)?;
            let request = Request::Publish {
                on,
                revocations: issuer.revocations(),
                policy: issuer.policy(),
            };
            let Err(e) = ipc::request(&self.socket, &request).await else {
                return Ok(signed);
            };
            issuer.restore(before)?;
            let now = self.newest().await?;
            if now == newest {
                return Err(e.context("the daemon didn't take what was signed"));
            }
            newest = now;
        }
        bail!(
            "another machine signed with the network key at the same time, and what it signed \
             counts. Check that and run this again"
        )
    }

    /// The newest revocation list and policy the daemon has.
    async fn newest(&self) -> Result<(Option<RevocationList>, Option<NetworkPolicy>)> {
        match ipc::request(&self.socket, &Request::Signed).await? {
            Response::Signed {
                revocations,
                policy,
            } => Ok((revocations, policy)),
            other => bail!("unexpected response: {other:?}"),
        }
    }

    /// Waits for other commands signing with this directory, each of which builds on what the
    /// one before signed. Held until the file returned is dropped.
    async fn lock(&self) -> Result<File> {
        let dir = self.dir.path().to_path_buf();
        let locked = tokio::task::spawn_blocking(move || {
            let file = File::open(&dir).with_context(|| format!("opening {}", dir.display()))?;
            // Some network filesystems can't lock. Signing matters more there.
            if let Err(e) = file.lock() {
                tracing::warn!(
                    "can't lock {}: {e}; sign one thing at a time",
                    dir.display()
                );
            }
            anyhow::Ok(file)
        });
        locked.await?
    }
}

/// The node `peer` names, asking the daemon at `socket` unless it's a node id already.
pub async fn resolve(socket: &Path, peer: &str) -> Result<EndpointId> {
    if let Ok(node) = peer.parse() {
        return Ok(node);
    }
    match ipc::request(socket, &Request::Resolve { peer: peer.into() }).await? {
        Response::Resolved { node } => Ok(node),
        other => bail!("unexpected response: {other:?}"),
    }
}
