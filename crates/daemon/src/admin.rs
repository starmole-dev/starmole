//! What only the network key can do: revoke machines, add and remove auth services, require
//! sign-in and sign rules. It's signed here, with `network.key` read from disk, and handed to
//! the daemon on the socket, which spreads it. The daemon never holds the key.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use starmole_core::cert::{self, IssuerLimits};
use starmole_core::config::ConfigDir;
use starmole_core::enroll::Issuer;
use starmole_core::network_policy::{NetworkPolicy, SignedRule};
use starmole_core::{EndpointId, keyfile};

use crate::ipc::{self, Request, Response};

/// Signs with the network key in a config directory, building on the newest revocation list
/// and policy the daemon at `socket` has.
pub struct Admin {
    issuer: Issuer,
    socket: PathBuf,
}

impl Admin {
    /// Reads the network key from `dir` and catches up with the daemon at `socket`. For a
    /// key with a passphrase, use [`Admin::open_with`].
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
        let issuer = Issuer::open(key, dir.network_state())?;
        let Response::Signed {
            revocations,
            policy,
        } = ipc::request(socket, &Request::Signed).await?
        else {
            bail!("unexpected response from the daemon");
        };
        issuer.catch_up(revocations, policy)?;
        Ok(Self {
            issuer,
            socket: socket.to_path_buf(),
        })
    }

    /// Revokes the machine's key, so its certificates stop working everywhere once the new
    /// list spreads. Returns its node id.
    pub async fn revoke(&self, peer: &str) -> Result<EndpointId> {
        let node = self.resolve(peer).await?;
        self.issuer.revoke(&node.to_string(), cert::now())?;
        self.publish().await?;
        Ok(node)
    }

    /// Takes a key off the revocation list, by node id: a name means nothing for a machine
    /// that's out. See [`Issuer::unrevoke`].
    pub async fn unrevoke(&self, node: EndpointId) -> Result<()> {
        self.issuer.unrevoke(node, cert::now())?;
        self.publish().await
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
        let policy = self
            .issuer
            .add_auth(node, kinds, limits, ttl, cert::now())?;
        self.publish().await?;
        Ok(policy)
    }

    /// Stops `peer` being an auth service. See [`Issuer::remove_auth`].
    pub async fn remove_auth(&self, peer: &str) -> Result<NetworkPolicy> {
        let node = self.resolve(peer).await?;
        let policy = self.issuer.remove_auth(node, cert::now())?;
        self.publish().await?;
        Ok(policy)
    }

    /// Requires sign-in from `from`, or stops. See [`Issuer::require_sign_in`].
    pub async fn require_sign_in(&self, from: Option<u64>) -> Result<NetworkPolicy> {
        let policy = self.issuer.require_sign_in(from, cert::now())?;
        self.publish().await?;
        Ok(policy)
    }

    /// Adds a signed rule. See [`Issuer::add_rule`].
    pub async fn add_rule(&self, rule: SignedRule) -> Result<NetworkPolicy> {
        let policy = self.issuer.add_rule(rule, cert::now())?;
        self.publish().await?;
        Ok(policy)
    }

    /// Removes the `number`th signed rule. See [`Issuer::remove_rule`].
    pub async fn remove_rule(&self, number: usize) -> Result<NetworkPolicy> {
        let policy = self.issuer.remove_rule(number, cert::now())?;
        self.publish().await?;
        Ok(policy)
    }

    async fn resolve(&self, peer: &str) -> Result<EndpointId> {
        resolve(&self.socket, peer).await
    }

    async fn publish(&self) -> Result<()> {
        let request = Request::Publish {
            revocations: self.issuer.revocations(),
            policy: self.issuer.policy(),
        };
        ipc::request(&self.socket, &request)
            .await
            .context("the daemon didn't take what was signed")?;
        Ok(())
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
