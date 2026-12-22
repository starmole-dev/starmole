//! Who a peer is. A peer proves it with a [`Credential`]; verifying one gives an
//! [`Identity`], which is what access rules match against.

use std::cmp::Ordering;
use std::net::Ipv4Addr;

use ipnet::IpNet;
use iroh::PublicKey;
use serde::{Deserialize, Serialize};

use crate::EndpointId;
use crate::cert::{Cert, CertError, CertId, Chain, Member, Revocations};
use crate::network::NetworkId;

/// What rules can match about a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Identity {
    pub name: String,
    /// Machine roles, e.g. `server`.
    pub tags: Vec<String>,
    /// The person behind the node.
    pub user: Option<String>,
    /// The person's groups.
    pub groups: Vec<String>,
    /// Its address on the tun device.
    pub ipv4: Option<Ipv4Addr>,
    /// Subnets it may advertise on the tun device.
    #[serde(skip)]
    pub routes: Vec<IpNet>,
}

impl From<&Member> for Identity {
    fn from(member: &Member) -> Self {
        Self {
            name: member.name.clone(),
            tags: member.tags.clone(),
            user: member.user.clone(),
            groups: member.groups.clone(),
            ipv4: member.ipv4,
            routes: member.routes.clone(),
        }
    }
}

/// What credentials are checked against.
#[derive(Debug, Clone, Copy)]
pub struct Trust<'a> {
    pub network: &'a NetworkId,
    pub revocations: &'a Revocations,
}

/// Something a peer presents to prove who it is. There's one kind; it's an enum because that's
/// how it's sent and saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Credential {
    /// A certificate chain from this network's key.
    Chain(Chain),
}

/// A credential that checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub identity: Identity,
    /// Unix time it stops being valid.
    pub not_after: u64,
    /// The issuer certificate it was signed under, for chains an issuer signed.
    pub issued_under: Option<CertId>,
}

impl Credential {
    /// Verifies the credential for a connection from `peer` at `now` (unix seconds).
    pub fn verify(
        &self,
        trust: &Trust<'_>,
        peer: &EndpointId,
        now: u64,
    ) -> Result<Verified, CertError> {
        let Self::Chain(chain) = self;
        let member = chain.verify(trust.network, peer, now, trust.revocations)?;
        Ok(Verified {
            identity: Identity::from(member),
            not_after: chain.ends(),
            issued_under: chain.issuer.as_ref().map(Cert::id),
        })
    }

    /// Its size in bytes, as it's sent and saved.
    pub fn size(&self) -> usize {
        postcard::to_stdvec(self).map_or(usize::MAX, |bytes| bytes.len())
    }

    /// The node it's for.
    pub fn subject(&self) -> EndpointId {
        let Self::Chain(chain) = self;
        chain.member.body.subject
    }

    /// Unix time it was issued, to keep the newest of two for the same peer.
    pub fn issued(&self) -> u64 {
        let Self::Chain(chain) = self;
        chain.member.body.not_before
    }

    /// Whether this should replace `held`, a valid credential kept for the same node.
    ///
    /// The node's own choice wins, unless both come from the same signer and `held` is
    /// newer. One passed on by others replaces `held` only if it's newer and from the
    /// signer of `held` or the network key: otherwise any issuer, however limited, could
    /// sign a fresh certificate for someone else's key and push out theirs.
    pub fn replaces(&self, held: &Self, source: Source, network: &NetworkId) -> bool {
        let same_signer = self.signer() == held.signer();
        let from_network_key = self.signer() == *network.public_key();
        match source {
            Source::Subject => !same_signer || self.supersedes(held),
            Source::Relayed => (same_signer || from_network_key) && self.supersedes(held),
        }
    }

    /// The key that signed it: the network key or an issuer's.
    pub(crate) fn signer(&self) -> PublicKey {
        let Self::Chain(chain) = self;
        chain.member.body.issuer
    }

    /// Issued later, or in the same second and sorts after it. Every node then keeps the
    /// same one of two, so members never keep swapping them back and forth.
    fn supersedes(&self, other: &Self) -> bool {
        match self.issued().cmp(&other.issued()) {
            Ordering::Equal => postcard::to_stdvec(self).ok() > postcard::to_stdvec(other).ok(),
            order => order == Ordering::Greater,
        }
    }
}

/// Where a credential came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// From the node it's for, or signed here for it.
    Subject,
    /// Passed on by another node.
    Relayed,
}
