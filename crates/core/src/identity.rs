//! Who a peer is. A peer proves it with a [`Credential`]; verifying one gives an
//! [`Identity`], which is what access rules match against, whatever kind of credential it
//! came from.

use std::net::Ipv4Addr;

use crate::EndpointId;
use crate::cert::{CertError, Chain, Member, Revocations};
use crate::network::NetworkId;

/// What rules can match about a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

impl From<&Member> for Identity {
    fn from(member: &Member) -> Self {
        Self {
            name: member.name.clone(),
            tags: member.tags.clone(),
            user: member.user.clone(),
            groups: member.groups.clone(),
            ipv4: member.ipv4,
        }
    }
}

/// Something a peer presents to prove who it is.
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

impl Credential {
    /// Verifies the credential for a connection from `peer` in `network` at `now` (unix
    /// seconds).
    pub fn verify(
        &self,
        network: &NetworkId,
        peer: &EndpointId,
        now: u64,
        revocations: &Revocations,
    ) -> Result<Verified, CertError> {
        match self {
            Self::Chain(chain) => {
                let member = chain.verify(network, peer, now, revocations)?;
                let not_after = chain
                    .issuer
                    .iter()
                    .map(|issuer| issuer.body.not_after)
                    .fold(chain.member.body.not_after, u64::min);
                Ok(Verified {
                    identity: Identity::from(member),
                    not_after,
                })
            }
        }
    }

    /// Unix time it was issued, to keep the newest of two for the same peer.
    pub fn issued(&self) -> u64 {
        match self {
            Self::Chain(chain) => chain.member.body.not_before,
        }
    }

    /// The certificate chain, for credentials that are one.
    pub fn chain(&self) -> Option<&Chain> {
        match self {
            Self::Chain(chain) => Some(chain),
        }
    }
}
