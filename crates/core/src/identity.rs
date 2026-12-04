//! Who a peer is. A peer proves it with a [`Credential`]; verifying one gives an
//! [`Identity`], which is what access rules match against, whatever kind of credential it
//! came from.

use std::cmp::Ordering;
use std::net::Ipv4Addr;

use ipnet::IpNet;

use serde::{Deserialize, Serialize};

use crate::EndpointId;
use crate::cert::{Cert, CertError, CertId, Chain, Member, Revocations};
use crate::network::NetworkId;
use crate::sshcert::{SshCa, SshCert};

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
    /// An SSH certificate's principals.
    pub principals: Vec<String>,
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
            principals: Vec::new(),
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
    /// SSH certificate authorities this node accepts user certificates from.
    pub ssh_cas: &'a [SshCa],
}

/// Something a peer presents to prove who it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Credential {
    /// A certificate chain from this network's key.
    Chain(Chain),
    /// An OpenSSH user certificate for the node's key, from a CA in `[network] ssh_ca`.
    Ssh(SshCert),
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
        match self {
            Self::Chain(chain) => {
                let member = chain.verify(trust.network, peer, now, trust.revocations)?;
                let not_after = chain
                    .issuer
                    .iter()
                    .map(|issuer| issuer.body.not_after)
                    .fold(chain.member.body.not_after, u64::min);
                Ok(Verified {
                    identity: Identity::from(member),
                    not_after,
                    issued_under: chain.issuer.as_ref().map(Cert::id),
                })
            }
            Self::Ssh(cert) => {
                let claims = cert.verify(peer, now, trust.ssh_cas)?;
                trust.revocations.check_key(peer)?;
                Ok(Verified {
                    identity: Identity {
                        name: claims.key_id,
                        tags: Vec::new(),
                        user: None,
                        groups: Vec::new(),
                        principals: claims.principals,
                        ipv4: None,
                        routes: Vec::new(),
                    },
                    not_after: claims.not_after,
                    issued_under: None,
                })
            }
        }
    }

    /// The node it's for.
    pub fn subject(&self) -> Option<EndpointId> {
        match self {
            Self::Chain(chain) => Some(chain.member.body.subject),
            Self::Ssh(cert) => cert.subject(),
        }
    }

    /// Unix time it was issued, to keep the newest of two for the same peer.
    pub fn issued(&self) -> u64 {
        match self {
            Self::Chain(chain) => chain.member.body.not_before,
            Self::Ssh(cert) => cert.valid_after(),
        }
    }

    /// Whether this should replace `held`, a valid credential kept for the same node.
    ///
    /// The node's own choice wins, unless both come from the same signer and `held` is
    /// newer. One passed on by others replaces `held` only if it's newer and from the
    /// signer of `held` or the network key: otherwise any issuer, however limited, could
    /// sign a fresh certificate for someone else's key and push out theirs.
    pub fn replaces(&self, held: &Self, source: Source, network: &NetworkId) -> bool {
        let same_signer = match (self, held) {
            (Self::Chain(new), Self::Chain(old)) => {
                new.member.body.issuer == old.member.body.issuer
            }
            (Self::Ssh(new), Self::Ssh(old)) => new.ca_fingerprint() == old.ca_fingerprint(),
            (Self::Chain(_), Self::Ssh(_)) | (Self::Ssh(_), Self::Chain(_)) => false,
        };
        let from_network_key = matches!(
            self,
            Self::Chain(chain) if chain.member.body.issuer == *network.public_key()
        );
        match source {
            Source::Subject => !same_signer || self.supersedes(held),
            Source::Relayed => (same_signer || from_network_key) && self.supersedes(held),
        }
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
