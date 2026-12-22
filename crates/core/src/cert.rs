//! Network certificates: claims about an endpoint key in one network, signed by the
//! network key or by an issuer the network key signed.
//!
//! A node presents a [`Chain`]: its member cert, plus the issuer's cert when an issuer
//! (not the network key itself) signed it. [`Chain::verify`] checks it against the
//! network id, the time, the issuer's limits, revocations and the connection's peer.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;
use iroh::{EndpointId, PublicKey, SecretKey, Signature};
use serde::{Deserialize, Serialize};

use crate::hex;
use crate::network::NetworkId;

const CERT_DOMAIN: &[u8] = b"starmole/cert/v1";
const CERT_ID_DOMAIN: &[u8] = b"starmole/cert-id/v1";
const REVOCATION_DOMAIN: &[u8] = b"starmole/revocations/v1";
const VERSION: u8 = 1;
const TEXT_PREFIX: &str = "starmolecert1:";
const ISSUER_TEXT_PREFIX: &str = "starmoleissuer1:";

/// Whether `text` is an issuer cert's text form, as opposed to a chain's.
pub fn is_issuer_text(text: &str) -> bool {
    text.trim_start().starts_with(ISSUER_TEXT_PREFIX)
}

/// Clock difference tolerated between nodes, in seconds.
pub const MAX_SKEW: u64 = 5 * 60;

/// The system clock in unix seconds, as certificates use it.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A duration like `29d 23h`, `5h 12m` or `40s`.
pub fn human(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs / 3_600 % 24, secs / 60 % 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{secs}s"),
        (0, 0, m) => format!("{m}m"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

/// Why this machine's clock keeps a certificate issued at `not_before` from counting yet:
/// it's behind the issuer's by more than [`MAX_SKEW`].
pub fn clock_behind(not_before: u64, now: u64) -> Option<String> {
    (now + MAX_SKEW < not_before).then(|| {
        format!(
            "this machine's clock is {} behind the issuer's",
            human(not_before - now)
        )
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertBody {
    pub version: u8,
    pub network: NetworkId,
    /// The key that signs this cert: the network key or an issuer key.
    pub issuer: PublicKey,
    /// The endpoint key of a member, or the key of an issuer.
    pub subject: PublicKey,
    /// Unix seconds.
    pub not_before: u64,
    pub not_after: u64,
    pub claims: Claims,
}

impl CertBody {
    /// A current-version body valid for `ttl` seconds from `not_before`.
    pub fn new(
        network: NetworkId,
        issuer: PublicKey,
        subject: PublicKey,
        not_before: u64,
        ttl: u64,
        claims: Claims,
    ) -> Self {
        Self {
            version: VERSION,
            network,
            issuer,
            subject,
            not_before,
            not_after: not_before.saturating_add(ttl),
            claims,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Claims {
    Member(Member),
    Issuer(IssuerLimits),
}

/// What a member cert says about a node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    /// Machine roles, e.g. `server`.
    pub tags: Vec<String>,
    /// The person behind the node, as the IdP names them.
    pub user: Option<String>,
    /// The person's groups.
    pub groups: Vec<String>,
    pub ipv4: Option<Ipv4Addr>,
    /// Subnets the node may advertise.
    pub routes: Vec<IpNet>,
}

/// What an issuer may put in the member certs it signs. Patterns match exactly, or by
/// prefix when they end in `*`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerLimits {
    /// Longest member cert lifetime, in seconds.
    pub max_ttl: u64,
    /// Names member certs may have; `*` alone allows any.
    pub names: Vec<String>,
    pub tags: Vec<String>,
    pub groups: Vec<String>,
    /// Whether member certs may name a `user`.
    pub users: bool,
    /// Networks that member `ipv4` addresses and `routes` must fall within.
    pub nets: Vec<IpNet>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cert {
    pub body: CertBody,
    signature: Signature,
}

/// A cert's identity: a hash of its signed body.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CertId([u8; 16]);

impl fmt::Display for CertId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for CertId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CertId({self})")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertError {
    #[error("unsupported certificate version {0}")]
    UnsupportedVersion(u8),
    #[error("signing key doesn't match the certificate's issuer")]
    WrongSigningKey,
    #[error("bad signature")]
    BadSignature,
    #[error("certificate is for another network")]
    WrongNetwork,
    #[error("certificate isn't valid yet")]
    NotYetValid,
    #[error("certificate has expired")]
    Expired,
    #[error("issuer isn't the network key or a valid issuer of it")]
    UntrustedIssuer,
    #[error("expected a member certificate")]
    NotAMember,
    #[error("expected an issuer certificate")]
    NotAnIssuer,
    #[error("beyond what the issuer may grant: {0}")]
    BeyondIssuer(String),
    #[error("certificate {0} is revoked")]
    Revoked(CertId),
    #[error("key {0} is revoked")]
    RevokedKey(PublicKey),
    #[error("certificate is for another node")]
    WrongSubject,
    #[error("SSH certificate isn't signed by a trusted CA")]
    UntrustedSshCa,
    #[error("SSH certificate has critical option {0:?}, which starmole can't enforce")]
    UnsupportedSshOption(String),
    #[error("malformed: {0}")]
    Malformed(String),
    #[error("this node holds as many certificates as it can")]
    TooMany,
    #[error(
        "certificate is {0} bytes, more than members take; give the machine fewer groups or tags"
    )]
    TooLarge(usize),
}

fn to_text(prefix: &str, bytes: &[u8]) -> String {
    format!("{prefix}{}", hex::encode(bytes))
}

fn from_text(prefix: &str, text: &str) -> Result<Vec<u8>, CertError> {
    let text = text
        .trim()
        .strip_prefix(prefix)
        .ok_or_else(|| CertError::Malformed(format!("missing {prefix} prefix")))?;
    hex::decode(text).ok_or_else(|| CertError::Malformed("not hex".into()))
}

pub(crate) fn signed_message(domain: &[u8], body: &impl Serialize) -> Vec<u8> {
    let mut message = domain.to_vec();
    message.extend(postcard::to_stdvec(body).expect("bodies always serialize"));
    message
}

impl Cert {
    /// Signs `body` with `key`, which must be `body.issuer`.
    pub fn sign(body: CertBody, key: &SecretKey) -> Result<Self, CertError> {
        if key.public() != body.issuer {
            return Err(CertError::WrongSigningKey);
        }
        let signature = key.sign(&signed_message(CERT_DOMAIN, &body));
        Ok(Self { body, signature })
    }

    /// An issuer cert as one line of text, for files and pasting.
    pub fn to_issuer_text(&self) -> String {
        to_text(
            ISSUER_TEXT_PREFIX,
            &postcard::to_stdvec(self).expect("certs always serialize"),
        )
    }

    pub fn from_issuer_text(text: &str) -> Result<Self, CertError> {
        let bytes = from_text(ISSUER_TEXT_PREFIX, text)?;
        postcard::from_bytes(&bytes).map_err(|e| CertError::Malformed(e.to_string()))
    }

    /// Checks that this is an issuer cert from the network key for `subject`, valid at
    /// `now`, and returns what it may issue.
    pub fn verify_issuer(
        &self,
        network: &NetworkId,
        subject: &PublicKey,
        now: u64,
    ) -> Result<&IssuerLimits, CertError> {
        self.check(network, now)?;
        let Claims::Issuer(limits) = &self.body.claims else {
            return Err(CertError::NotAnIssuer);
        };
        if self.body.issuer != *network.public_key() {
            return Err(CertError::UntrustedIssuer);
        }
        if self.body.subject != *subject {
            return Err(CertError::WrongSubject);
        }
        Ok(limits)
    }

    pub fn id(&self) -> CertId {
        let hash = blake3::hash(&signed_message(CERT_ID_DOMAIN, &self.body));
        let mut id = [0; 16];
        id.copy_from_slice(&hash.as_bytes()[..16]);
        CertId(id)
    }

    /// Checks everything about this cert alone: version, signature, network and time.
    fn check(&self, network: &NetworkId, now: u64) -> Result<(), CertError> {
        let body = &self.body;
        if body.version != VERSION {
            return Err(CertError::UnsupportedVersion(body.version));
        }
        body.issuer
            .verify(&signed_message(CERT_DOMAIN, body), &self.signature)
            .map_err(|_| CertError::BadSignature)?;
        if body.network != *network {
            return Err(CertError::WrongNetwork);
        }
        if now + MAX_SKEW < body.not_before {
            return Err(CertError::NotYetValid);
        }
        if now > body.not_after.saturating_add(MAX_SKEW) {
            return Err(CertError::Expired);
        }
        Ok(())
    }
}

/// A member cert and, unless the network key signed it, the cert of its issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chain {
    pub member: Cert,
    pub issuer: Option<Cert>,
}

impl Chain {
    /// Unix time it stops counting: when the first of its certificates runs out.
    pub fn ends(&self) -> u64 {
        let issuer = self.issuer.iter().map(|issuer| issuer.body.not_after);
        issuer.fold(self.member.body.not_after, u64::min)
    }

    /// The chain as one line of text, for files and pasting.
    pub fn to_text(&self) -> String {
        to_text(TEXT_PREFIX, &self.to_bytes())
    }

    pub fn from_text(text: &str) -> Result<Self, CertError> {
        Self::from_bytes(&from_text(TEXT_PREFIX, text)?)
    }

    /// The member's name, or empty if the member cert has no member claims.
    pub fn name(&self) -> &str {
        match &self.member.body.claims {
            Claims::Member(member) => &member.name,
            Claims::Issuer(_) => "",
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("chains always serialize")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CertError> {
        postcard::from_bytes(bytes).map_err(|e| CertError::Malformed(e.to_string()))
    }

    /// Verifies the chain for a connection from `peer` in `network` at `now` (unix
    /// seconds), and returns the member's claims.
    pub fn verify(
        &self,
        network: &NetworkId,
        peer: &EndpointId,
        now: u64,
        revocations: &Revocations,
    ) -> Result<&Member, CertError> {
        let member_cert = &self.member;
        let root = network.public_key();
        // Who signed comes before the signatures, since anyone can sign with a key of their own
        // and checking that costs time.
        if member_cert.body.network != *network {
            return Err(CertError::WrongNetwork);
        }
        let trusted = match &self.issuer {
            None => member_cert.body.issuer == *root,
            Some(issuer) => {
                issuer.body.issuer == *root && issuer.body.subject == member_cert.body.issuer
            }
        };
        if !trusted {
            return Err(CertError::UntrustedIssuer);
        }
        member_cert.check(network, now)?;
        let Claims::Member(member) = &member_cert.body.claims else {
            return Err(CertError::NotAMember);
        };
        if member_cert.body.subject != *peer {
            return Err(CertError::WrongSubject);
        }
        revocations.check(member_cert)?;

        if let Some(issuer_cert) = &self.issuer {
            issuer_cert.check(network, now)?;
            let Claims::Issuer(limits) = &issuer_cert.body.claims else {
                return Err(CertError::NotAnIssuer);
            };
            revocations.check(issuer_cert)?;
            limits.allow(member_cert, member)?;
        }
        Ok(member)
    }
}

impl IssuerLimits {
    /// Whether a member cert signed within these limits may be named `name`.
    pub fn allows_name(&self, name: &str) -> bool {
        matches_any(&self.names, name)
    }

    /// `member` with whatever these limits don't allow taken out.
    pub fn cut(&self, mut member: Member) -> Member {
        let in_nets = |net: &IpNet| self.nets.iter().any(|allowed| allowed.contains(net));
        member.tags.retain(|tag| matches_any(&self.tags, tag));
        member
            .groups
            .retain(|group| matches_any(&self.groups, group));
        member.user = member.user.filter(|_| self.users);
        member.ipv4 = member
            .ipv4
            .filter(|ip| in_nets(&IpNet::from(IpAddr::V4(*ip))));
        member.routes.retain(in_nets);
        member
    }

    fn allow(&self, cert: &Cert, member: &Member) -> Result<(), CertError> {
        let beyond = |what: String| Err(CertError::BeyondIssuer(what));
        let ttl = cert.body.not_after.saturating_sub(cert.body.not_before);
        if ttl > self.max_ttl {
            return beyond(format!("lifetime {ttl}s over {}s", self.max_ttl));
        }
        if !self.allows_name(&member.name) {
            return beyond(format!("name {}", member.name));
        }
        if let Some(tag) = member.tags.iter().find(|t| !matches_any(&self.tags, t)) {
            return beyond(format!("tag {tag}"));
        }
        if let Some(group) = member.groups.iter().find(|g| !matches_any(&self.groups, g)) {
            return beyond(format!("group {group}"));
        }
        if member.user.is_some() && !self.users {
            return beyond("a user".into());
        }
        if let Some(ip) = member.ipv4
            && !self.nets.iter().any(|net| net.contains(&IpAddr::V4(ip)))
        {
            return beyond(format!("ipv4 {ip}"));
        }
        if let Some(route) = member
            .routes
            .iter()
            .find(|route| !self.nets.iter().any(|net| net.contains(*route)))
        {
            return beyond(format!("route {route}"));
        }
        Ok(())
    }
}

fn matches_any(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|p| match p.strip_suffix('*') {
        Some(prefix) => value.starts_with(prefix),
        None => p == value,
    })
}

/// When a key revoked for good comes off the list: never. Certificates for it can come from
/// any issuer and last any length, so nothing knows when the last one has run out.
pub const FOR_GOOD: u64 = u64::MAX;

/// Something a [`RevocationList`] revokes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Revoked {
    Cert(CertId),
    /// Every cert for this key: a lost node, or a compromised issuer.
    Key(PublicKey),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationBody {
    pub network: NetworkId,
    /// Higher replaces lower.
    pub serial: u64,
    /// Each entry with the time (unix seconds) after which it can be dropped, because
    /// what it revokes has expired anyway.
    pub entries: Vec<(Revoked, u64)>,
}

/// Revocations, signed by the network key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    pub body: RevocationBody,
    signature: Signature,
}

impl RevocationList {
    pub fn sign(body: RevocationBody, network_key: &SecretKey) -> Result<Self, CertError> {
        if NetworkId::new(network_key.public()) != body.network {
            return Err(CertError::WrongSigningKey);
        }
        let signature = network_key.sign(&signed_message(REVOCATION_DOMAIN, &body));
        Ok(Self { body, signature })
    }

    /// The keys it revokes.
    pub fn keys(&self) -> impl Iterator<Item = PublicKey> + '_ {
        self.body
            .entries
            .iter()
            .filter_map(|(revoked, _)| match revoked {
                Revoked::Key(key) => Some(*key),
                Revoked::Cert(_) => None,
            })
    }

    /// What decides which of two lists is the newer.
    fn order(&self) -> (u64, [u8; 64]) {
        (self.body.serial, self.signature.to_bytes())
    }

    fn verify(&self, network: &NetworkId) -> Result<(), CertError> {
        if self.body.network != *network {
            return Err(CertError::WrongNetwork);
        }
        network
            .public_key()
            .verify(
                &signed_message(REVOCATION_DOMAIN, &self.body),
                &self.signature,
            )
            .map_err(|_| CertError::BadSignature)
    }
}

/// The newest revocation list seen for a network.
#[derive(Debug, Clone)]
pub struct Revocations {
    network: NetworkId,
    list: Option<RevocationList>,
}

impl Revocations {
    pub fn new(network: NetworkId) -> Self {
        Self {
            network,
            list: None,
        }
    }

    /// Takes `list` if it is signed by the network key and newer than the one held. Returns
    /// whether it was taken. Of two with the same serial, signed on two machines at once,
    /// every node keeps the same one.
    pub fn update(&mut self, list: RevocationList) -> Result<bool, CertError> {
        list.verify(&self.network)?;
        if self
            .list
            .as_ref()
            .is_some_and(|held| held.order() >= list.order())
        {
            return Ok(false);
        }
        self.list = Some(list);
        Ok(true)
    }

    pub fn list(&self) -> Option<&RevocationList> {
        self.list.as_ref()
    }

    /// The keys revoked [`FOR_GOOD`], which nothing lets in. The others only lost their
    /// certificates.
    pub(crate) fn for_good(&self) -> impl Iterator<Item = PublicKey> + '_ {
        self.list
            .iter()
            .flat_map(|list| &list.body.entries)
            .filter_map(|entry| match entry {
                (Revoked::Key(key), FOR_GOOD) => Some(*key),
                _ => None,
            })
    }

    /// Fails if `key` is revoked, whatever credential it presents.
    pub(crate) fn check_key(&self, key: &PublicKey) -> Result<(), CertError> {
        let revoked = self
            .list
            .iter()
            .flat_map(|list| &list.body.entries)
            .any(|(r, _)| matches!(r, Revoked::Key(k) if k == key));
        if revoked {
            Err(CertError::RevokedKey(*key))
        } else {
            Ok(())
        }
    }

    fn check(&self, cert: &Cert) -> Result<(), CertError> {
        let Some(list) = &self.list else {
            return Ok(());
        };
        let id = cert.id();
        for (revoked, _) in &list.body.entries {
            match revoked {
                Revoked::Cert(revoked) if *revoked == id => return Err(CertError::Revoked(id)),
                Revoked::Key(key) if *key == cert.body.subject => {
                    return Err(CertError::RevokedKey(*key));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_durations() {
        assert_eq!(human(40), "40s");
        assert_eq!(human(15 * 60 + 5), "15m");
        assert_eq!(human(5 * 3_600 + 12 * 60), "5h 12m");
        assert_eq!(human(29 * 86_400 + 23 * 3_600 + 59), "29d 23h");
    }

    #[test]
    fn a_clock_behind_by_more_than_the_skew() {
        assert_eq!(clock_behind(1_000, 1_000), None);
        assert_eq!(clock_behind(1_000 + MAX_SKEW, 1_000), None);
        assert_eq!(
            clock_behind(1_000 + 3 * 3_600 + 120, 1_000).as_deref(),
            Some("this machine's clock is 3h 2m behind the issuer's")
        );
        // Ahead doesn't keep a fresh certificate from counting.
        assert_eq!(clock_behind(1_000, 1_000 + 3_600), None);
    }

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 24 * 60 * 60;

    struct Net {
        key: SecretKey,
        id: NetworkId,
    }

    fn net() -> Net {
        let key = SecretKey::generate();
        let id = NetworkId::new(key.public());
        Net { key, id }
    }

    fn body(net: &Net, issuer: PublicKey, subject: PublicKey, claims: Claims) -> CertBody {
        CertBody {
            version: VERSION,
            network: net.id,
            issuer,
            subject,
            not_before: NOW - DAY,
            not_after: NOW + DAY,
            claims,
        }
    }

    fn member(tags: &[&str]) -> Member {
        Member {
            name: "build-01".into(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            ..Member::default()
        }
    }

    fn limits() -> IssuerLimits {
        IssuerLimits {
            max_ttl: 30 * DAY,
            names: vec!["*".into()],
            tags: vec!["server-*".into(), "ci".into()],
            groups: vec!["ops".into()],
            users: true,
            nets: vec!["100.64.0.0/10".parse().unwrap()],
        }
    }

    /// A member cert for `node` signed by the network key.
    fn root_signed(net: &Net, node: &SecretKey, m: Member) -> Chain {
        let body = body(net, net.key.public(), node.public(), Claims::Member(m));
        Chain {
            member: Cert::sign(body, &net.key).unwrap(),
            issuer: None,
        }
    }

    /// An issuer cert for `issuer`, and a member cert for `node` it signed.
    fn issued(
        net: &Net,
        issuer: &SecretKey,
        node: &SecretKey,
        l: IssuerLimits,
        m: Member,
    ) -> Chain {
        let issuer_body = body(net, net.key.public(), issuer.public(), Claims::Issuer(l));
        let member_body = body(net, issuer.public(), node.public(), Claims::Member(m));
        Chain {
            member: Cert::sign(member_body, issuer).unwrap(),
            issuer: Some(Cert::sign(issuer_body, &net.key).unwrap()),
        }
    }

    fn verify(chain: &Chain, net: &Net, node: &SecretKey) -> Result<Member, CertError> {
        chain
            .verify(&net.id, &node.public(), NOW, &Revocations::new(net.id))
            .cloned()
    }

    #[test]
    fn root_signed_member_verifies() {
        let (net, node) = (net(), SecretKey::generate());
        let chain = root_signed(&net, &node, member(&["server"]));
        assert_eq!(verify(&chain, &net, &node).unwrap(), member(&["server"]));
    }

    #[test]
    fn issued_member_within_limits_verifies() {
        let (net, issuer, node) = (net(), SecretKey::generate(), SecretKey::generate());
        let m = Member {
            user: Some("alice@corp".into()),
            groups: vec!["ops".into()],
            ipv4: Some(Ipv4Addr::new(100, 64, 0, 7)),
            routes: vec!["100.64.8.0/24".parse().unwrap()],
            ..member(&["server-db", "ci"])
        };
        let chain = issued(&net, &issuer, &node, limits(), m.clone());
        assert_eq!(verify(&chain, &net, &node).unwrap(), m);
    }

    #[test]
    fn survives_encoding() {
        let (net, issuer, node) = (net(), SecretKey::generate(), SecretKey::generate());
        let chain = issued(&net, &issuer, &node, limits(), member(&["ci"]));
        let decoded = Chain::from_bytes(&chain.to_bytes()).unwrap();
        assert_eq!(decoded, chain);
        assert!(verify(&decoded, &net, &node).is_ok());
        assert!(matches!(
            Chain::from_bytes(&[1, 2, 3]),
            Err(CertError::Malformed(_))
        ));
    }

    #[test]
    fn signing_needs_the_issuer_key() {
        let (net, node) = (net(), SecretKey::generate());
        let body = body(
            &net,
            net.key.public(),
            node.public(),
            Claims::Member(member(&[])),
        );
        assert_eq!(
            Cert::sign(body, &SecretKey::generate()),
            Err(CertError::WrongSigningKey)
        );
    }

    #[test]
    fn tampered_claims_fail_the_signature() {
        let (net, node) = (net(), SecretKey::generate());
        let mut chain = root_signed(&net, &node, member(&["server"]));
        let Claims::Member(m) = &mut chain.member.body.claims else {
            unreachable!()
        };
        m.tags.push("prod".into());
        assert_eq!(verify(&chain, &net, &node), Err(CertError::BadSignature));
    }

    #[test]
    fn other_network_is_refused() {
        let (net, other, node) = (net(), net(), SecretKey::generate());
        let chain = root_signed(&other, &node, member(&[]));
        assert_eq!(verify(&chain, &net, &node), Err(CertError::WrongNetwork));
    }

    #[test]
    fn signed_by_a_stranger_is_untrusted() {
        let (net, stranger, node) = (net(), SecretKey::generate(), SecretKey::generate());
        let body = body(
            &net,
            stranger.public(),
            node.public(),
            Claims::Member(member(&[])),
        );
        let chain = Chain {
            member: Cert::sign(body, &stranger).unwrap(),
            issuer: None,
        };
        assert_eq!(verify(&chain, &net, &node), Err(CertError::UntrustedIssuer));

        // Known before its signature is checked, which would cost time.
        let mut unsigned = chain;
        unsigned.member.body.not_after += 1;
        assert_eq!(
            verify(&unsigned, &net, &node),
            Err(CertError::UntrustedIssuer)
        );
    }

    #[test]
    fn issuer_cert_from_a_stranger_is_untrusted() {
        let (net, stranger, issuer, node) = (
            net(),
            SecretKey::generate(),
            SecretKey::generate(),
            SecretKey::generate(),
        );
        let mut chain = issued(&net, &issuer, &node, limits(), member(&["ci"]));
        let issuer_body = body(
            &net,
            stranger.public(),
            issuer.public(),
            Claims::Issuer(limits()),
        );
        chain.issuer = Some(Cert::sign(issuer_body, &stranger).unwrap());
        assert_eq!(verify(&chain, &net, &node), Err(CertError::UntrustedIssuer));
    }

    #[test]
    fn issuer_cert_for_another_key_is_untrusted() {
        let (net, issuer, node) = (net(), SecretKey::generate(), SecretKey::generate());
        let other = issued(&net, &SecretKey::generate(), &node, limits(), member(&[]));
        let mut chain = issued(&net, &issuer, &node, limits(), member(&["ci"]));
        chain.issuer = other.issuer;
        assert_eq!(verify(&chain, &net, &node), Err(CertError::UntrustedIssuer));
    }

    #[test]
    fn member_cert_in_the_issuer_slot_is_refused() {
        let (net, issuer, node) = (net(), SecretKey::generate(), SecretKey::generate());
        let mut chain = issued(&net, &issuer, &node, limits(), member(&["ci"]));
        chain.issuer = Some(root_signed(&net, &issuer, member(&[])).member);
        assert_eq!(verify(&chain, &net, &node), Err(CertError::NotAnIssuer));
    }

    #[test]
    fn issuer_cert_presented_as_member_is_refused() {
        let (net, issuer) = (net(), SecretKey::generate());
        let issuer_body = body(
            &net,
            net.key.public(),
            issuer.public(),
            Claims::Issuer(limits()),
        );
        let chain = Chain {
            member: Cert::sign(issuer_body, &net.key).unwrap(),
            issuer: None,
        };
        assert_eq!(verify(&chain, &net, &issuer), Err(CertError::NotAMember));
    }

    #[test]
    fn cert_for_another_node_is_refused() {
        let (net, node) = (net(), SecretKey::generate());
        let chain = root_signed(&net, &node, member(&[]));
        assert_eq!(
            verify(&chain, &net, &SecretKey::generate()),
            Err(CertError::WrongSubject)
        );
    }

    #[test]
    fn validity_window_allows_skew_and_no_more() {
        let (net, node) = (net(), SecretKey::generate());
        let chain = root_signed(&net, &node, member(&[]));
        let at = |now| chain.verify(&net.id, &node.public(), now, &Revocations::new(net.id));
        let (start, end) = (NOW - DAY, NOW + DAY);
        assert!(at(start - MAX_SKEW).is_ok());
        assert_eq!(at(start - MAX_SKEW - 1), Err(CertError::NotYetValid));
        assert!(at(end + MAX_SKEW).is_ok());
        assert_eq!(at(end + MAX_SKEW + 1), Err(CertError::Expired));
    }

    #[test]
    fn expired_issuer_invalidates_its_members() {
        let (net, issuer, node) = (net(), SecretKey::generate(), SecretKey::generate());
        let mut chain = issued(&net, &issuer, &node, limits(), member(&["ci"]));
        let mut issuer_body = chain.issuer.unwrap().body;
        issuer_body.not_after = NOW - DAY;
        chain.issuer = Some(Cert::sign(issuer_body, &net.key).unwrap());
        assert_eq!(verify(&chain, &net, &node), Err(CertError::Expired));
    }

    #[test]
    fn unknown_version_is_refused() {
        let (net, node) = (net(), SecretKey::generate());
        let mut b = body(
            &net,
            net.key.public(),
            node.public(),
            Claims::Member(member(&[])),
        );
        b.version = 2;
        let chain = Chain {
            member: Cert::sign(b, &net.key).unwrap(),
            issuer: None,
        };
        assert_eq!(
            verify(&chain, &net, &node),
            Err(CertError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn issuer_limits_are_enforced() {
        let (net, issuer, node) = (net(), SecretKey::generate(), SecretKey::generate());
        let refused = |m: Member, l: IssuerLimits| {
            let chain = issued(&net, &issuer, &node, l, m);
            match verify(&chain, &net, &node) {
                Err(CertError::BeyondIssuer(what)) => what,
                other => panic!("expected BeyondIssuer, got {other:?}"),
            }
        };
        assert_eq!(refused(member(&["prod"]), limits()), "tag prod");
        assert_eq!(refused(member(&["server"]), limits()), "tag server");
        let ci_only = IssuerLimits {
            names: vec!["ci-*".into()],
            ..limits()
        };
        assert_eq!(refused(member(&[]), ci_only.clone()), "name build-01");
        assert!(ci_only.allows_name("ci-7") && !ci_only.allows_name("home"));
        assert!(
            !IssuerLimits::default().allows_name("home"),
            "no names means none"
        );
        let admins = Member {
            groups: vec!["admins".into()],
            ..member(&[])
        };
        assert_eq!(refused(admins, limits()), "group admins");
        let alice = Member {
            user: Some("alice".into()),
            ..member(&[])
        };
        let no_users = IssuerLimits {
            users: false,
            ..limits()
        };
        assert_eq!(refused(alice, no_users), "a user");
        let outside = Member {
            ipv4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..member(&[])
        };
        assert_eq!(refused(outside, limits()), "ipv4 10.0.0.1");
        let wide = Member {
            routes: vec!["100.0.0.0/8".parse().unwrap()],
            ..member(&[])
        };
        assert_eq!(refused(wide, limits()), "route 100.0.0.0/8");
        let short = IssuerLimits {
            max_ttl: DAY,
            ..limits()
        };
        assert_eq!(refused(member(&[]), short), "lifetime 172800s over 86400s");
    }

    fn revocations(net: &Net, serial: u64, entries: Vec<Revoked>) -> RevocationList {
        let body = RevocationBody {
            network: net.id,
            serial,
            entries: entries.into_iter().map(|r| (r, NOW + DAY)).collect(),
        };
        RevocationList::sign(body, &net.key).unwrap()
    }

    #[test]
    fn revoked_cert_key_or_issuer_is_refused() {
        let (net, issuer, node) = (net(), SecretKey::generate(), SecretKey::generate());
        let chain = issued(&net, &issuer, &node, limits(), member(&["ci"]));
        let refused = |revoked: Revoked| {
            let mut r = Revocations::new(net.id);
            r.update(revocations(&net, 1, vec![revoked])).unwrap();
            chain.verify(&net.id, &node.public(), NOW, &r).cloned()
        };
        let member_id = chain.member.id();
        let issuer_id = chain.issuer.as_ref().unwrap().id();
        assert_eq!(
            refused(Revoked::Cert(member_id)),
            Err(CertError::Revoked(member_id))
        );
        assert_eq!(
            refused(Revoked::Cert(issuer_id)),
            Err(CertError::Revoked(issuer_id))
        );
        assert_eq!(
            refused(Revoked::Key(node.public())),
            Err(CertError::RevokedKey(node.public()))
        );
        assert_eq!(
            refused(Revoked::Key(issuer.public())),
            Err(CertError::RevokedKey(issuer.public()))
        );
        let unrelated = Revoked::Key(SecretKey::generate().public());
        assert!(refused(unrelated).is_ok());
    }

    #[test]
    fn revocation_lists_only_move_forward_and_need_the_network_key() {
        let net = net();
        let mut r = Revocations::new(net.id);
        assert!(r.update(revocations(&net, 2, vec![])).unwrap());
        assert!(!r.update(revocations(&net, 1, vec![])).unwrap());
        assert!(!r.update(revocations(&net, 2, vec![])).unwrap());
        assert!(r.update(revocations(&net, 3, vec![])).unwrap());
        assert_eq!(r.list().unwrap().body.serial, 3);

        // Two signed at once on two machines: every node settles on the same one.
        let key = || vec![Revoked::Key(SecretKey::generate().public())];
        let (a, b) = (revocations(&net, 4, key()), revocations(&net, 4, key()));
        let settle = |lists: [&RevocationList; 2]| {
            let mut r = Revocations::new(net.id);
            for list in lists {
                r.update(list.clone()).unwrap();
            }
            r.list().unwrap().clone()
        };
        assert_eq!(settle([&a, &b]), settle([&b, &a]));

        let other = self::net();
        assert_eq!(
            r.update(revocations(&other, 9, vec![])),
            Err(CertError::WrongNetwork)
        );
        let mut forged = revocations(&net, 9, vec![]);
        forged.body.serial = 10;
        assert_eq!(r.update(forged), Err(CertError::BadSignature));

        let body = RevocationBody {
            network: net.id,
            serial: 11,
            entries: vec![],
        };
        assert_eq!(
            RevocationList::sign(body, &SecretKey::generate()),
            Err(CertError::WrongSigningKey)
        );
    }

    #[test]
    fn cert_ids_differ_by_content() {
        let (net, node) = (net(), SecretKey::generate());
        let a = root_signed(&net, &node, member(&["a"])).member;
        let b = root_signed(&net, &node, member(&["b"])).member;
        assert_ne!(a.id(), b.id());
        assert_eq!(a.id(), a.clone().id());
        assert_eq!(a.id().to_string().len(), 32);
    }

    #[test]
    fn patterns() {
        let p = vec!["server-*".to_string(), "ci".to_string()];
        assert!(matches_any(&p, "server-db"));
        assert!(matches_any(&p, "server-"));
        assert!(matches_any(&p, "ci"));
        assert!(!matches_any(&p, "cix"));
        assert!(!matches_any(&p, "server"));
        assert!(!matches_any(&[], "ci"));
    }

    #[test]
    fn text_form_round_trips_and_rejects_junk() {
        let (net, node) = (net(), SecretKey::generate());
        let chain = root_signed(&net, &node, member(&["server"]));
        let text = chain.to_text();
        assert!(text.starts_with("starmolecert1:"));
        assert_eq!(Chain::from_text(&format!("  {text}\n")).unwrap(), chain);
        for junk in [
            "",
            "starmolecert1:",
            "starmolecert1:abc",
            "starmolecert1:zz",
            "starmolecert1:ééé",
            &text[7..],
        ] {
            assert!(
                matches!(Chain::from_text(junk), Err(CertError::Malformed(_))),
                "{junk:?}"
            );
        }
    }

    #[test]
    fn cutting_to_limits_leaves_only_what_they_allow() {
        let member = Member {
            name: "laptop".into(),
            tags: vec!["server-1".into(), "admin".into()],
            user: Some("alice".into()),
            groups: vec!["ops".into(), "root".into()],
            ipv4: Some("10.0.0.1".parse().unwrap()),
            routes: vec![
                "100.64.1.0/24".parse().unwrap(),
                "10.0.0.0/8".parse().unwrap(),
            ],
        };
        let cut = limits().cut(member.clone());
        assert_eq!(cut.name, "laptop");
        assert_eq!(cut.tags, ["server-1"]);
        assert_eq!(cut.groups, ["ops"]);
        assert_eq!(cut.user.as_deref(), Some("alice"));
        assert_eq!(cut.ipv4, None);
        assert_eq!(cut.routes, ["100.64.1.0/24".parse::<IpNet>().unwrap()]);
        let no_users = IssuerLimits {
            users: false,
            ..limits()
        };
        assert_eq!(no_users.cut(member).user, None);
    }

    #[test]
    fn new_body_sets_version_and_lifetime() {
        let (net, node) = (net(), SecretKey::generate());
        let b = CertBody::new(
            net.id,
            net.key.public(),
            node.public(),
            NOW,
            DAY,
            Claims::Member(member(&[])),
        );
        assert_eq!(
            (b.version, b.not_before, b.not_after),
            (VERSION, NOW, NOW + DAY)
        );
        let forever = CertBody::new(
            net.id,
            net.key.public(),
            node.public(),
            NOW,
            u64::MAX,
            b.claims,
        );
        assert_eq!(forever.not_after, u64::MAX);
    }

    #[test]
    fn issuer_cert_text_and_standalone_check() {
        let (net, other) = (net(), net());
        let (issuer, node) = (SecretKey::generate(), SecretKey::generate());
        let cert = issued(&net, &issuer, &node, limits(), member(&[]))
            .issuer
            .unwrap();
        let text = cert.to_issuer_text();
        assert!(text.starts_with("starmoleissuer1:"));
        let parsed = Cert::from_issuer_text(&text).unwrap();
        assert_eq!(parsed, cert);
        assert_eq!(
            parsed.verify_issuer(&net.id, &issuer.public(), NOW),
            Ok(&limits())
        );
        assert!(Cert::from_issuer_text("starmolecert1:00").is_err());

        let wrong = |r: Result<&IssuerLimits, CertError>| r.unwrap_err();
        assert_eq!(
            wrong(parsed.verify_issuer(&net.id, &node.public(), NOW)),
            CertError::WrongSubject
        );
        assert_eq!(
            wrong(parsed.verify_issuer(&net.id, &issuer.public(), NOW + 2 * DAY)),
            CertError::Expired
        );
        assert_eq!(
            wrong(parsed.verify_issuer(&other.id, &issuer.public(), NOW)),
            CertError::WrongNetwork
        );
        let member_cert = root_signed(&net, &node, member(&[])).member;
        assert_eq!(
            wrong(member_cert.verify_issuer(&net.id, &node.public(), NOW)),
            CertError::NotAnIssuer
        );
        // An issuer cert signed by another issuer, not the network key.
        let body = body(
            &net,
            issuer.public(),
            node.public(),
            Claims::Issuer(limits()),
        );
        let sub_issuer = Cert::sign(body, &issuer).unwrap();
        assert_eq!(
            wrong(sub_issuer.verify_issuer(&net.id, &node.public(), NOW)),
            CertError::UntrustedIssuer
        );
    }
}
