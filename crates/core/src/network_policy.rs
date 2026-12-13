//! The network policy: what the network key says about the network as a whole, beyond who
//! is a member. It spreads with the certificates, and a newer version replaces an older
//! one. It names the network's auth services, and whether people have to sign in at one.

use std::fmt;

use iroh::{EndpointId, SecretKey, Signature};
use serde::{Deserialize, Serialize};

use crate::cert::{Cert, CertError, Chain};
use crate::config::{AllowRule, CapName, Selector, check_user_name};
use crate::network::NetworkId;
use crate::policy::SignIn;

const POLICY_DOMAIN: &[u8] = b"starmole/policy/v2";

/// The newest policy format this build understands. Raise it with a field that machines
/// must not ignore, and set `needs_format` to it only in policies that use that field.
pub const FORMAT: u32 = 2;

/// The format a policy with a rule that ends (`until`) needs. A machine that ignored `until`
/// would keep granting what the rule gave forever.
const FORMAT_UNTIL: u32 = 2;

/// A node that signs certificates for machines that sign in to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthService {
    pub node: EndpointId,
    /// The kinds of proof it takes, like `ssh` or `oidc`.
    pub kinds: Vec<String>,
    /// Its issuer certificate from the network key, which limits what it may sign.
    pub cert: Cert,
}

/// What the network key says, signed as JSON. Fields are only ever added, with a default
/// for bodies that don't have them, and machines ignore fields they don't know. So a body
/// from a newer starmole reads fine here, unless it needs a newer [`FORMAT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBody {
    pub network: NetworkId,
    /// Higher replaces lower.
    pub version: u64,
    /// The oldest format a machine must understand to use this policy. One that doesn't
    /// passes it on and keeps using the last policy it understood.
    #[serde(default)]
    pub needs_format: u32,
    #[serde(default)]
    pub auth: Vec<AuthService>,
    /// Unix time from which people must sign in at an auth service for their user, groups and
    /// principals to count. `None` when they needn't.
    #[serde(default)]
    pub require_sign_in: Option<u64>,
    /// Rules for the machines that take signed rules, in order.
    #[serde(default)]
    pub rules: Vec<SignedRule>,
}

/// An `[[allow]]` rule signed into the policy, for the machines it's `on`. Selectors and caps
/// are kept as text, so a machine that doesn't know one skips that rule and keeps the others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRule {
    /// Which machines take it, matched against their own certificates.
    pub on: Vec<String>,
    pub from: Vec<String>,
    pub caps: Vec<String>,
    /// Local users sessions may run as, when the daemon runs as root. Never root itself, or
    /// another account with uid 0.
    pub users: Vec<String>,
    /// Unix time the rule stops granting anything. `None` for a rule that holds until it's
    /// removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
}

impl SignedRule {
    /// The machines it's for and the rule they take, or why it isn't a valid rule.
    pub fn parse(&self) -> anyhow::Result<(Vec<Selector>, AllowRule)> {
        let selectors = |items: &[String], what: &str| -> anyhow::Result<Vec<Selector>> {
            anyhow::ensure!(!items.is_empty(), "a signed rule needs {what}");
            items
                .iter()
                .map(|s| s.parse().map_err(anyhow::Error::msg))
                .collect()
        };
        let on = selectors(&self.on, "--on")?;
        let from = selectors(&self.from, "--from")?;
        anyhow::ensure!(!self.caps.is_empty(), "a signed rule needs --caps");
        let caps = self
            .caps
            .iter()
            .map(|cap| CapName::try_from(cap.clone()).map_err(anyhow::Error::msg))
            .collect::<anyhow::Result<_>>()?;
        for user in &self.users {
            check_user_name(user)?;
            anyhow::ensure!(
                user != "root" && !is_superuser(user),
                "a signed rule can't run sessions as root or another uid 0 account ({user})"
            );
        }
        let rule = AllowRule {
            from,
            caps,
            users: self.users.clone(),
            until: self.until,
        };
        Ok((on, rule))
    }

    /// Whether the rule has ended by `now`.
    pub fn ended(&self, now: u64) -> bool {
        self.until.is_some_and(|until| until <= now)
    }
}

impl PolicyBody {
    /// The oldest [`FORMAT`] a machine must understand to use this body as it is.
    pub fn required_format(&self) -> u32 {
        if self.rules.iter().any(|rule| rule.until.is_some()) {
            FORMAT_UNTIL
        } else {
            1
        }
    }
}

/// Whether `user` is a local account with uid 0, whatever it's called. A lookup that fails for
/// any reason but the user not existing counts as yes.
fn is_superuser(user: &str) -> bool {
    let Ok(name) = std::ffi::CString::new(user) else {
        return true;
    };
    let mut buf = vec![0; 16 * 1024];
    // SAFETY: an all-zero passwd is valid; getpwnam_r only writes into it and `buf`.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result = std::ptr::null_mut();
    // SAFETY: the pointers are valid for the call, `buf` for its length.
    let err = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        )
    };
    match (err, result.is_null()) {
        (0, true) => false,
        (0, false) => pwd.pw_uid == 0,
        _ => true,
    }
}

impl fmt::Display for SignedRule {
    /// `on tag:server: tag:admin  shell, exec  as alice`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "on {}: {}  {}",
            self.on.join(", "),
            self.from.join(", "),
            self.caps.join(", ")
        )?;
        if !self.users.is_empty() {
            write!(f, "  as {}", self.users.join(", "))?;
        }
        Ok(())
    }
}

/// A [`PolicyBody`] signed by the network key. It travels as the bytes that were signed, so
/// machines pass on a newer body whole, fields they don't know included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Signed", try_from = "Signed")]
pub struct NetworkPolicy {
    /// What this machine reads in `bytes`.
    body: PolicyBody,
    bytes: Vec<u8>,
    signature: Signature,
}

/// How a [`NetworkPolicy`] is sent and saved.
#[derive(Serialize, Deserialize)]
struct Signed {
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
    signature: Signature,
}

impl From<NetworkPolicy> for Signed {
    fn from(policy: NetworkPolicy) -> Self {
        Self {
            bytes: policy.bytes,
            signature: policy.signature,
        }
    }
}

impl TryFrom<Signed> for NetworkPolicy {
    type Error = serde_json::Error;

    fn try_from(signed: Signed) -> Result<Self, Self::Error> {
        Ok(Self {
            body: serde_json::from_slice(&signed.bytes)?,
            bytes: signed.bytes,
            signature: signed.signature,
        })
    }
}

fn signed_message(bytes: &[u8]) -> Vec<u8> {
    [POLICY_DOMAIN, bytes].concat()
}

/// A policy with `bytes` as its body, as a newer starmole might sign it.
#[cfg(test)]
pub(crate) fn sign_json(bytes: Vec<u8>, network_key: &SecretKey) -> NetworkPolicy {
    let signature = network_key.sign(&signed_message(&bytes));
    NetworkPolicy::try_from(Signed { bytes, signature }).expect("a policy body")
}

impl NetworkPolicy {
    /// What this machine reads in the signed bytes.
    pub fn body(&self) -> &PolicyBody {
        &self.body
    }

    pub fn into_body(self) -> PolicyBody {
        self.body
    }

    /// Whether this machine can use it: it needs no newer format than this build knows.
    pub fn understood(&self) -> bool {
        self.body.needs_format <= FORMAT
    }

    /// Whether `chain` came from a sign-in: signed under one of the auth services' issuer
    /// certificates.
    pub fn signed_in(&self, chain: &Chain) -> bool {
        chain.issuer.as_ref().is_some_and(|issuer| {
            let id = issuer.id();
            self.body.auth.iter().any(|service| service.cert.id() == id)
        })
    }

    /// What this policy requires of people, if anything.
    pub fn sign_in(&self) -> Option<SignIn> {
        let from = self.body.require_sign_in?;
        let auth = self
            .body
            .auth
            .iter()
            .map(|service| service.cert.id())
            .collect();
        Some(SignIn { from, auth })
    }

    pub fn sign(body: PolicyBody, network_key: &SecretKey) -> Result<Self, CertError> {
        if NetworkId::new(network_key.public()) != body.network {
            return Err(CertError::WrongSigningKey);
        }
        let bytes = serde_json::to_vec(&body).expect("policy bodies always serialize");
        let signature = network_key.sign(&signed_message(&bytes));
        Ok(Self {
            body,
            bytes,
            signature,
        })
    }

    /// Whether this is a policy for `network` that should replace `held`: signed by the
    /// network key and a newer version. Of two with the same version, signed on two machines
    /// at once, every node keeps the same one.
    pub fn replaces(&self, network: &NetworkId, held: Option<&Self>) -> Result<bool, CertError> {
        if self.body.network != *network {
            return Err(CertError::WrongNetwork);
        }
        network
            .public_key()
            .verify(&signed_message(&self.bytes), &self.signature)
            .map_err(|_| CertError::BadSignature)?;
        Ok(held.is_none_or(|held| self.order() > held.order()))
    }

    fn order(&self) -> (u64, [u8; 64]) {
        (self.body.version, self.signature.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(key: &SecretKey, version: u64) -> NetworkPolicy {
        let body = PolicyBody {
            network: NetworkId::new(key.public()),
            version,
            needs_format: 1,
            auth: Vec::new(),
            require_sign_in: None,
            rules: Vec::new(),
        };
        NetworkPolicy::sign(body, key).unwrap()
    }

    #[test]
    fn only_a_newer_policy_from_the_network_key_replaces_one() {
        let (key, other) = (SecretKey::generate(), SecretKey::generate());
        let network = NetworkId::new(key.public());
        let (v1, v2) = (policy(&key, 1), policy(&key, 2));
        assert_eq!(v1.replaces(&network, None), Ok(true));
        assert_eq!(v2.replaces(&network, Some(&v1)), Ok(true));
        assert_eq!(v1.replaces(&network, Some(&v2)), Ok(false));
        assert_eq!(v1.replaces(&network, Some(&v1)), Ok(false));
        assert_eq!(
            policy(&other, 3).replaces(&network, Some(&v1)),
            Err(CertError::WrongNetwork)
        );

        let mut forged = policy(&key, 3);
        forged.bytes = String::from_utf8(forged.bytes)
            .unwrap()
            .replace("\"version\":3", "\"version\":9")
            .into_bytes();
        let forged = NetworkPolicy::try_from(Signed::from(forged)).unwrap();
        assert_eq!(forged.body.version, 9);
        assert_eq!(
            forged.replaces(&network, Some(&v1)),
            Err(CertError::BadSignature)
        );
    }

    #[test]
    fn a_body_from_a_newer_starmole_is_read_and_passed_on_whole() {
        let key = SecretKey::generate();
        let network = NetworkId::new(key.public());
        let json = format!(
            r#"{{"network":{},"version":7,"needs_format":1,"require_sign_in":42,"later":["x"]}}"#,
            serde_json::to_string(&network).unwrap()
        );
        let policy = sign_json(json.clone().into_bytes(), &key);
        assert!(policy.understood());
        assert_eq!(policy.body.require_sign_in, Some(42));
        assert!(policy.body.auth.is_empty() && policy.body.rules.is_empty());

        // Sent on, it carries the field this build doesn't know, and still checks out.
        let sent = postcard::to_stdvec(&policy).unwrap();
        let received: NetworkPolicy = postcard::from_bytes(&sent).unwrap();
        assert_eq!(received.bytes, json.as_bytes());
        assert_eq!(received.replaces(&network, None), Ok(true));
    }

    #[test]
    fn a_body_needing_a_newer_format_isnt_understood() {
        let key = SecretKey::generate();
        let json = format!(
            r#"{{"network":{},"version":1,"needs_format":{}}}"#,
            serde_json::to_string(&NetworkId::new(key.public())).unwrap(),
            FORMAT + 1
        );
        assert!(!sign_json(json.into_bytes(), &key).understood());
        assert!(policy(&key, 1).understood());
    }

    #[test]
    fn auth_services_survive_the_trip() {
        let key = SecretKey::generate();
        let network = NetworkId::new(key.public());
        let node = SecretKey::generate().public();
        let body = crate::cert::CertBody::new(
            network,
            key.public(),
            node,
            0,
            3_600,
            crate::cert::Claims::Issuer(crate::cert::IssuerLimits::default()),
        );
        let mut policy = policy(&key, 1).into_body();
        policy.auth.push(AuthService {
            node,
            kinds: vec!["oidc".into()],
            cert: Cert::sign(body, &key).unwrap(),
        });
        let signed = NetworkPolicy::sign(policy.clone(), &key).unwrap();
        let received: NetworkPolicy =
            postcard::from_bytes(&postcard::to_stdvec(&signed).unwrap()).unwrap();
        assert_eq!(received.body, policy);
        received.body.auth[0]
            .cert
            .verify_issuer(&network, &node, 10)
            .unwrap();
    }

    #[test]
    fn only_the_network_key_signs() {
        let (key, other) = (SecretKey::generate(), SecretKey::generate());
        let body = PolicyBody {
            network: NetworkId::new(key.public()),
            version: 1,
            needs_format: 1,
            auth: Vec::new(),
            require_sign_in: None,
            rules: Vec::new(),
        };
        assert_eq!(
            NetworkPolicy::sign(body, &other).unwrap_err(),
            CertError::WrongSigningKey
        );
    }

    fn rule(on: &[&str], caps: &[&str], users: &[&str]) -> SignedRule {
        let strings = |items: &[&str]| items.iter().map(|s| s.to_string()).collect();
        SignedRule {
            on: strings(on),
            from: strings(&["tag:admin"]),
            caps: strings(caps),
            users: strings(users),
            until: None,
        }
    }

    #[test]
    fn a_rule_that_ends_needs_a_build_that_knows_it_does() {
        let lasting = rule(&["member"], &["shell"], &[]);
        let ending = SignedRule {
            until: Some(1_000),
            ..lasting.clone()
        };
        let body = |rules: Vec<SignedRule>| PolicyBody {
            network: NetworkId::new(SecretKey::generate().public()),
            version: 1,
            needs_format: 1,
            auth: Vec::new(),
            require_sign_in: None,
            rules,
        };
        assert_eq!(body(vec![lasting.clone()]).required_format(), 1);
        assert_eq!(
            body(vec![lasting.clone(), ending.clone()]).required_format(),
            2
        );
        // A rule without an end reads the same to builds from before `until`.
        assert!(!serde_json::to_string(&lasting).unwrap().contains("until"));

        let (_, allow) = ending.parse().unwrap();
        assert!(allow.in_force(999));
        assert!(!allow.in_force(1_000));
        assert!(!ending.ended(999));
        assert!(ending.ended(1_000));
        assert!(!lasting.ended(u64::MAX));
    }

    #[test]
    fn signed_rules_parse_into_the_machines_and_the_rule() {
        let signed = rule(
            &["tag:server", "name:db"],
            &["shell", "service:grafana"],
            &["alice"],
        );
        let (on, allow) = signed.parse().unwrap();
        assert_eq!(
            on,
            [Selector::Tag("server".into()), Selector::Name("db".into())]
        );
        assert_eq!(allow.from, [Selector::Tag("admin".into())]);
        assert_eq!(
            allow.caps,
            [CapName::Shell, CapName::Service("grafana".into())]
        );
        assert_eq!(allow.users, ["alice"]);
        assert_eq!(
            signed.to_string(),
            "on tag:server, name:db: tag:admin  shell, service:grafana  as alice"
        );
    }

    #[test]
    fn bad_signed_rules_say_why() {
        let why = |signed: SignedRule| format!("{:#}", signed.parse().unwrap_err());
        assert!(why(rule(&[], &["shell"], &[])).contains("--on"));
        assert!(why(rule(&["tag:server"], &[], &[])).contains("--caps"));
        assert!(why(rule(&["server"], &["shell"], &[])).contains("tag:server"));
        // A cap from a newer version: this machine skips the rule.
        assert!(why(rule(&["member"], &["teleport"], &[])).contains("unknown cap"));
        assert!(why(rule(&["member"], &["shell"], &["root"])).contains("root"));
        assert!(why(rule(&["member"], &["shell"], &["-x"])).contains("user name"));
    }

    #[test]
    fn only_uid_0_accounts_count_as_root() {
        assert!(is_superuser("root"));
        assert!(!is_superuser("nobody"));
        assert!(!is_superuser("no-such-user-here"));
    }
}
