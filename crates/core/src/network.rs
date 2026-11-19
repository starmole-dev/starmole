//! Network identity. A network is named by the public half of an ed25519 keypair whose
//! secret half is kept offline (and becomes the CA in phase 4).

use std::fmt;
use std::str::FromStr;

use iroh::{KeyParsingError, PublicKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NetworkId(PublicKey);

impl NetworkId {
    pub fn new(key: PublicKey) -> Self {
        Self(key)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.0
    }
}

impl fmt::Display for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NetworkId({})", self.0.fmt_short())
    }
}

impl FromStr for NetworkId {
    type Err = KeyParsingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse().map(Self)
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    #[test]
    fn display_parse_roundtrip() {
        let id = NetworkId::new(SecretKey::generate().public());
        assert_eq!(id.to_string().parse::<NetworkId>().unwrap(), id);
    }

    #[test]
    fn rejects_invalid() {
        assert!("abc".parse::<NetworkId>().is_err());
    }
}
