//! Building an iroh [`Endpoint`] from our identity and config.

use iroh::endpoint::{Builder, presets};
use iroh::{Endpoint, RelayMap, RelayMode, SecretKey};

use crate::config::{NetworkConfig, Relay};

/// Maps configured relays to an iroh [`RelayMode`]. `"default"` expands to n0's
/// production relays.
pub fn relay_mode(relays: &[Relay]) -> RelayMode {
    match relays {
        [] => RelayMode::Disabled,
        [Relay::Default] => RelayMode::Default,
        _ => {
            let map = RelayMap::empty();
            for relay in relays {
                match relay {
                    Relay::Default => map.extend(&iroh::defaults::prod::default_relay_map()),
                    Relay::Url(url) => map.extend(&RelayMap::from(url.clone())),
                }
            }
            RelayMode::Custom(map)
        }
    }
}

/// An endpoint builder with our identity, relays and address lookup applied.
/// Callers add ALPNs (or use a `Router`) and bind.
pub fn builder(secret: SecretKey, network: &NetworkConfig) -> Builder {
    let builder = if network.address_lookup {
        Endpoint::builder(presets::N0)
    } else {
        Endpoint::builder(presets::Minimal)
    };
    builder
        .secret_key(secret)
        .relay_mode(relay_mode(&network.relays))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Relay {
        Relay::Url(s.parse().unwrap())
    }

    #[test]
    fn no_relays_disables_relaying() {
        assert!(matches!(relay_mode(&[]), RelayMode::Disabled));
    }

    #[test]
    fn default_alone_is_default_mode() {
        assert!(matches!(relay_mode(&[Relay::Default]), RelayMode::Default));
    }

    #[test]
    fn custom_urls_only() {
        let mode = relay_mode(&[url("https://a.example.com"), url("https://b.example.com")]);
        let RelayMode::Custom(map) = mode else {
            panic!("expected custom")
        };
        assert_eq!(map.len(), 2);
        assert!(map.contains(&"https://a.example.com".parse().unwrap()));
    }

    #[test]
    fn custom_plus_default_includes_n0_relays() {
        let n0 = iroh::defaults::prod::default_relay_map();
        let RelayMode::Custom(map) = relay_mode(&[url("https://a.example.com"), Relay::Default])
        else {
            panic!("expected custom")
        };
        assert_eq!(map.len(), n0.len() + 1);
        for u in n0.urls::<Vec<_>>() {
            assert!(map.contains(&u));
        }
    }
}
