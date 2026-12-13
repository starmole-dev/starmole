//! What a limited issuer that went bad can make every member hold.

use starmole_core::SecretKey;
use starmole_core::cert::{
    self, Cert, CertBody, CertError, Chain, Claims, IssuerLimits, Member, Revocations,
};
use starmole_core::identity::{Credential, Source, Trust};
use starmole_core::network::NetworkId;
use starmole_core::policy::CertCache;

struct Bad {
    net: SecretKey,
    issuer: SecretKey,
    cert: Cert,
}

impl Bad {
    fn new() -> Self {
        let (net, issuer) = (SecretKey::generate(), SecretKey::generate());
        let limits = IssuerLimits {
            max_ttl: 3_600,
            names: vec!["x-*".into()],
            ..IssuerLimits::default()
        };
        let body = CertBody::new(
            NetworkId::new(net.public()),
            net.public(),
            issuer.public(),
            cert::now(),
            3_600,
            Claims::Issuer(limits),
        );
        let cert = Cert::sign(body, &net).unwrap();
        Self { net, issuer, cert }
    }

    /// Has `cache` take a certificate with a name of `length`.
    fn insert(&self, cache: &CertCache, length: usize, source: Source) -> Result<(), CertError> {
        let network = NetworkId::new(self.net.public());
        let subject = SecretKey::generate().public();
        let member = Member {
            name: format!("x-{}", "a".repeat(length)),
            ..Member::default()
        };
        let body = CertBody::new(
            network,
            self.issuer.public(),
            subject,
            cert::now(),
            3_600,
            Claims::Member(member),
        );
        let chain = Chain {
            member: Cert::sign(body, &self.issuer).unwrap(),
            issuer: Some(self.cert.clone()),
        };
        let trust = Trust {
            network: &network,
            revocations: &Revocations::new(network),
            ssh_cas: &[],
        };
        let credential = Credential::Chain(chain);
        cache
            .insert(credential, source, &trust, &subject, cert::now())
            .map(drop)
    }
}

#[test]
fn a_certificate_far_bigger_than_any_real_one_is_refused() {
    let (bad, cache) = (Bad::new(), CertCache::default());
    bad.insert(&cache, 10_000, Source::Relayed).unwrap();
    let refused = bad.insert(&cache, 900_000, Source::Relayed);
    assert!(refused.is_err(), "took one of 900 KB");
    assert_eq!(cache.credentials().len(), 1);
}

/// Big ones passed on by others fill up their share, and machines that show their own still fit.
#[test]
fn big_certificates_passed_on_leave_room_for_machines_that_connect() {
    let (bad, cache) = (Bad::new(), CertCache::default());
    let mut taken = 0;
    let refused = loop {
        match bad.insert(&cache, 15_800, Source::Relayed) {
            Ok(()) => taken += 1,
            Err(e) => break e,
        }
        assert!(taken < 1_100, "over 17 MB and still taking more");
    };
    assert_eq!(refused, CertError::TooMany);
    assert!(taken > 1_000, "full after {taken}");
    bad.insert(&cache, 15_800, Source::Subject).unwrap();
}

/// How much memory a full cache of the biggest ones takes. Run by hand: it takes a while.
#[test]
#[ignore]
fn measure_a_full_cache() {
    let rss = || {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("VmRSS")).unwrap();
        line.split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u64>()
            .unwrap()
            / 1024
    };
    for length in [15_800, 10] {
        let (bad, cache, before) = (Bad::new(), CertCache::default(), rss());
        let started = std::time::Instant::now();
        while bad.insert(&cache, length, Source::Relayed).is_ok() {}
        println!(
            "{} certificates, {before} -> {} MB, {:?}",
            cache.credentials().len(),
            rss(),
            started.elapsed()
        );
    }
}
