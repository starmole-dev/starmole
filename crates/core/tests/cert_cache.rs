//! The certificate cache with many threads on it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use starmole_core::SecretKey;
use starmole_core::cert::{self, Cert, CertBody, Chain, Claims, Member, Revocations};
use starmole_core::identity::{Credential, Source, Trust};
use starmole_core::network::NetworkId;
use starmole_core::policy::CertCache;

fn credential(net: &SecretKey, node: &SecretKey, name: &str) -> Credential {
    let body = CertBody::new(
        NetworkId::new(net.public()),
        net.public(),
        node.public(),
        cert::now(),
        3_600,
        Claims::Member(Member {
            name: name.into(),
            ..Member::default()
        }),
    );
    Credential::Chain(Chain {
        member: Cert::sign(body, net).unwrap(),
        issuer: None,
    })
}

/// Access checks, the wait for the next end, name checks, a new certificate of its own, and
/// certificates of others coming and going, all at once. The locks behind them must be taken
/// in one order, or everything stops for good when a writer waits on each.
#[test]
fn everything_at_once_doesnt_lock_up() {
    let net = SecretKey::generate();
    let (me, peer) = (SecretKey::generate(), SecretKey::generate());
    let id = NetworkId::new(net.public());
    let (own, node, now) = (credential(&net, &me, "home"), peer.public(), cert::now());
    let (cache, stop) = (
        Arc::new(CertCache::default()),
        Arc::new(AtomicBool::new(false)),
    );
    let mut steps = Vec::new();
    let mut run = |f: Box<dyn Fn(&CertCache) + Send>| {
        let step = Arc::new(AtomicU64::new(0));
        steps.push(step.clone());
        let (cache, stop) = (cache.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Relaxed) {
                f(&cache);
                step.fetch_add(1, Relaxed);
            }
        });
    };
    for _ in 0..2 {
        run(Box::new(move |c| {
            c.with_people(&node, now, |_, _, _| ());
        }));
        run(Box::new(move |c| {
            c.next_end(now);
            c.name_taken("home", node, now);
        }));
    }
    let home = me.public();
    run(Box::new(move |c| {
        let trust = Trust {
            network: &id,
            revocations: &Revocations::new(id),
            ssh_cas: &[],
        };
        c.set_own(Some(own.clone()), &trust, &home, now).unwrap();
    }));
    let theirs = credential(&net, &peer, "vega");
    run(Box::new(move |c| {
        let trust = Trust {
            network: &id,
            revocations: &Revocations::new(id),
            ssh_cas: &[],
        };
        let _ = c.insert(theirs.clone(), Source::Subject, &trust, &node, now);
        c.clear();
    }));

    let started = Instant::now();
    let mut last = Vec::new();
    while started.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_secs(1));
        let at: Vec<u64> = steps.iter().map(|step| step.load(Relaxed)).collect();
        assert_ne!(at, last, "stuck after {:?}", started.elapsed());
        last = at;
    }
    stop.store(true, Relaxed);
}

#[test]
fn standing_gives_a_valid_certificates_tags_and_dates() {
    let net = SecretKey::generate();
    let peer = SecretKey::generate();
    let id = NetworkId::new(net.public());
    let trust = Trust {
        network: &id,
        revocations: &Revocations::new(id),
        ssh_cas: &[],
    };
    let now = cert::now();
    let cache = CertCache::default();
    assert_eq!(cache.standing(&peer.public(), now), None);

    let body = CertBody::new(
        id,
        net.public(),
        peer.public(),
        now,
        3_600,
        Claims::Member(Member {
            name: "vega".into(),
            tags: vec!["server".into()],
            ..Member::default()
        }),
    );
    let chain = Credential::Chain(Chain {
        member: Cert::sign(body, &net).unwrap(),
        issuer: None,
    });
    cache
        .insert(chain, Source::Subject, &trust, &peer.public(), now)
        .unwrap();
    let standing = cache.standing(&peer.public(), now).unwrap();
    assert_eq!(standing.tags, ["server"]);
    assert_eq!((standing.issued, standing.expires), (now, now + 3_600));

    // Once it has run out, there's nothing to stand on.
    assert_eq!(cache.standing(&peer.public(), now + 7_200), None);
}
