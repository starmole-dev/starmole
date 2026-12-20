//! An issuer whose certificate is replaced while its daemon runs.

mod common;

use std::time::Duration;

use common::{Net, Node, Setup, spawn};
use starmole::ipc::{Request, Response};
use starmole_core::SecretKey;
use starmole_core::cert::{self, Cert, CertBody, Claims, IssuerLimits, Member};
use starmole_core::enroll::InviteSpec;

/// Longer than the daemon takes to look at its files again.
const NOTICED: Duration = Duration::from_secs(4);

fn issuer_cert(net: &Net, node: &SecretKey, tag: &str, ttl: u64) -> Cert {
    let limits = IssuerLimits {
        max_ttl: 3_600,
        names: vec!["*".into()],
        tags: vec![tag.into()],
        ..IssuerLimits::default()
    };
    let claims = Claims::Issuer(limits);
    let body = CertBody::new(
        net.id,
        net.key.public(),
        node.public(),
        cert::now(),
        ttl,
        claims,
    );
    Cert::sign(body, &net.key).unwrap()
}

/// An issuer that may give out the tag `server`.
async fn issuer(net: &Net, ttl: u64) -> Node {
    let node = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "issuer", &[], 3_600)),
        issuer_cert: Some(&|k| issuer_cert(net, k, "server", ttl)),
        ..Setup::default()
    })
    .await;
    // Once it has looked at its files the first time.
    tokio::time::sleep(Duration::from_secs(1)).await;
    node
}

async fn invite(issuer: &Node, name: &str, tag: &str) -> anyhow::Result<String> {
    let spec = InviteSpec {
        member: Member {
            name: name.into(),
            tags: vec![tag.into()],
            ..Member::default()
        },
        cert_ttl: 3_600,
        token_ttl: 600,
        replace: false,
        uses: 1,
        prefix: None,
        renew_for: None,
    };
    match issuer.request(&Request::Invite(spec)).await? {
        Response::Invite(token) => Ok(token),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_replaced_one_is_used_at_once_and_keeps_open_invites() {
    let net = Net::new();
    let issuer = issuer(&net, 86_400).await;
    let open = invite(&issuer, "vega", "server").await.unwrap();

    let both = IssuerLimits {
        max_ttl: 3_600,
        names: vec!["*".into()],
        tags: vec!["server".into(), "ci".into()],
        ..IssuerLimits::default()
    };
    let body = CertBody::new(
        net.id,
        net.key.public(),
        issuer.key.public(),
        cert::now(),
        86_400,
        Claims::Issuer(both),
    );
    let text = Cert::sign(body, &net.key).unwrap().to_issuer_text();
    issuer.request(&Request::Install { text }).await.unwrap();
    invite(&issuer, "a", "ci").await.unwrap();
    let vega = spawn(Setup::default()).await;
    vega.request(&Request::Join { token: open }).await.unwrap();

    let text = issuer_cert(&net, &issuer.key, "ci", 86_400).to_issuer_text();
    issuer.request(&Request::Install { text }).await.unwrap();
    let narrowed = invite(&issuer, "b", "server").await;
    assert!(
        narrowed.is_err(),
        "still gives out a tag it may no longer give"
    );
}

/// As `starmole cert install` and NixOS do: the file changes and nobody reloads.
#[tokio::test]
async fn one_written_to_its_file_is_picked_up_and_a_removed_one_stops_it() {
    let net = Net::new();
    let issuer = issuer(&net, 86_400).await;
    let path = issuer.path().join("issuer.cert");
    let new = issuer_cert(&net, &issuer.key, "ci", 86_400);
    std::fs::write(&path, new.to_issuer_text()).unwrap();
    tokio::time::sleep(NOTICED).await;
    invite(&issuer, "a", "ci").await.unwrap();
    assert!(invite(&issuer, "b", "server").await.is_err());

    std::fs::remove_file(&path).unwrap();
    tokio::time::sleep(NOTICED).await;
    let removed = invite(&issuer, "c", "ci").await.unwrap_err();
    assert!(removed.to_string().contains("isn't an issuer"), "{removed}");
}

/// A certificate for another machine, or cut short, is said to be no good and stops it, rather
/// than leaving the old limits in place.
#[tokio::test]
async fn one_that_doesnt_verify_stops_it_and_shows_in_status() {
    let net = Net::new();
    let issuer = issuer(&net, 86_400).await;
    let path = issuer.path().join("issuer.cert");
    let other = issuer_cert(&net, &SecretKey::generate(), "ci", 86_400);
    std::fs::write(&path, other.to_issuer_text()).unwrap();
    issuer.request(&Request::Reload).await.unwrap();
    assert!(invite(&issuer, "a", "server").await.is_err());
    let Response::Status(status) = issuer.request(&Request::Status).await.unwrap() else {
        panic!("no status");
    };
    assert!(
        status.warnings.iter().any(|w| w.contains("can't be used")),
        "{:?}",
        status.warnings
    );
    // And a good one starts it again.
    let good = issuer_cert(&net, &issuer.key, "ci", 86_400);
    std::fs::write(&path, good.to_issuer_text()).unwrap();
    issuer.request(&Request::Reload).await.unwrap();
    invite(&issuer, "a", "ci").await.unwrap();
}

/// As `starmole cert install` does next to a running daemon: the file changes, then it asks
/// the daemon to look, so the next command can use it.
#[tokio::test]
async fn one_written_to_its_file_is_used_at_once_when_asked_to_refresh() {
    let net = Net::new();
    let issuer = issuer(&net, 86_400).await;
    let path = issuer.path().join("issuer.cert");
    let new = issuer_cert(&net, &issuer.key, "ci", 86_400);
    std::fs::write(&path, new.to_issuer_text()).unwrap();
    assert!(matches!(
        issuer.request(&Request::Refresh).await.unwrap(),
        Response::Done
    ));
    invite(&issuer, "a", "ci").await.unwrap();
}
