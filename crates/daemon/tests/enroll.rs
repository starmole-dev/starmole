//! Invites, joins and renewal between daemons: a node holding the network key invites
//! another, which joins with nothing configured and is then reachable by name.

mod common;

use std::time::Duration;

use common::{Net, Node, Setup, admin, exec_on, introduce, restart, spawn, why_refused};
use starmole::ipc::{Request, Response};
use starmole_core::cert::{self, Chain, Claims, Member};
use starmole_core::config::Config;
use starmole_core::enroll::{self, Invite, InviteSpec};
use starmole_core::testing::{bind, loopback_addr};

/// The issuer: holds the network key and a cert of its own named `home`, tagged admin.
async fn home(net: &Net, ttl: u64) -> Node {
    spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign_named(k, "home", &["admin"], ttl)),
        network_key: Some(&net.key),
        ..Setup::default()
    })
    .await
}

fn spec(name: &str, cert_ttl: u64) -> InviteSpec {
    InviteSpec {
        member: Member {
            name: name.into(),
            tags: vec!["server".into()],
            ..Member::default()
        },
        cert_ttl,
        token_ttl: 600,
        replace: false,
        uses: 1,
        prefix: None,
        renew_for: None,
    }
}

async fn invite(issuer: &Node, spec: InviteSpec) -> String {
    match issuer.request(&Request::Invite(spec)).await.unwrap() {
        Response::Invite(token) => token,
        other => panic!("{other:?}"),
    }
}

async fn join(node: &Node, token: &str) -> anyhow::Result<Response> {
    node.request(&Request::Join {
        token: token.into(),
    })
    .await
}

fn config(node: &Node) -> Config {
    Config::parse(&std::fs::read_to_string(node.path().join("config.toml")).unwrap()).unwrap()
}

fn cert_text(node: &Node) -> String {
    std::fs::read_to_string(node.path().join("cert")).unwrap()
}

/// Retries `f` for up to 10 seconds until it returns `Some`.
async fn eventually<T, F: AsyncFn() -> Option<T>>(what: &str, f: F) -> T {
    for _ in 0..100 {
        if let Some(value) = f().await {
            return value;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn invited_node_joins_and_is_reachable_by_name() {
    let net = Net::new();
    let home = home(&net, 3_600).await;
    let work = spawn(Setup::default()).await;

    let token = invite(&home, spec("work", 86_400)).await;
    let joined = join(&work, &token).await.unwrap();
    assert_eq!(
        joined,
        Response::Joined {
            network: net.id,
            name: "work".into()
        }
    );
    let joined_config = config(&work);
    assert_eq!(joined_config.network.id, Some(net.id));
    assert_eq!(joined_config.network.issuer, Some(home.key.public()));

    // Vega lets admins in; home reaches it by the name it issued.
    let rules = "[[allow]]\nfrom = [\"tag:admin\"]\ncaps = [\"exec\"]\n";
    let path = work.path().join("config.toml");
    let text = std::fs::read_to_string(&path).unwrap() + rules;
    std::fs::write(&path, text).unwrap();
    work.request(&Request::Reload).await.unwrap();
    introduce(&home, &work);
    assert_eq!(exec_on(&home, "work").await.unwrap(), b"hi\n");

    // Vega learned home's certificate after joining.
    eventually("work to resolve home", async || {
        let ping = Request::Ping {
            peer: "home".into(),
            seq: 1,
        };
        work.request(&ping).await.ok()
    })
    .await;
}

/// The machine gets its certificate but never introduces itself.
#[tokio::test]
async fn the_issuer_knows_a_machine_before_it_shows_itself() {
    let net = Net::new();
    let home = home(&net, 3_600).await;
    let token = invite(&home, spec("vega", 3_600)).await;
    let mut invite = Invite::from_text(&token).unwrap();
    invite.issuer = loopback_addr(home.daemon.endpoint());
    let vega = bind().await;
    enroll::join(&vega, &invite).await.unwrap();
    let Response::Status(status) = home.request(&Request::Status).await.unwrap() else {
        panic!("no status");
    };
    let peer = status
        .peers
        .iter()
        .find(|peer| peer.node == vega.id())
        .expect("vega listed");
    assert_eq!(peer.name.as_deref(), Some("vega"));
    assert_eq!(peer.tags, ["server"]);
    let (issued, expires) = (peer.issued.unwrap(), peer.expires.unwrap());
    assert_eq!(expires - issued, 3_600);
}

#[tokio::test]
async fn invites_are_single_use() {
    let net = Net::new();
    let home = home(&net, 3_600).await;
    let token = invite(&home, spec("work", 86_400)).await;
    join(&spawn(Setup::default()).await, &token).await.unwrap();
    let err = join(&spawn(Setup::default()).await, &token)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("refused"), "{err}");
}

#[tokio::test]
async fn join_refuses_an_invite_for_another_network() {
    let (net, other) = (Net::new(), Net::new());
    let home = home(&net, 3_600).await;
    let token = invite(&home, spec("work", 86_400)).await;
    let work = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", other.id),
        ..Setup::default()
    })
    .await;
    let err = join(&work, &token).await.unwrap_err();
    assert!(err.to_string().contains("already in network"), "{err}");
}

#[tokio::test]
async fn only_the_network_key_holder_invites() {
    let net = Net::new();
    let member = spawn(Setup {
        config: format!("[network]\nid = \"{}\"\n", net.id),
        cert: Some(&|k| net.sign(k, &[])),
        ..Setup::default()
    })
    .await;
    let err = member
        .request(&Request::Invite(spec("work", 86_400)))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("isn't an issuer"), "{err}");
}

#[tokio::test]
async fn joined_node_renews_its_certificate_with_the_issuer() {
    let net = Net::new();
    let home = home(&net, 3_600).await;
    let work = spawn(Setup::default()).await;
    // Due for renewal two seconds in.
    let token = invite(&home, spec("work", 3)).await;
    join(&work, &token).await.unwrap();
    let first = cert_text(&work);
    eventually("renewal", async || {
        (cert_text(&work) != first).then_some(())
    })
    .await;
}

#[tokio::test]
async fn issuer_renews_its_own_certificate() {
    let net = Net::new();
    let home = home(&net, 3).await;
    let first = cert_text(&home);
    eventually("renewal", async || {
        (cert_text(&home) != first).then_some(())
    })
    .await;
}

async fn ping(from: &Node, peer: &str) -> anyhow::Result<Response> {
    let ping = Request::Ping {
        peer: peer.into(),
        seq: 1,
    };
    from.request(&ping).await
}

#[tokio::test]
async fn joined_nodes_learn_each_other_through_the_issuer() {
    let net = Net::new();
    let home = home(&net, 3_600).await;
    let work = spawn(Setup::default()).await;
    let laptop = spawn(Setup::default()).await;
    join(&work, &invite(&home, spec("work", 86_400)).await)
        .await
        .unwrap();
    join(&laptop, &invite(&home, spec("laptop", 86_400)).await)
        .await
        .unwrap();
    introduce(&laptop, &work);
    introduce(&work, &laptop);
    // The laptop never met vega; it knows its name from syncing with home.
    eventually("laptop to reach work by name", async || {
        ping(&laptop, "work").await.ok()
    })
    .await;
}

#[tokio::test]
async fn names_resolve_after_a_restart() {
    let net = Net::new();
    let home = home(&net, 3_600).await;
    let work = spawn(Setup::default()).await;
    join(&work, &invite(&home, spec("work", 86_400)).await)
        .await
        .unwrap();
    eventually("work to learn home", async || {
        ping(&work, "home").await.ok()
    })
    .await;

    let work = restart(work).await;
    introduce(&work, &home);
    ping(&work, "home").await.unwrap();
}

#[tokio::test]
async fn revoked_node_is_dropped_by_every_member() {
    let net = Net::new();
    let home = home(&net, 3_600).await;
    let work = spawn(Setup::default()).await;
    let laptop = spawn(Setup::default()).await;
    join(&work, &invite(&home, spec("work", 86_400)).await)
        .await
        .unwrap();
    join(&laptop, &invite(&home, spec("laptop", 86_400)).await)
        .await
        .unwrap();
    introduce(&home, &laptop);
    introduce(&laptop, &work);
    introduce(&work, &laptop);
    eventually("laptop to reach work", async || {
        ping(&laptop, "work").await.ok()
    })
    .await;

    let revoked = admin(&home).await.revoke("work").await.unwrap();
    assert_eq!(revoked, work.key.public());
    let unknown = |e: &anyhow::Error| e.to_string().contains("neither a known peer");
    assert!(ping(&home, "work").await.is_err_and(|e| unknown(&e)));
    // Home pushes the new list to members right away.
    eventually("laptop to forget work", async || {
        ping(&laptop, "work")
            .await
            .err()
            .filter(unknown)
            .map(|_| ())
    })
    .await;
    // And work can't get back in with its revoked certificate.
    assert!(ping(&work, &home.id()).await.is_err());
    let why = why_refused(&work, &home.id()).await;
    assert!(why.contains("revoked"), "{why}");
}

#[tokio::test]
async fn delegated_issuer_has_home_renew_a_certificate_it_couldnt_sign() {
    let net = Net::new();
    let home = home(&net, 3_600).await;
    // May issue server* certs, but its own cert is an admin one, so it can't renew it.
    let office = spawn(Setup {
        config: format!(
            "[network]\nid = \"{}\"\nissuer = \"{}\"\n",
            net.id,
            home.key.public()
        ),
        issuer_cert: Some(&|k| net.delegate(k, &["server*"])),
        ..Setup::default()
    })
    .await;
    introduce(&office, &home);
    let cert = net.sign_named(&office.key, "office", &["admin"], 3);
    std::fs::write(office.path().join("cert"), cert.to_text()).unwrap();
    office.request(&Request::Reload).await.unwrap();

    let first = cert_text(&office);
    eventually("renewal by home", async || {
        (cert_text(&office) != first).then_some(())
    })
    .await;
    let renewed = Chain::from_text(&cert_text(&office)).unwrap();
    let signer = renewed.issuer.map(|cert| cert.body.subject);
    assert_eq!(
        signer,
        Some(home.key.public()),
        "signed by home's issuer cert"
    );
}

#[tokio::test]
async fn a_name_two_machines_hold_says_how_to_revoke_one() {
    let net = Net::new();
    let home = home(&net, 3_600).await;
    // Issued in the same second, or the newer would have the name.
    let issued = cert::now() - 60;
    let vega = async || {
        let claims = || Member {
            name: "vega".into(),
            ..Member::default()
        };
        spawn(Setup {
            config: format!("[network]\nid = \"{}\"\n", net.id),
            cert: Some(&|k| net.sign_member_at(k, claims(), issued, 3_600)),
            ..Setup::default()
        })
        .await
    };
    let (old, new) = (vega().await, vega().await);
    for node in [&old, &new] {
        introduce(node, &home);
        ping(node, &home.id()).await.unwrap();
    }
    let short = |node: &Node| node.id()[..10].to_string();

    let Response::Status(status) = home.request(&Request::Status).await.unwrap() else {
        panic!("no status");
    };
    let warning = status
        .warnings
        .iter()
        .find(|w| w.contains("2 machines hold the name vega"))
        .expect("a warning about the name");
    assert!(
        warning.contains(&short(&old)) && warning.contains(&short(&new)),
        "{warning}"
    );
    assert!(
        warning.contains("connected") && warning.contains("starmole revoke"),
        "{warning}"
    );

    let err = ping(&home, "vega").await.unwrap_err().to_string();
    assert!(err.contains("name one by its id"), "{err}");
    assert!(
        err.contains(&short(&old)) && err.contains(&short(&new)),
        "{err}"
    );

    let revoked = admin(&home).await.revoke(&short(&old)).await.unwrap();
    assert_eq!(revoked, old.key.public());
}

#[tokio::test]
async fn an_invite_without_a_name_takes_the_host_name_and_a_number_when_it_is_taken() {
    let net = Net::new();
    let home = home(&net, 3_600).await;
    let first = spawn(Setup::default()).await;
    let second = spawn(Setup::default()).await;
    let joined = |response| match response {
        Response::Joined { name, .. } => name,
        other => panic!("{other:?}"),
    };

    let token = invite(&home, spec("", 86_400)).await;
    let name = joined(join(&first, &token).await.unwrap());
    let host = starmole_core::naming::this_host()
        .unwrap_or_else(|| first.key.public().fmt_short().to_string());
    assert_eq!(name, host);

    // Both run on this test's machine, so they propose the same host name.
    let token = invite(&home, spec("", 86_400)).await;
    let name = joined(join(&second, &token).await.unwrap());
    assert_eq!(name, format!("{host}-2"));
}

#[tokio::test]
async fn a_member_is_invited_again_with_a_new_address() {
    let net = Net::new();
    let home = home(&net, 3_600).await;
    let at = |name: &str, host: u8| {
        let mut spec = spec(name, 86_400);
        spec.member.ipv4 = Some([100, 64, 0, host].into());
        spec
    };
    let (vega, mac) = (spawn(Setup::default()).await, spawn(Setup::default()).await);
    let token = invite(&home, at("vega", 2)).await;
    join(&vega, &token).await.unwrap();

    let err = home
        .request(&Request::Invite(at("vega", 3)))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("leave --name out"), "{err}");
    let err = home
        .request(&Request::Invite(at("mac", 2)))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("vega has 100.64.0.2"), "{err}");

    let token = invite(&home, at("", 3)).await;
    assert_eq!(
        join(&vega, &token).await.unwrap(),
        Response::Joined {
            network: net.id,
            name: "vega".into()
        }
    );
    let chain = Chain::from_text(cert_text(&vega).trim()).unwrap();
    let Claims::Member(member) = chain.member.body.claims else {
        panic!("not a member cert");
    };
    assert_eq!(member.ipv4, Some([100, 64, 0, 3].into()));

    // Home knows of the move, so the old address can go to another machine.
    let token = eventually("the old address to be free", async || {
        match home.request(&Request::Invite(at("mac", 2))).await {
            Ok(Response::Invite(token)) => Some(token),
            _ => None,
        }
    })
    .await;
    join(&mac, &token).await.unwrap();
}
