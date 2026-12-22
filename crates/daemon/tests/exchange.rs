//! Signing in at an auth service, which runs a verifier and hands out a short certificate.

mod common;

use common::{Net, Node, Setup, admin, eventually_exec, exec_on, introduce, reload, spawn};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use starmole::ipc::{self, Request, Response};
use starmole_core::cert::{self, Cert, CertBody, Chain, Claims, IssuerLimits, Member};
use starmole_core::exchange::{self, Hello, Step};
use starmole_core::framing::{read_frame, write_frame};
use starmole_core::network::NetworkId;
use starmole_core::testing::{bind, loopback_addr};
use starmole_core::{EndpointId, SecretKey};

/// Takes proof `letmein`, says hello, asks for a code and wants `42`. A proof ending in
/// `as=NAME` names the machine; one with `unattended` gets a short certificate right away.
const VERIFIER: &str = r#"
read -r first
case "$first" in *letmein*) ;; *) echo '{"refuse":"bad proof"}'; exit 0;; esac
name=
case "$first" in *as=*) name=${first#*as=}; name=",\"name\":\"${name%%\"*}\"" ;; esac
case "$first" in *unattended*) echo '{"claims":{"tags":["laptop"],"ttl":6}}'; exit 0;; esac
echo '{"show":"checking a '"$STARMOLE_KIND"' proof"}'
echo '{"ask":{"text":"code","secret":true}}'
read -r answer
case "$answer" in
  *'"42"'*) echo '{"claims":{"user":"alice","groups":["eng","admin"],"ttl":600'"$name"'}}' ;;
  *) echo '{"refuse":"wrong code"}' ;;
esac
"#;

struct Mesh {
    net: Net,
    home: Node,
    auth: Node,
    laptop: Node,
    _verifier: tempfile::TempDir,
}

impl Mesh {
    /// Home with the network key, an auth service it named, and a laptop with a plain
    /// certificate.
    async fn start() -> Self {
        let net = Net::new();
        let home = spawn(Setup {
            config: format!("[network]\nid = \"{}\"\n", net.id),
            cert: Some(&|k| net.sign_named(k, "home", &[], 3_600)),
            network_key: Some(&net.key),
            ..Setup::default()
        })
        .await;
        let verifier = tempfile::tempdir().unwrap();
        let script = verifier.path().join("verify.sh");
        std::fs::write(&script, VERIFIER).unwrap();
        let member = |name: &'static str, tags: &'static [&'static str], extra: String| {
            let config = format!(
                "[network]\nid = \"{}\"\nissuer = \"{}\"\n{extra}",
                net.id,
                home.id()
            );
            (name, tags, config)
        };
        let (name, tags, config) = member(
            "auth",
            &[],
            format!(
                "[exchange.verifiers]\ntest = \"sh {}\"\n\
                 [[allow]]\nfrom = [\"group:eng\"]\ncaps = [\"exec\"]\n",
                script.display()
            ),
        );
        let auth = spawn(Setup {
            config,
            cert: Some(&|k| net.sign_named(k, name, tags, 3_600)),
            ..Setup::default()
        })
        .await;
        let (_, _, config) = member("laptop", &[], String::new());
        let laptop_claims = || Member {
            name: "laptop".into(),
            tags: vec!["laptop".into()],
            groups: vec!["eng".into()],
            ..Member::default()
        };
        let laptop = spawn(Setup {
            config,
            cert: Some(&|k| net.sign_member(k, laptop_claims(), 3_600)),
            ..Setup::default()
        })
        .await;
        for (a, b) in [(&home, &auth), (&home, &laptop), (&auth, &laptop)] {
            introduce(a, b);
            introduce(b, a);
        }
        let mesh = Self {
            net,
            home,
            auth,
            laptop,
            _verifier: verifier,
        };
        mesh.add_auth(&["*"]).await;
        mesh
    }

    /// Names the auth service, allowed to sign `names`, and waits until it has the policy.
    async fn add_auth(&self, names: &[&str]) {
        let limits = IssuerLimits {
            max_ttl: 3_600,
            names: names.iter().map(|n| n.to_string()).collect(),
            tags: vec!["laptop".into()],
            groups: vec!["eng".into()],
            users: true,
            nets: Vec::new(),
        };
        let policy = admin(&self.home)
            .await
            .add_auth(&self.auth.id(), vec!["test".into()], limits, 86_400)
            .await
            .unwrap();
        for _ in 0..50 {
            if self.auth.request(&Request::Policy).await.unwrap()
                == Response::Policy(Some(policy.clone()))
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("the auth service never got the policy");
    }

    /// Signs the laptop in with `proof`, answering `code`. Returns what was shown and the
    /// certificate.
    async fn sign_in(
        &self,
        kind: &str,
        proof: &str,
        code: &str,
    ) -> anyhow::Result<(Vec<String>, Chain)> {
        self.sign_in_from(&self.laptop, None, kind, proof, code)
            .await
    }

    /// Signs `node` in, saying it runs on `host`.
    async fn sign_in_from(
        &self,
        node: &Node,
        host: Option<&str>,
        kind: &str,
        proof: &str,
        code: &str,
    ) -> anyhow::Result<(Vec<String>, Chain)> {
        let request = Request::OpenStream {
            peer: self.auth.id(),
            alpn: exchange::ALPN.to_vec(),
        };
        let (response, mut stream) = ipc::call(&node.socket, &request).await?;
        anyhow::ensure!(response == Response::StreamOpened, "{response:?}");
        let hello = Hello {
            network: self.net.id,
            kind: kind.into(),
            proof: proof.into(),
            host: host.map(str::to_owned),
        };
        let mut shown = Vec::new();
        let chain = exchange::sign_in(
            &mut stream,
            &hello,
            |text| shown.push(text.to_string()),
            |question, secret| {
                assert_eq!((question, secret), ("code", true));
                Ok(code.to_string())
            },
        )
        .await?;
        Ok((shown, chain))
    }
}

#[tokio::test]
async fn a_machine_signs_in_and_keeps_its_name_and_tags() {
    let m = Mesh::start().await;
    let (shown, chain) = m.sign_in("test", "letmein", "42").await.unwrap();
    assert_eq!(shown, ["checking a test proof"]);
    chain
        .verify(
            &m.net.id,
            &m.laptop.key.public(),
            starmole_core::cert::now(),
            &starmole_core::cert::Revocations::new(m.net.id),
        )
        .unwrap();
    assert_eq!(chain.member.body.issuer, m.auth.key.public());
    let Claims::Member(member) = &chain.member.body.claims else {
        panic!("not a member cert");
    };
    assert_eq!(member.name, "laptop");
    assert_eq!(member.tags, ["laptop"]);
    assert_eq!(member.user.as_deref(), Some("alice"));
    assert_eq!(
        member.groups,
        ["eng"],
        "admin is beyond the auth service's limits"
    );
    let body = &chain.member.body;
    assert_eq!(body.not_after - body.not_before, 600);
}

/// The laptop's tags, user and the end of its certificate as `node` knows them.
async fn laptop_at(m: &Mesh, node: &Node) -> (Vec<String>, Option<u64>) {
    let Response::Status(status) = node.request(&Request::Status).await.unwrap() else {
        panic!("no status")
    };
    let laptop = status
        .peers
        .into_iter()
        .find(|p| p.node == m.laptop.key.public())
        .unwrap();
    (laptop.tags, laptop.expires)
}

#[tokio::test]
async fn a_signed_in_machine_is_retagged_where_it_signed_in() {
    let m = Mesh::start().await;
    let (_, chain) = m.sign_in("test", "letmein", "42").await.unwrap();
    m.laptop
        .request(&Request::Install {
            text: chain.to_text(),
        })
        .await
        .unwrap();
    let ends = Some(chain.member.body.not_after);
    for _ in 0..100 {
        if laptop_at(&m, &m.home).await.1 == ends {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(laptop_at(&m, &m.home).await.1, ends, "home never heard");
    let retag = |tags: &[&str]| Request::Retag {
        node: "laptop".into(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
    };

    // Home can sign what it likes, but nobody would go by it.
    let err = m.home.request(&retag(&[])).await.unwrap_err().to_string();
    assert!(err.contains("auth") && err.contains("there"), "{err}");
    assert_eq!(laptop_at(&m, &m.home).await.0, ["laptop"]);

    let err = m.auth.request(&retag(&["admin"])).await.unwrap_err();
    assert!(format!("{err:#}").contains("admin"), "{err:#}");
    // Twice in the same second as the sign-in, more or less: the last one counts.
    m.auth.request(&retag(&["laptop"])).await.unwrap();
    m.auth.request(&retag(&[])).await.unwrap();
    let gone = (Vec::new(), ends);
    for _ in 0..100 {
        if laptop_at(&m, &m.home).await == gone {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(laptop_at(&m, &m.home).await, gone);
    assert_eq!(laptop_at(&m, &m.auth).await, gone);

    let (_, again) = m.sign_in("test", "letmein", "42").await.unwrap();
    let Claims::Member(member) = &again.member.body.claims else {
        panic!("not a member cert");
    };
    assert!(member.tags.is_empty(), "signing in brought it back");
    assert_eq!(member.user.as_deref(), Some("alice"));
}

#[tokio::test]
async fn the_verifier_decides_who_gets_in() {
    let m = Mesh::start().await;
    let err = m
        .sign_in("test", "letmein", "41")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("refused: wrong code"), "{err}");
    let err = m
        .sign_in("test", "nope", "42")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("refused: bad proof"), "{err}");
    let err = m
        .sign_in("oidc", "letmein", "42")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("doesn't take oidc proofs"), "{err}");
}

#[tokio::test]
async fn strangers_who_never_answer_cant_keep_others_from_signing_in() {
    let m = Mesh::start().await;
    let auth = loopback_addr(m.auth.daemon.endpoint());
    let mut waiting = Vec::new();
    // As many as the auth service takes at once, each asked for a code it never gives.
    for _ in 0..16 {
        let endpoint = bind().await;
        let conn = endpoint
            .connect(auth.clone(), exchange::ALPN)
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let hello = Hello::new(m.net.id, "test".into(), "letmein".into());
        write_frame(&mut send, &hello).await.unwrap();
        loop {
            match read_frame(&mut recv).await.unwrap().unwrap() {
                Step::Ask { .. } => break,
                Step::Show(_) => {}
                other => panic!("{other:?}"),
            }
        }
        waiting.push((endpoint, conn, send, recv));
    }

    // One that can't succeed takes nobody's place.
    let err = m.sign_in("oidc", "letmein", "42").await.unwrap_err();
    assert!(err.to_string().contains("doesn't take oidc"), "{err}");
    let (.., first) = &mut waiting[0];
    let wait = std::time::Duration::from_millis(300);
    let told = tokio::time::timeout(wait, read_frame::<_, Step>(first)).await;
    assert!(told.is_err(), "the oldest is still waiting for an answer");

    m.sign_in("test", "letmein", "42").await.unwrap();

    let (.., first) = &mut waiting[0];
    match read_frame(first).await.unwrap().unwrap() {
        Step::Refused(why) => assert!(why.contains("too many sign-ins"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_auth_service_only_signs_the_names_it_may() {
    let m = Mesh::start().await;
    m.add_auth(&["build-*"]).await;
    let err = m
        .sign_in("test", "letmein", "42")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("may not sign certificates named laptop"),
        "{err}"
    );
}

#[tokio::test]
async fn the_verifier_may_name_the_machine_within_the_limits() {
    let m = Mesh::start().await;
    m.add_auth(&["node-*"]).await;
    let (_, chain) = m.sign_in("test", "letmein as=node-17", "42").await.unwrap();
    assert_eq!(chain.name(), "node-17");
    let Claims::Member(member) = &chain.member.body.claims else {
        panic!("not a member cert");
    };
    assert_eq!(member.tags, ["laptop"], "the tags it had are kept");

    let err = m
        .sign_in("test", "letmein as=laptop-2", "42")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("may not sign certificates named laptop-2"),
        "{err}"
    );
    m.add_auth(&["*"]).await;
    let id = m.home.id();
    let err = m
        .sign_in("test", &format!("letmein as={id}"), "42")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("looks like a node id"), "{err}");
}

/// The laptop's certificate as saved.
fn saved_cert(node: &Node) -> Chain {
    Chain::from_text(&std::fs::read_to_string(node.path().join("cert")).unwrap()).unwrap()
}

#[tokio::test]
async fn a_machine_set_to_renew_signs_in_again_by_itself() {
    let m = Mesh::start().await;
    let config = std::fs::read_to_string(m.laptop.path().join("config.toml")).unwrap();
    let config =
        format!("{config}[credential]\nhelper = \"echo letmein unattended\"\nrenew = true\n");
    let (_, chain) = m.sign_in("test", "letmein unattended", "").await.unwrap();
    std::fs::write(m.laptop.path().join("cert"), chain.to_text()).unwrap();
    reload(&m.laptop, &config).await;

    let first = chain.member.body.not_before;
    let mut renewed = None;
    for _ in 0..100 {
        let saved = saved_cert(&m.laptop);
        if saved.member.body.not_before > first {
            renewed = Some(saved);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let renewed = renewed.expect("the laptop never signed in again");
    assert_eq!(renewed.member.body.issuer, m.auth.key.public());
    assert_eq!(renewed.name(), "laptop");
}

#[tokio::test]
async fn a_machine_with_no_certificate_signs_in_at_the_service_in_its_config() {
    let m = Mesh::start().await;
    let port = m.auth.daemon.endpoint().bound_sockets()[0].port();
    // No invite, no issuer and no address lookup: only what an image could have baked in.
    let fresh = common::start(
        &m.net,
        None,
        &format!(
            "[credential]\nhelper = \"echo letmein unattended\"\nrenew = true\n\
             [credential.service]\nnode = \"{}\"\nkinds = [\"test\"]\naddrs = [\"127.0.0.1:{port}\"]\n",
            m.auth.id()
        ),
    )
    .await;
    for _ in 0..100 {
        let policy = fresh.request(&Request::Policy).await.unwrap();
        if fresh.path().join("cert").exists() && matches!(policy, Response::Policy(Some(_))) {
            let signer = saved_cert(&fresh).member.body.issuer;
            assert_eq!(signer, m.auth.key.public());
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!(
        "never got both a certificate and the policy (certificate: {})",
        fresh.path().join("cert").exists()
    );
}

/// A machine with no certificate, told to sign in at something that isn't starmole's auth
/// service and answers each sign-in with what `sign` makes for the machine's key. Returns the
/// machine and how many sign-ins there were.
async fn signs_in_at(
    net: &Net,
    sign: impl Fn(EndpointId) -> Chain + Send + 'static,
) -> (Node, Arc<AtomicUsize>) {
    let endpoint = bind().await;
    endpoint.set_alpns(vec![exchange::ALPN.to_vec()]);
    let config = format!(
        "[credential]\nhelper = \"echo proof\"\nrenew = true\n\
         [credential.service]\nnode = \"{}\"\nkinds = [\"test\"]\naddrs = [\"127.0.0.1:{}\"]\n",
        endpoint.id(),
        endpoint.bound_sockets()[0].port()
    );
    let sign_ins = Arc::new(AtomicUsize::new(0));
    let count = sign_ins.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let conn = incoming.await.unwrap();
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let _: Hello = read_frame(&mut recv).await.unwrap().unwrap();
                count.fetch_add(1, Ordering::Relaxed);
                let done = Step::Done(Box::new(sign(conn.remote_id())));
                write_frame(&mut send, &done).await.unwrap();
                send.finish().unwrap();
            }
        }
    });
    let node = common::start(net, None, &config).await;
    for _ in 0..100 {
        if sign_ins.load(Ordering::Relaxed) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    // Long enough to save what it got, and to try again if it's going to right away.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    (node, sign_ins)
}

/// A certificate for `node`, issued at `from` by the network key `key`.
fn issued(key: &SecretKey, node: EndpointId, from: u64) -> Chain {
    let member = Claims::Member(Member {
        name: "fresh".into(),
        ..Member::default()
    });
    let network = NetworkId::new(key.public());
    let body = CertBody::new(network, key.public(), node, from, 3_600, member);
    Chain {
        member: Cert::sign(body, key).unwrap(),
        issuer: None,
    }
}

#[tokio::test]
async fn a_certificate_from_outside_the_network_is_refused_and_not_asked_for_again_at_once() {
    let net = Net::new();
    let other = SecretKey::generate();
    let (node, sign_ins) = signs_in_at(&net, move |id| issued(&other, id, cert::now())).await;
    assert!(!node.path().join("cert").exists());
    assert_eq!(sign_ins.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_certificate_is_kept_when_the_machines_clock_is_behind() {
    let net = Net::new();
    let key = net.key.clone();
    let (node, sign_ins) = signs_in_at(&net, move |id| issued(&key, id, cert::now() + 3_600)).await;
    assert_eq!(saved_cert(&node).name(), "fresh");
    assert_eq!(sign_ins.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn without_renew_a_signed_in_machine_waits_for_a_person() {
    let m = Mesh::start().await;
    let config = std::fs::read_to_string(m.laptop.path().join("config.toml")).unwrap();
    let config = format!("{config}[credential]\nhelper = \"echo letmein unattended\"\n");
    let (_, chain) = m.sign_in("test", "letmein unattended", "").await.unwrap();
    std::fs::write(m.laptop.path().join("cert"), chain.to_text()).unwrap();
    reload(&m.laptop, &config).await;
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    assert_eq!(
        saved_cert(&m.laptop).member.body.not_before,
        chain.member.body.not_before
    );
}

#[tokio::test]
async fn a_removed_auth_service_stops_signing() {
    let m = Mesh::start().await;
    let policy = admin(&m.home)
        .await
        .remove_auth(&m.auth.id())
        .await
        .unwrap();
    for _ in 0..50 {
        if m.auth.request(&Request::Policy).await.unwrap() == Response::Policy(Some(policy.clone()))
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let err = m
        .sign_in("test", "letmein", "42")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("isn't an auth service"), "{err}");
}

#[tokio::test]
async fn once_sign_in_is_required_only_a_signed_in_machine_gets_its_groups() {
    let m = Mesh::start().await;
    // The laptop's certificate from home says group eng, which the auth node lets exec.
    eventually_exec(&m.laptop, &m.auth.id()).await;

    let policy = admin(&m.home)
        .await
        .require_sign_in(Some(starmole_core::cert::now()))
        .await
        .unwrap();
    let mut refused = false;
    for _ in 0..50 {
        refused = m.auth.request(&Request::Policy).await.unwrap()
            == Response::Policy(Some(policy.clone()))
            && exec_on(&m.laptop, &m.auth.id()).await.is_err();
        if refused {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        refused,
        "home's certificate should no longer count for group eng"
    );
    let Response::Status(status) = m.laptop.request(&Request::Status).await.unwrap() else {
        panic!("no status");
    };
    assert!(
        status.sign_in_due.is_some(),
        "the laptop is told to sign in"
    );

    let (_, chain) = m.sign_in("test", "letmein", "42").await.unwrap();
    std::fs::write(m.laptop.path().join("cert"), chain.to_text()).unwrap();
    let config = std::fs::read_to_string(m.laptop.path().join("config.toml")).unwrap();
    reload(&m.laptop, &config).await;
    eventually_exec(&m.laptop, &m.auth.id()).await;
    let Response::Status(status) = m.laptop.request(&Request::Status).await.unwrap() else {
        panic!("no status");
    };
    assert_eq!(status.sign_in_due, None);
}

impl Mesh {
    /// A machine in the network with no certificate yet, that knows the auth service.
    async fn fresh(&self) -> Node {
        let node = spawn(Setup {
            config: format!(
                "[network]\nid = \"{}\"\nissuer = \"{}\"\n",
                self.net.id,
                self.home.id()
            ),
            ..Setup::default()
        })
        .await;
        introduce(&node, &self.auth);
        introduce(&self.auth, &node);
        node
    }
}

#[tokio::test]
async fn a_machine_without_a_name_is_named_by_its_host_and_who_signed_in() {
    let m = Mesh::start().await;
    let vega = m.fresh().await;
    let (_, chain) = m
        .sign_in_from(&vega, Some("Vega"), "test", "letmein", "42")
        .await
        .unwrap();
    assert_eq!(chain.name(), "vega.alice");

    // Signing in again, with the name now its own, keeps it.
    std::fs::write(vega.path().join("cert"), chain.to_text()).unwrap();
    vega.request(&Request::Reload).await.unwrap();
    let (_, again) = m
        .sign_in_from(&vega, Some("other"), "test", "letmein", "42")
        .await
        .unwrap();
    assert_eq!(again.name(), "vega.alice");
}

#[tokio::test]
async fn a_machine_that_sends_no_host_is_named_by_its_id() {
    let m = Mesh::start().await;
    let phone = m.fresh().await;
    let (_, chain) = m
        .sign_in_from(&phone, None, "test", "letmein", "42")
        .await
        .unwrap();
    assert_eq!(chain.name(), phone.key.public().fmt_short().to_string());
}

#[tokio::test]
async fn a_host_name_the_auth_service_may_not_sign_falls_back_to_the_id() {
    let m = Mesh::start().await;
    m.add_auth(&["node-*"]).await;
    let vega = m.fresh().await;
    let result = m
        .sign_in_from(&vega, Some("vega"), "test", "letmein", "42")
        .await;
    // The id isn't a node-* name either, so it's refused, but for the id and not vega.alice.
    let error = result.unwrap_err().to_string();
    assert!(!error.contains("vega.alice"), "{error}");
}

#[tokio::test]
async fn a_machine_keeps_a_name_it_has_over_its_host() {
    let m = Mesh::start().await;
    let (_, chain) = m
        .sign_in_from(&m.laptop, Some("vega"), "test", "letmein", "42")
        .await
        .unwrap();
    assert_eq!(chain.name(), "laptop");
}
