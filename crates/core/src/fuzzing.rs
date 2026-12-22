//! What `fuzz/` runs with made-up input: everything in this crate that reads what a peer sent.
//! Only built for fuzzing.

use std::hint::black_box;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, LazyLock};

use iroh::{EndpointId, SecretKey};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::cert::{Cert, CertBody, Chain, Claims, IssuerLimits, Member, Revocations};
use crate::config::Config;
use crate::enroll::{self, Invite};
use crate::exchange;
use crate::identity::{Credential, Source, Trust};
use crate::membership;
use crate::network::NetworkId;
use crate::policy::{Capability, CertCache, CertPolicy, Policy};
use crate::sshcert::SshCert;

/// When every check happens.
const NOW: u64 = 1_800_000_000;

struct World {
    network_key: SecretKey,
    issuer_key: SecretKey,
    network: NetworkId,
    /// May sign anything.
    issuer: Cert,
    config: Config,
}

static WORLD: LazyLock<World> = LazyLock::new(|| {
    let (network_key, issuer_key) = (
        SecretKey::from_bytes(&[1; 32]),
        SecretKey::from_bytes(&[2; 32]),
    );
    let network = NetworkId::new(network_key.public());
    let any = || vec!["*".to_owned()];
    let limits = IssuerLimits {
        max_ttl: u64::MAX,
        names: any(),
        tags: any(),
        groups: any(),
        users: true,
        nets: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
    };
    let body = CertBody::new(
        network,
        network_key.public(),
        issuer_key.public(),
        NOW - 1000,
        1_000_000,
        Claims::Issuer(limits),
    );
    let config = format!(
        "[network]\nid = \"{network}\"\n[[allow]]\nfrom = [\"tag:a\", \"name:b\", \"user:c\", \"group:d\"]\ncaps = [\"exec\"]\n"
    );
    World {
        issuer: Cert::sign(body, &network_key).unwrap(),
        network_key,
        issuer_key,
        network,
        config: Config::parse(&config).unwrap(),
    }
});

/// Reads `bytes` as a `T` the way a message is read, and writes what came out again.
pub fn message<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Option<T> {
    let message: T = postcard::from_bytes(bytes).ok()?;
    let sent = postcard::to_stdvec(&message).expect("a message that was read can be sent");
    let again: T = postcard::from_bytes(&sent).expect("and read again");
    assert_eq!(postcard::to_stdvec(&again).unwrap(), sent);
    Some(message)
}

/// Any message this crate reads, picked by the first byte.
pub fn messages(data: &[u8]) {
    let Some((kind, bytes)) = data.split_first() else {
        return;
    };
    match kind % 8 {
        0 => membership::fuzz_messages(bytes),
        1 => enroll::fuzz_messages(bytes),
        2 => drop(message::<exchange::Hello>(bytes)),
        3 => drop(message::<exchange::Step>(bytes)),
        4 => drop(message::<exchange::Answer>(bytes)),
        5 => drop(message::<crate::reach::Reach>(bytes)),
        6 => {
            if let Some(credential) = message::<Credential>(bytes) {
                take(&Arc::default(), credential);
            }
        }
        _ => {
            let text = String::from_utf8_lossy(bytes);
            let _ = black_box((Chain::from_text(&text), Cert::from_issuer_text(&text)));
            let _ = black_box((Invite::from_text(&text), SshCert::from_openssh(&text)));
        }
    }
}

/// An SSH certificate for an ed25519 key with whatever `data` says after the type.
pub fn ssh_cert(data: &[u8]) {
    let mut wire = Vec::with_capacity(data.len() + 36);
    wire.extend_from_slice(&32u32.to_be_bytes());
    wire.extend_from_slice(b"ssh-ed25519-cert-v01@openssh.com");
    wire.extend_from_slice(data);
    let text = format!("ssh-ed25519-cert-v01@openssh.com {}", base64(&wire));
    if let Ok(cert) = SshCert::from_openssh(&text) {
        let again = SshCert::from_openssh(&cert.to_openssh()).expect("reads what it wrote");
        assert_eq!(cert, again);
        take(&Arc::default(), Credential::Ssh(cert));
    }
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for three in bytes.chunks(3) {
        let n = three
            .iter()
            .chain([0, 0].iter())
            .take(3)
            .fold(0usize, |n, b| n << 8 | usize::from(*b));
        for i in 0..4 {
            let digit = DIGITS[n >> (18 - 6 * i) & 63];
            text.push(if i <= three.len() { digit.into() } else { '=' });
        }
    }
    text
}

/// A certificate from an issuer that puts whatever it likes in one, or in several for the same
/// machine: `data` holds [`CertBody`]s.
pub fn signed_certs(data: &[u8]) {
    let World {
        network,
        issuer_key,
        issuer,
        ..
    } = &*WORLD;
    let certs = Arc::default();
    let mut rest = data;
    for _ in 0..4 {
        let Ok((mut body, left)) = postcard::take_from_bytes::<CertBody>(rest) else {
            return;
        };
        rest = left;
        body.network = *network;
        body.issuer = issuer_key.public();
        body.version = issuer.body.version;
        let member = Cert::sign(body, issuer_key).unwrap();
        let issuer = Some(issuer.clone());
        take(&certs, Credential::Chain(Chain { member, issuer }));
    }
}

/// Does with `credential` what a machine that holds `certs` does when it's shown it.
fn take(certs: &Arc<CertCache>, credential: Credential) {
    let world = &*WORLD;
    let revocations = Revocations::new(world.network);
    let trust = Trust {
        network: &world.network,
        revocations: &revocations,
        ssh_cas: &[],
    };
    let peer = credential.subject().unwrap_or(world.network_key.public());
    let _ = black_box((credential.issued(), credential.size()));
    for source in [Source::Relayed, Source::Subject] {
        let _ = certs.insert(credential.clone(), source, &trust, &peer, NOW);
    }
    look(certs, &world.config, &peer);
    certs.revalidate(&trust, NOW + 1);
    if let Credential::Chain(chain) = &credential {
        black_box((enroll::renew_at(chain), chain.ends(), chain.name().len()));
        let _ = Chain::from_text(&chain.to_text()).expect("reads what it wrote");
    }
}

fn look(certs: &Arc<CertCache>, config: &Config, peer: &EndpointId) {
    let rules = CertPolicy::from_config(config, certs.clone());
    let nowhere = IpAddr::from(Ipv6Addr::LOCALHOST);
    black_box((
        rules.authorize(peer, &Capability::Exec),
        rules.authorize(peer, &Capability::Route(nowhere.into())),
        rules.users(peer, &Capability::Exec),
        certs.standing(peer, NOW),
        certs.next_end(NOW),
        certs.find_name("b", NOW),
        certs.members_and_own(NOW),
    ));
}

/// Something real to start from for each target that has a hard time finding its way there.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    use ssh_key::PrivateKey;
    use ssh_key::certificate::{Builder, CertType};
    use ssh_key::private::Ed25519Keypair;
    use ssh_key::public::{Ed25519PublicKey, KeyData};

    fn sent(kinds: &[u8], message: &impl Serialize) -> Vec<u8> {
        let mut data = kinds.to_vec();
        data.extend(postcard::to_stdvec(message).unwrap());
        data
    }

    let world = &*WORLD;
    let peer = SecretKey::from_bytes(&[3; 32]).public();
    let member = Member {
        name: "b".into(),
        tags: vec!["a".into(), "server".into()],
        user: Some("c".into()),
        groups: vec!["d".into()],
        ipv4: Some([10, 0, 0, 1].into()),
        routes: vec!["10.1.0.0/16".parse().unwrap(), "fd00::/8".parse().unwrap()],
    };
    let body = |claims| {
        let issuer = world.issuer_key.public();
        CertBody::new(world.network, issuer, peer, NOW - 10, 100_000, claims)
    };
    let member = body(Claims::Member(member));
    let chain = Chain {
        member: Cert::sign(member.clone(), &world.issuer_key).unwrap(),
        issuer: Some(world.issuer.clone()),
    };

    let ca = PrivateKey::from(Ed25519Keypair::from_seed(&[4; 32]));
    let key = KeyData::Ed25519(Ed25519PublicKey(*peer.as_bytes()));
    let mut ssh = Builder::new(vec![5; 16], key, NOW - 10, NOW + 10).unwrap();
    ssh.cert_type(CertType::User).unwrap();
    ssh.key_id("b").unwrap();
    ssh.valid_principal("alice").unwrap();
    ssh.extension("permit-pty", "").unwrap();
    let wire = ssh.sign(&ca).unwrap();
    let ssh = SshCert::from_openssh(&wire.to_openssh().unwrap()).unwrap();

    let mut text = vec![7];
    text.extend(chain.to_text().bytes());
    let mut seeds = membership::fuzz_seeds(world.network, &world.network_key, &chain)
        .into_iter()
        .map(|message| ("messages", [vec![0], message].concat()))
        .collect::<Vec<_>>();
    let both = [
        member.clone(),
        body(Claims::Issuer(IssuerLimits::default())),
    ];
    seeds.extend([
        ("messages", sent(&[6], &Credential::Chain(chain))),
        ("messages", sent(&[6], &Credential::Ssh(ssh.clone()))),
        ("messages", text),
        ("signed_certs", sent(&[], &member)),
        (
            "signed_certs",
            both.iter().flat_map(|body| sent(&[], body)).collect(),
        ),
        ("ssh_cert", wire.to_bytes().unwrap()[36..].to_vec()),
    ]);
    seeds
}
