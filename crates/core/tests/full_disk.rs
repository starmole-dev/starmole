//! What starmole writes when the disk is full. RLIMIT_FSIZE stands in for one, and counts for
//! the whole process, so this is the only test here.

use starmole_core::SecretKey;
use starmole_core::cert::{self, Cert, CertBody, Chain, Claims, Member, Revocations};
use starmole_core::config::ConfigDir;
use starmole_core::network::NetworkId;
use starmole_core::{install, keyfile};

/// Files can't grow past `bytes` until the guard is dropped.
struct FullDisk(libc::rlimit);

impl FullDisk {
    fn at(bytes: u64) -> Self {
        // SAFETY: rlimit is plain data, and the pointers are valid for the calls. A write past
        // the limit fails with EFBIG once the signal for it is ignored.
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let mut before: libc::rlimit = std::mem::zeroed();
            assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut before), 0);
            let limit = libc::rlimit {
                rlim_cur: bytes,
                ..before
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
            Self(before)
        }
    }
}

impl Drop for FullDisk {
    fn drop(&mut self) {
        // SAFETY: as above.
        unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &self.0) };
    }
}

fn chain(net: &SecretKey, node: &SecretKey, name: &str) -> Chain {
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
    Chain {
        member: Cert::sign(body, net).unwrap(),
        issuer: None,
    }
}

#[test]
fn a_full_disk_leaves_every_file_as_it_was() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = ConfigDir::new(tmp.path());
    let (net, me) = (SecretKey::generate(), SecretKey::generate());
    let network = NetworkId::new(net.public());

    let config = format!("[network]\nid = \"{network}\"\n# {}\n", "x".repeat(2_000));
    std::fs::write(dir.config_file(), &config).unwrap();
    let old = chain(&net, &me, "vega");
    dir.save_cert(&old).unwrap();

    for room in [0, 100] {
        let full = FullDisk::at(room);
        let edited = dir.join_network(network, SecretKey::generate().public());
        let renewed = dir.save_cert(&chain(&net, &me, "vega"));
        let text = chain(&net, &me, "vega").to_text();
        let installed = install::install(&dir, &text, &me.public(), Some(network));
        let key = keyfile::write_new(&dir.identity_key(), &me);
        drop(full);

        assert!(edited.is_err() && renewed.is_err() && installed.is_err());
        assert_eq!(std::fs::read_to_string(dir.config_file()).unwrap(), config);
        let kept = std::fs::read_to_string(dir.cert_file()).unwrap();
        let kept = Chain::from_text(&kept).expect("the certificate is cut short");
        kept.verify(
            &network,
            &me.public(),
            cert::now(),
            &Revocations::new(network),
        )
        .unwrap();
        // 65 bytes fit in the 100.
        if key.is_err() {
            assert!(!dir.identity_key().exists(), "half a key blocks the next");
        }
    }
    // Nothing half-written is left behind either.
    let left: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.contains("tmp"))
        .collect();
    assert_eq!(left, Vec::<String>::new());
}
