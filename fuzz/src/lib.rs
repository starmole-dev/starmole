//! What the fuzz targets share: an allocator that keeps count, to find messages that take far
//! more memory than they're long, and SSH certificates as an auth service sees them.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ssh_key::PrivateKey;
use ssh_key::certificate::{Builder, CertType};
use ssh_key::private::Ed25519Keypair;
use ssh_key::public::{Ed25519PublicKey, KeyData};
use starmole_core::SecretKey;
use starmole_verify_ssh::{SshCa, SshCert};

/// When SSH certificates are checked.
const VERIFIED_AT: u64 = 1_800_000_000;

static CA: LazyLock<SshCa> = LazyLock::new(|| {
    let line = ca_key().public_key().to_openssh().unwrap();
    line.parse().unwrap()
});

struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: Counting = Counting;

// SAFETY: passes everything on to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = NOW.fetch_add(layout.size(), Relaxed) + layout.size();
        MOST.fetch_max(now, Relaxed);
        // SAFETY: as the caller promised.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), Relaxed);
        // SAFETY: as the caller promised.
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Runs `f` and panics if it held more than `times` the size of `data` at once, on top of
/// the few megabytes a list may set aside before what's in it turns out to be missing.
pub fn within(data: &[u8], times: usize, f: impl FnOnce(&[u8])) {
    let before = NOW.load(Relaxed);
    MOST.store(before, Relaxed);
    f(data);
    let used = MOST.load(Relaxed).saturating_sub(before);
    let limit = data.len() * times + 4 * 1024 * 1024;
    assert!(used <= limit, "{} bytes took {used}", data.len());
}

/// An SSH certificate for an ed25519 key with whatever `data` says after the type, shown as proof
/// at an auth service that trusts the CA of [`ssh_seed`].
pub fn ssh_cert(data: &[u8]) {
    let kind = "ssh-ed25519-cert-v01@openssh.com";
    let mut wire = 32u32.to_be_bytes().to_vec();
    wire.extend_from_slice(kind.as_bytes());
    wire.extend_from_slice(data);
    let Ok(cert) = SshCert::from_openssh(&format!("{kind} {}", STANDARD.encode(&wire))) else {
        return;
    };
    let again = SshCert::from_openssh(&cert.to_openssh()).expect("reads what it wrote");
    assert_eq!(cert, again);
    if let Some(subject) = cert.subject() {
        let _ = cert.verify(&subject, VERIFIED_AT, std::slice::from_ref(&*CA));
    }
}

/// A certificate [`ssh_cert`] accepts, to start from.
pub fn ssh_seed() -> Vec<u8> {
    let node = SecretKey::from_bytes(&[3; 32]).public();
    let key = KeyData::Ed25519(Ed25519PublicKey(*node.as_bytes()));
    let mut cert = Builder::new(vec![5; 16], key, VERIFIED_AT - 10, VERIFIED_AT + 10).unwrap();
    cert.cert_type(CertType::User).unwrap();
    cert.key_id("b").unwrap();
    cert.valid_principal("alice").unwrap();
    cert.extension("permit-pty", "").unwrap();
    cert.sign(&ca_key()).unwrap().to_bytes().unwrap()[36..].to_vec()
}

fn ca_key() -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[4; 32]))
}
