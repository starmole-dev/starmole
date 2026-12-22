//! Identity, network IDs, overlay addressing, policy and endpoint setup.

pub mod addr;
pub mod audit;
pub mod cert;
pub mod config;
pub mod congestion;
pub mod echo;
pub mod endpoint;
pub mod enroll;
pub mod exchange;
pub mod forward;
pub mod framing;
#[cfg(fuzzing)]
pub mod fuzzing;
pub mod guard;
pub mod hex;
pub mod identity;
pub mod install;
pub mod keyfile;
pub mod limits;
pub mod membership;
pub mod naming;
pub mod network;
pub mod network_policy;
pub mod policy;
pub mod portmap;
pub mod public_addrs;
pub mod reach;
pub mod sshcert;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;

pub use iroh::{EndpointId, SecretKey};

/// The user id this process runs as.
pub fn euid() -> u32 {
    // SAFETY: geteuid can't fail.
    unsafe { libc::geteuid() }
}

/// Whether this process runs as root, as a system daemon does.
pub fn is_root() -> bool {
    euid() == 0
}
