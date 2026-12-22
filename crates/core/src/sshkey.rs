//! What starmole knows of SSH: a node's key is an ed25519 key, so it can be written as an SSH
//! public key for an SSH certificate authority to sign. The certificate is then proof at an auth
//! service, whose verifier reads it.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::EndpointId;

/// `key` as an OpenSSH public key line, for an SSH CA to sign.
pub fn openssh_public_key(key: &EndpointId, comment: &str) -> String {
    const KIND: &str = "ssh-ed25519";
    let mut wire = Vec::with_capacity(51);
    for field in [KIND.as_bytes(), key.as_bytes()] {
        wire.extend_from_slice(&(field.len() as u32).to_be_bytes());
        wire.extend_from_slice(field);
    }
    format!("{KIND} {} {comment}", STANDARD.encode(wire))
}

/// Whether `text` looks like an OpenSSH certificate line rather than a starmole one.
pub(crate) fn is_certificate(text: &str) -> bool {
    let kind = text.split_whitespace().next();
    kind.is_some_and(|kind| kind.ends_with("-cert-v01@openssh.com"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nodes_key_reads_as_an_ssh_public_key() {
        // As ssh-keygen wrote it.
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAKLc89OnBy8HO4VJE7/mvno4Q6CL/mW/x72I8VWczsH laptop";
        let node = "028b73cf4e9c1cbc1cee15244eff9af9e8e10e822ff996ff1ef623c556733b07";
        assert_eq!(openssh_public_key(&node.parse().unwrap(), "laptop"), line);
    }

    #[test]
    fn tells_certificates_from_other_text() {
        assert!(is_certificate(
            "ssh-ed25519-cert-v01@openssh.com AAAA alice\n"
        ));
        for other in ["ssh-ed25519 AAAA", "starmolecert1:00", ""] {
            assert!(!is_certificate(other), "{other}");
        }
    }
}
