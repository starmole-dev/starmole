//! The verifier as an auth service runs it: proof on stdin, one JSON line back.

use std::io::Write;
use std::process::{Command, Stdio};

use ssh_key::PrivateKey;
use ssh_key::certificate::Builder;
use ssh_key::private::Ed25519Keypair;
use ssh_key::public::{Ed25519PublicKey, KeyData};
use starmole_core::{EndpointId, SecretKey, cert};

/// A user certificate from `ca` for `node` with `principals`, valid for the next hour.
fn certificate(ca: &PrivateKey, node: &EndpointId, principals: &[&str]) -> String {
    let now = cert::now();
    let public = KeyData::Ed25519(Ed25519PublicKey(*node.as_bytes()));
    let mut builder = Builder::new([7u8; 16], public, now - 60, now + 3_600).unwrap();
    builder.key_id("alice@example.com").unwrap();
    for principal in principals {
        builder.valid_principal(*principal).unwrap();
    }
    if principals.is_empty() {
        builder.all_principals_valid().unwrap();
    }
    builder.sign(ca).unwrap().to_openssh().unwrap()
}

/// Runs the verifier trusting `ca` for a sign-in by `peer` with `proof`.
fn verify(ca: &PrivateKey, peer: &EndpointId, proof: &str) -> serde_json::Value {
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pub");
    std::fs::write(&ca_file, ca.public_key().to_openssh().unwrap()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_starmole-verify-ssh"))
        .arg("--ca")
        .arg(&ca_file)
        .env("STARMOLE_PEER", peer.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let line = serde_json::json!({ "proof": proof });
    writeln!(child.stdin.take().unwrap(), "{line}").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn ca(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

#[test]
fn principals_become_groups_and_the_first_is_the_user() {
    let (ca, node) = (ca(1), SecretKey::generate().public());
    let answer = verify(&ca, &node, &certificate(&ca, &node, &["alice", "eng"]));
    let claims = &answer["claims"];
    assert_eq!(claims["user"], "alice");
    assert_eq!(claims["groups"], serde_json::json!(["alice", "eng"]));
    let ttl = claims["ttl"].as_u64().unwrap();
    assert!(
        (3_500..=3_600).contains(&ttl),
        "no longer than the SSH certificate: {ttl}"
    );
}

#[test]
fn refuses_what_doesnt_check_out() {
    let (ca, other, node) = (ca(1), ca(2), SecretKey::generate().public());
    let someone_else = SecretKey::generate().public();
    for (proof, why) in [
        (certificate(&other, &node, &["alice"]), "trusted CA"),
        (certificate(&ca, &someone_else, &["alice"]), "another node"),
        (certificate(&ca, &node, &[]), "no principals"),
        ("hello".to_string(), "isn't an SSH certificate"),
    ] {
        let answer = verify(&ca, &node, &proof);
        let refusal = answer["refuse"]
            .as_str()
            .unwrap_or_else(|| panic!("{why}: {answer}"));
        assert!(!refusal.is_empty(), "{why}");
    }
}
