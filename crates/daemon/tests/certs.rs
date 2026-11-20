//! Membership by certificate: daemons with no `[[peer]]` entries admit each other by
//! certificates signed with the network key, and grant caps by `[[allow]]` rules.

mod common;

use common::{Net, exec_on, introduce, start};
use tailormesh_core::testing::loopback_addr;
use tailormesh_daemon::ipc::{Request, Response};
use tailormesh_proto_shell::channels::ClientForwards;
use tailormesh_proto_shell::exec::{self, ExecRequest};

const SERVER_ALLOWS_LAPTOPS: &str = "[[allow]]\nfrom = [\"tag:laptop\"]\ncaps = [\"exec\"]\n";

#[tokio::test]
async fn certified_peer_with_matching_tag_gets_exec() {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let laptop = start(&net, Some(&|k| net.sign(k, &["laptop"])), "").await;
    introduce(&laptop, &server);
    assert_eq!(exec_on(&laptop, &server.id()).await.unwrap(), b"hi\n");
}

#[tokio::test]
async fn certified_peer_without_matching_tag_is_denied() {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let printer = start(&net, Some(&|k| net.sign(k, &["printer"])), "").await;
    introduce(&printer, &server);
    let err = exec_on(&printer, &server.id()).await.unwrap_err();
    assert!(format!("{err:#}").contains("denied"), "{err:#}");
}

#[tokio::test]
async fn peer_without_cert_is_rejected() {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let stranger = start(&net, None, "").await;
    introduce(&stranger, &server);
    assert!(exec_on(&stranger, &server.id()).await.is_err());
}

#[tokio::test]
async fn cert_from_another_network_is_rejected() {
    let (net, other) = (Net::new(), Net::new());
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    // Configured for `net` but holding a cert from `other`, so it is ignored at start.
    let intruder = start(&net, Some(&|k| other.sign(k, &["laptop"])), "").await;
    introduce(&intruder, &server);
    assert!(exec_on(&intruder, &server.id()).await.is_err());
}

#[tokio::test]
async fn guard_fetches_the_cert_of_a_peer_that_dialed_directly() {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let laptop = start(&net, Some(&|k| net.sign(k, &["laptop"])), "").await;
    // The server must reach the laptop to ask for its cert.
    introduce(&server, &laptop);

    // Straight from the laptop's endpoint, skipping the exchange its daemon does first.
    let server_addr = loopback_addr(server.daemon.endpoint());
    let conn = laptop
        .daemon
        .endpoint()
        .connect(server_addr, exec::ALPN)
        .await
        .unwrap();
    let (send, recv) = conn.open_bi().await.unwrap();
    let request = ExecRequest {
        command: vec!["echo hi".into()],
        env: vec![],
        forwards: vec![],
        user: None,
    };
    let mut out = Vec::new();
    exec::run(
        recv,
        send,
        &request,
        &ClientForwards::none(),
        &b""[..],
        &mut out,
        &mut Vec::new(),
    )
    .await
    .unwrap();
    assert_eq!(out, b"hi\n");
}

#[tokio::test]
async fn reload_installs_a_new_cert() {
    let net = Net::new();
    let server = start(
        &net,
        Some(&|k| net.sign(k, &["server"])),
        SERVER_ALLOWS_LAPTOPS,
    )
    .await;
    let laptop = start(&net, None, "").await;
    introduce(&laptop, &server);
    assert!(exec_on(&laptop, &server.id()).await.is_err());

    let chain = net.sign(&laptop.key, &["laptop"]);
    std::fs::write(laptop.path().join("cert"), chain.to_text()).unwrap();
    let response = laptop.request(&Request::Reload).await.unwrap();
    assert_eq!(response, Response::Reloaded);
    assert_eq!(exec_on(&laptop, &server.id()).await.unwrap(), b"hi\n");
}
