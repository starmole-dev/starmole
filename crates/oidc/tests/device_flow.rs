//! Runs starmole-oidc the way an auth service does, against a fake identity provider on
//! this machine.

use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;

/// What the fake provider's token endpoint does once the person has had time to sign in.
#[derive(Clone, Copy)]
enum Ending {
    SignedIn,
    TurnedDown,
}

/// A provider at `http://127.0.0.1:port` that says `authorization_pending` once, then
/// ends as told. Returns its issuer URL.
async fn provider(ending: Ending, issuer_says: Option<&'static str>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let polls = Arc::new(AtomicUsize::new(0));
    let me = issuer.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let issuer = me.clone();
            let polls = polls.clone();
            tokio::spawn(async move {
                let mut request = vec![0; 8192];
                let n = socket.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..n]);
                let path = request.split(' ').nth(1).unwrap_or_default();
                let (status, body) = match path {
                    "/.well-known/openid-configuration" => (
                        "200 OK",
                        json!({
                            "issuer": issuer_says.map_or(issuer.clone(), str::to_owned),
                            "device_authorization_endpoint": format!("{issuer}/device"),
                            "token_endpoint": format!("{issuer}/token"),
                        }),
                    ),
                    "/device" => {
                        assert!(request.contains("client_id=starmole"));
                        (
                            "200 OK",
                            json!({
                                "device_code": "dev-123",
                                "user_code": "WDJB-MJHT",
                                "verification_uri": format!("{issuer}/activate"),
                                "expires_in": 60,
                                "interval": 0,
                            }),
                        )
                    }
                    "/token" if polls.fetch_add(1, Ordering::SeqCst) == 0 => (
                        "400 Bad Request",
                        json!({ "error": "authorization_pending" }),
                    ),
                    "/token" => {
                        assert!(request.contains("device_code=dev-123"));
                        match ending {
                            Ending::SignedIn => {
                                ("200 OK", json!({ "id_token": id_token(&issuer) }))
                            }
                            Ending::TurnedDown => {
                                ("400 Bad Request", json!({ "error": "access_denied" }))
                            }
                        }
                    }
                    _ => ("404 Not Found", json!({})),
                };
                let body = body.to_string();
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            });
        }
    });
    issuer
}

fn id_token(issuer: &str) -> String {
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let claims = json!({
        "iss": issuer,
        "aud": "starmole",
        "exp": exp,
        "preferred_username": "alice",
        "groups": ["eng"],
    });
    format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims.to_string()))
}

/// What the verifier printed, one JSON value per line, and whether it exited cleanly.
async fn verify(issuer: &str, extra: &[&str]) -> (Vec<Value>, bool) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_starmole-oidc"))
        .args(["--issuer", issuer, "--client-id", "starmole"])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"{\"proof\": \"\"}\n").await.unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut said = Vec::new();
    while let Some(line) = lines.next_line().await.unwrap() {
        said.push(serde_json::from_str(&line).unwrap());
    }
    (said, child.wait().await.unwrap().success())
}

#[tokio::test]
async fn signs_in_after_waiting() {
    let issuer = provider(Ending::SignedIn, None).await;
    let (said, ok) = verify(&issuer, &[]).await;
    assert!(ok);
    assert_eq!(
        said,
        [
            json!({ "show": format!("Sign in at {issuer}/activate with the code WDJB-MJHT") }),
            json!({ "claims": { "user": "alice", "groups": ["eng"] } }),
        ]
    );
}

#[tokio::test]
async fn refuses_when_turned_down() {
    let issuer = provider(Ending::TurnedDown, None).await;
    let (said, ok) = verify(&issuer, &[]).await;
    assert!(ok);
    assert_eq!(said[1], json!({ "refuse": "the sign-in was turned down" }));
}

#[tokio::test]
async fn refuses_people_outside_the_required_groups() {
    let issuer = provider(Ending::SignedIn, None).await;
    let (said, _) = verify(&issuer, &["--require-group", "ops"]).await;
    assert_eq!(said[1], json!({ "refuse": "alice isn't in ops" }));
}

#[tokio::test]
async fn wont_trust_a_provider_that_names_another_issuer() {
    let issuer = provider(Ending::SignedIn, Some("https://evil.example.com")).await;
    let (said, ok) = verify(&issuer, &[]).await;
    assert!(!ok);
    assert!(said.is_empty(), "it shouldn't start a sign-in: {said:?}");
}
