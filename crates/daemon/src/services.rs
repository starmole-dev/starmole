//! `starmole/svc/1`: things a machine offers peers by name, from `[services]` in its
//! config. Each stream asks for one service by name, or for the list of those it may open.
//! A peer that may not open a service is told the same as for one that doesn't exist, so
//! it can't find out what's offered to others.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use serde::{Deserialize, Serialize};
use starmole_core::config::{Service, ServiceAddr};
use starmole_core::framing::{read_frame, read_frame_within, write_frame};
use starmole_core::identity::Identity;
use starmole_core::limits::STRANGER_FRAME;
use starmole_core::policy::{self, Capability, Policy};
use starmole_core::{audit, cert};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

use crate::SharedPolicy;

pub const ALPN: &[u8] = b"starmole/svc/1";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// `v` in the identity line a service gets with `identity = true`. Fields are added without
/// raising it; it goes up only for a change a program reading the line must not miss.
pub const IDENTITY_LINE_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Request {
    Open(String),
    List,
}

#[derive(Debug, Serialize, Deserialize)]
enum Reply {
    /// The stream is the service's from here on.
    Opened,
    /// No such service, or not for this peer.
    NotOffered,
    /// The service exists and the peer may open it, but it couldn't be reached.
    Unreachable(String),
    List(Vec<String>),
    /// The daemon's answer to its own local user, who may not open that service. Peers
    /// never send it.
    Refused(String),
}

/// The services in config, swapped on reload.
pub(crate) type Services = Arc<RwLock<BTreeMap<String, Service>>>;

#[derive(Debug, Clone)]
pub(crate) struct ServiceServer {
    pub(crate) services: Services,
    pub(crate) policy: Arc<SharedPolicy>,
}

impl ProtocolHandler for ServiceServer {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let peer = conn.remote_id();
        while let Ok((send, recv)) = conn.accept_bi().await {
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(e) = server.serve(peer, tokio::io::join(recv, send)).await {
                    tracing::debug!(peer = %peer.fmt_short(), "service stream ended: {e:#}");
                }
            });
        }
        Ok(())
    }
}

impl ServiceServer {
    /// Answers one request on `stream`, from `peer`: over QUIC, or this machine's own from
    /// its socket.
    pub(crate) async fn serve(
        &self,
        peer: EndpointId,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
    ) -> Result<()> {
        let request = read_request(&mut stream).await?;
        self.answer(peer, request, stream).await
    }

    /// Answers `request`, already read from `stream`.
    pub(crate) async fn answer(
        &self,
        peer: EndpointId,
        request: Request,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
    ) -> Result<()> {
        let name = match request {
            Request::List => {
                let names = self.offered(&peer);
                write_frame(&mut stream, &Reply::List(names)).await?;
                stream.shutdown().await?;
                return Ok(());
            }
            Request::Open(name) => name,
        };
        let Some(service) = self.offered_service(&peer, &name) else {
            tracing::warn!(target: audit::TARGET, event = "service.denied", %peer, service = ?name, "service denied");
            write_frame(&mut stream, &Reply::NotOffered).await?;
            stream.shutdown().await?;
            return Ok(());
        };
        let opened = match &service.connect {
            ServiceAddr::Tcp(addr) => match TcpStream::connect(addr).await {
                Ok(backend) => self.pipe(peer, &name, &service, &mut stream, backend).await,
                Err(e) => unreachable(&mut stream, e).await,
            },
            ServiceAddr::Unix(path) => match UnixStream::connect(path).await {
                Ok(backend) => self.pipe(peer, &name, &service, &mut stream, backend).await,
                Err(e) => unreachable(&mut stream, e).await,
            },
        };
        opened.with_context(|| format!("service {name}"))
    }

    /// Answers `Opened`, sends who's connecting if the service wants it, and copies both
    /// ways until either side is done.
    async fn pipe(
        &self,
        peer: EndpointId,
        name: &str,
        service: &Service,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        mut backend: impl AsyncRead + AsyncWrite + Unpin,
    ) -> Result<()> {
        write_frame(stream, &Reply::Opened).await?;
        tracing::info!(target: audit::TARGET, event = "service.open", %peer, service = %name, "service opened");
        if service.identity {
            backend.write_all(&self.identity_line(&peer)).await?;
        }
        let needs = Capability::Service(name.to_string());
        let (up, down) = tokio::select! {
            copied = tokio::io::copy_bidirectional(stream, &mut backend) => copied?,
            () = policy::refused(|| self.policy.authorize(&peer, &needs)) => {
                bail!("no longer allowed")
            }
        };
        tracing::info!(target: audit::TARGET, event = "service.close", %peer, service = %name, up, down, "service closed");
        Ok(())
    }

    /// The services `peer` may open, by name.
    fn offered(&self, peer: &EndpointId) -> Vec<String> {
        let services = self.services.read().expect("services lock poisoned");
        services
            .keys()
            .filter(|name| {
                self.policy
                    .authorize(peer, &Capability::Service((*name).clone()))
            })
            .cloned()
            .collect()
    }

    fn offered_service(&self, peer: &EndpointId, name: &str) -> Option<Service> {
        let services = self.services.read().expect("services lock poisoned");
        let service = services.get(name)?;
        let allowed = self
            .policy
            .authorize(peer, &Capability::Service(name.to_string()));
        allowed.then(|| service.clone())
    }

    /// Who `peer` is, as one line of JSON: its node id, and what its certificate says if it
    /// has one.
    fn identity_line(&self, peer: &EndpointId) -> Vec<u8> {
        #[derive(Serialize)]
        struct Line<'a> {
            v: u32,
            node: String,
            #[serde(flatten)]
            identity: Option<&'a Identity>,
            /// Always empty: nothing sets it any more, but version 1 has it.
            #[serde(skip_serializing_if = "Option::is_none")]
            principals: Option<[(); 0]>,
        }
        let identity = self.policy.cache.counted_identity(peer, cert::now());
        let mut line = serde_json::to_vec(&Line {
            v: IDENTITY_LINE_VERSION,
            node: peer.to_string(),
            principals: identity.as_ref().map(|_| []),
            identity: identity.as_ref(),
        })
        .expect("identities always serialize");
        line.push(b'\n');
        line
    }
}

async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> Result<Request> {
    tokio::time::timeout(REQUEST_TIMEOUT, read_frame_within(stream, STRANGER_FRAME))
        .await
        .context("timed out waiting for a service request")??
        .context("stream closed before a service request")
}

/// The request on `stream` from local user `user`, who may list a peer's services but only
/// open those in `allowed`. `None` when it was for another one and has been refused.
pub(crate) async fn allowed_request(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    user: &str,
    allowed: &[String],
) -> Result<Option<Request>> {
    let request = read_request(stream).await?;
    match &request {
        Request::Open(name) if !allowed.contains(name) => {
            tracing::warn!(user, service = ?name, "refused a service to a local user");
            let why = format!(
                "{user} may not open {name:?} here: add it to {user}'s services under \
                 [daemon.open] in config.toml"
            );
            write_frame(stream, &Reply::Refused(why)).await?;
            stream.shutdown().await?;
            Ok(None)
        }
        Request::Open(_) | Request::List => Ok(Some(request)),
    }
}

async fn unreachable(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    error: std::io::Error,
) -> Result<()> {
    write_frame(stream, &Reply::Unreachable(error.to_string())).await?;
    stream.shutdown().await?;
    Ok(())
}

/// `text`, which a peer chose, kept short and free of terminal escapes.
pub(crate) fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// Asks the peer on `stream` for service `name`. On success the stream is the service's.
pub async fn open<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, name: &str) -> Result<()> {
    write_frame(stream, &Request::Open(name.to_string())).await?;
    match read_frame(stream).await? {
        Some(Reply::Opened) => Ok(()),
        Some(Reply::NotOffered) => bail!("no service called {name} is offered to this machine"),
        Some(Reply::Unreachable(why)) => bail!("{name} isn't running there: {}", printable(&why)),
        Some(Reply::Refused(why)) => bail!("{}", printable(&why)),
        Some(Reply::List(_)) | None => bail!("the peer closed the stream without opening {name}"),
    }
}

/// The services the peer on `stream` offers this machine.
pub async fn list<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Result<Vec<String>> {
    write_frame(stream, &Request::List).await?;
    match read_frame(stream).await? {
        Some(Reply::List(names)) => Ok(names),
        _ => bail!("the peer didn't list its services"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What [`allowed_request`] lets through of `asked`, from a user who may open `grafana`,
    /// and what it answered.
    async fn ask(asked: &Request) -> (Option<Request>, Option<Reply>) {
        let (mut client, mut daemon) = tokio::io::duplex(1024);
        write_frame(&mut client, asked).await.unwrap();
        let passed = allowed_request(&mut daemon, "monitor", &["grafana".into()])
            .await
            .unwrap();
        drop(daemon);
        (passed, read_frame(&mut client).await.unwrap())
    }

    #[tokio::test]
    async fn a_limited_user_lists_services_and_opens_theirs() {
        let (passed, answer) = ask(&Request::List).await;
        assert!(matches!(passed, Some(Request::List)));
        assert!(answer.is_none(), "{answer:?}");

        let (passed, answer) = ask(&Request::Open("grafana".into())).await;
        assert!(matches!(passed, Some(Request::Open(name)) if name == "grafana"));
        assert!(answer.is_none(), "{answer:?}");
    }

    #[tokio::test]
    async fn a_limited_user_is_told_why_another_service_is_refused() {
        for other in ["ssh", "Grafana", "grafana2", ""] {
            let (passed, answer) = ask(&Request::Open(other.into())).await;
            assert!(passed.is_none(), "{other:?} went through");
            let Some(Reply::Refused(why)) = answer else {
                panic!("{answer:?}");
            };
            assert!(
                why.contains("monitor") && why.contains("[daemon.open]"),
                "{why}"
            );
        }
    }

    #[tokio::test]
    async fn a_peers_reason_cant_write_to_the_terminal() {
        let why = format!("\u{1b}[2Jgone\n{}", "x".repeat(500));
        for reply in [Reply::Refused(why.clone()), Reply::Unreachable(why)] {
            let (mut client, mut peer) = tokio::io::duplex(4096);
            write_frame(&mut peer, &reply).await.unwrap();
            let err = open(&mut client, "grafana").await.unwrap_err().to_string();
            assert!(err.contains("gone"), "{err:?}");
            assert!(!err.contains(char::is_control), "{err:?}");
            assert!(err.len() < 300, "{err:?}");
        }
    }

    #[tokio::test]
    async fn only_the_request_is_read_from_a_limited_user() {
        let (mut client, mut daemon) = tokio::io::duplex(1024);
        write_frame(&mut client, &Request::Open("grafana".into()))
            .await
            .unwrap();
        client.write_all(b"for the service").await.unwrap();
        drop(client);
        allowed_request(&mut daemon, "monitor", &["grafana".into()])
            .await
            .unwrap()
            .unwrap();
        let mut rest = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut daemon, &mut rest)
            .await
            .unwrap();
        assert_eq!(rest, b"for the service");
    }
}
