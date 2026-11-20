//! A minimal SOCKS5 server (RFC 1928): no authentication, `CONNECT` only. Each request
//! becomes one `meshknit/fwd/1` stream, and the peer resolves names.

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{ConnectError, connect_through};

const VERSION: u8 = 5;
const NO_AUTH: u8 = 0;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const CMD_CONNECT: u8 = 1;
const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;

/// SOCKS5 reply codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reply {
    Succeeded = 0,
    GeneralFailure = 1,
    NotAllowed = 2,
    ConnectionRefused = 5,
    CommandNotSupported = 7,
    AddressTypeNotSupported = 8,
}

impl From<&ConnectError> for Reply {
    fn from(e: &ConnectError) -> Self {
        match e {
            ConnectError::Denied => Reply::NotAllowed,
            ConnectError::Failed(_) => Reply::ConnectionRefused,
            ConnectError::Frame(_) | ConnectError::NoReply => Reply::GeneralFailure,
        }
    }
}

/// Reads the greeting and a `CONNECT` request, returning the destination. Unsupported
/// requests get their error reply before this returns an error.
pub async fn read_request<S>(client: &mut S) -> Result<(String, u16)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let [version, nmethods] = read_array(client).await?;
    if version != VERSION {
        bail!("not a SOCKS5 client (version {version})");
    }
    let mut methods = vec![0u8; usize::from(nmethods)];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&NO_AUTH) {
        client.write_all(&[VERSION, NO_ACCEPTABLE_METHOD]).await?;
        bail!("client requires authentication");
    }
    client.write_all(&[VERSION, NO_AUTH]).await?;

    let [version, cmd, _reserved, atyp] = read_array(client).await?;
    if version != VERSION {
        bail!("bad request version {version}");
    }
    let host = match atyp {
        ATYP_IPV4 => Ipv4Addr::from(read_array::<_, 4>(client).await?).to_string(),
        ATYP_IPV6 => Ipv6Addr::from(read_array::<_, 16>(client).await?).to_string(),
        ATYP_DOMAIN => {
            let [len] = read_array(client).await?;
            let mut name = vec![0u8; usize::from(len)];
            client.read_exact(&mut name).await?;
            String::from_utf8(name)?
        }
        other => {
            send_reply(client, Reply::AddressTypeNotSupported).await?;
            bail!("unsupported address type {other}");
        }
    };
    let port = u16::from_be_bytes(read_array(client).await?);
    if cmd != CMD_CONNECT {
        send_reply(client, Reply::CommandNotSupported).await?;
        bail!("unsupported command {cmd}");
    }
    Ok((host, port))
}

pub async fn send_reply<S>(client: &mut S, reply: Reply) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    // The bound address is unspecified; clients ignore it for CONNECT.
    client
        .write_all(&[VERSION, reply as u8, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await
}

/// Serves one SOCKS client: reads its request, opens a stream with `open`, asks the
/// peer to connect, reports the outcome, then pipes bytes until both sides close.
pub async fn serve_client<S, F, Fut>(mut client: TcpStream, open: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<S>>,
{
    let (host, port) = read_request(&mut client).await?;
    let mut stream = match open().await {
        Ok(stream) => stream,
        Err(e) => {
            send_reply(&mut client, Reply::GeneralFailure).await?;
            return Err(e);
        }
    };
    if let Err(e) = connect_through(&mut stream, &host, port).await {
        send_reply(&mut client, Reply::from(&e)).await?;
        return Err(e.into());
    }
    send_reply(&mut client, Reply::Succeeded).await?;
    tokio::io::copy_bidirectional(&mut client, &mut stream).await?;
    Ok(())
}

async fn read_array<S, const N: usize>(s: &mut S) -> std::io::Result<[u8; N]>
where
    S: AsyncRead + Unpin,
{
    let mut buf = [0u8; N];
    s.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    async fn request(bytes: &[u8]) -> (Result<(String, u16)>, Vec<u8>) {
        let (mut client, mut server) = duplex(1024);
        client.write_all(bytes).await.unwrap();
        let result = read_request(&mut server).await;
        drop(server);
        let mut written = Vec::new();
        client.read_to_end(&mut written).await.unwrap();
        (result, written)
    }

    #[tokio::test]
    async fn connect_to_ipv4() {
        let (result, written) = request(&[5, 1, 0, 5, 1, 0, 1, 10, 0, 0, 7, 0x1f, 0x90]).await;
        assert_eq!(result.unwrap(), ("10.0.0.7".to_string(), 8080));
        assert_eq!(written, [5, 0]);
    }

    #[tokio::test]
    async fn connect_to_domain() {
        let mut bytes = vec![5, 2, 2, 0, 5, 1, 0, 3, 11];
        bytes.extend_from_slice(b"example.com");
        bytes.extend_from_slice(&443u16.to_be_bytes());
        let (result, _) = request(&bytes).await;
        assert_eq!(result.unwrap(), ("example.com".to_string(), 443));
    }

    #[tokio::test]
    async fn connect_to_ipv6() {
        let mut bytes = vec![5, 1, 0, 5, 1, 0, 4];
        bytes.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        bytes.extend_from_slice(&22u16.to_be_bytes());
        let (result, _) = request(&bytes).await;
        assert_eq!(result.unwrap(), ("::1".to_string(), 22));
    }

    #[tokio::test]
    async fn auth_only_client_is_refused() {
        let (result, written) = request(&[5, 1, 2]).await;
        assert!(result.is_err());
        assert_eq!(written, [5, 0xff]);
    }

    #[tokio::test]
    async fn bind_command_is_not_supported() {
        let (result, written) = request(&[5, 1, 0, 5, 2, 0, 1, 1, 2, 3, 4, 0, 80]).await;
        assert!(result.is_err());
        assert_eq!(written[2..4], [5, Reply::CommandNotSupported as u8]);
    }

    #[tokio::test]
    async fn unknown_address_type_is_not_supported() {
        let (result, written) = request(&[5, 1, 0, 5, 1, 0, 9]).await;
        assert!(result.is_err());
        assert_eq!(written[2..4], [5, Reply::AddressTypeNotSupported as u8]);
    }

    #[tokio::test]
    async fn socks4_is_rejected() {
        let (result, written) = request(&[4, 1, 0, 80]).await;
        assert!(result.is_err());
        assert!(written.is_empty());
    }
}
