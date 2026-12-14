//! Port mapping over PCP and NAT-PMP.
//!
//! iroh 1.5 only gets port mappings over UPnP: its mapper uses PCP or NAT-PMP only after
//! a probe has found them, and nothing runs that probe. This runs a mapper with UPnP off
//! for the endpoint's IPv4 port and advertises the mapped address to peers, so a peer
//! behind a hard NAT can reach this node through a router that only speaks PCP/NAT-PMP.

use std::net::{SocketAddr, SocketAddrV4};
use std::num::NonZeroU16;
use std::time::Duration;

use iroh::Endpoint;
use portmapper::{Client, Config};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How often to look for a gateway again while there is no mapping.
const RETRY: Duration = Duration::from_secs(5 * 60);

/// Keeps a mapping while alive. Dropping it stops renewing the mapping, which then
/// expires on the gateway.
pub struct PortMap {
    client: Client,
    task: JoinHandle<()>,
}

impl PortMap {
    /// The public address the router maps to this machine, while there is one.
    pub fn mapped(&self) -> watch::Receiver<Option<SocketAddrV4>> {
        self.client.watch_external_address()
    }
}

impl Drop for PortMap {
    fn drop(&mut self) {
        self.client.deactivate();
        self.task.abort();
    }
}

/// Starts keeping a mapping for `endpoint`'s IPv4 port. `None` if it has no IPv4 socket
/// that a gateway could map (one bound to loopback, as in tests).
pub fn start(endpoint: Endpoint) -> Option<PortMap> {
    let port = endpoint
        .bound_sockets()
        .iter()
        .find(|addr| addr.is_ipv4() && !addr.ip().is_loopback())
        .and_then(|addr| NonZeroU16::new(addr.port()))?;
    let client = Client::new(Config {
        enable_upnp: false,
        ..Config::default()
    });
    client.update_local_port(port);
    let task = {
        let client = client.clone();
        tokio::spawn(async move {
            let mapped = client.watch_external_address();
            tokio::join!(procure(&client), advertise(&endpoint, mapped));
        })
    };
    Some(PortMap { client, task })
}

/// Probes for a PCP or NAT-PMP gateway and asks it for a mapping, again every [`RETRY`]
/// while there is none. The client renews a mapping it has.
async fn procure(client: &Client) {
    let mapped = client.watch_external_address();
    loop {
        if mapped.borrow().is_none() {
            match client.probe().await {
                Ok(Ok(found)) if found.pcp || found.nat_pmp => client.procure_mapping(),
                Ok(Ok(_)) => tracing::debug!("no PCP or NAT-PMP gateway"),
                Ok(Err(e)) => tracing::debug!("port mapping probe failed: {e}"),
                Err(_) => return,
            }
        }
        tokio::time::sleep(RETRY).await;
    }
}

/// Advertises the mapped address on `endpoint`, replacing the previous one, until
/// `mapped` closes.
async fn advertise(endpoint: &Endpoint, mut mapped: watch::Receiver<Option<SocketAddrV4>>) {
    let mut current: Option<SocketAddr> = None;
    loop {
        let new = mapped.borrow_and_update().map(SocketAddr::V4);
        if new != current {
            if let Some(old) = current {
                endpoint.remove_external_addr(&old).await;
            }
            match new {
                Some(addr) => {
                    tracing::info!(%addr, "port mapped");
                    endpoint.add_external_addr(addr).await;
                }
                None => tracing::info!("port mapping lost"),
            }
            current = new;
        }
        if mapped.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::testing::bind;

    async fn advertised(ep: &Endpoint, addr: SocketAddrV4) -> bool {
        // iroh applies external address changes asynchronously.
        tokio::time::sleep(Duration::from_millis(100)).await;
        ep.addr().ip_addrs().any(|a| *a == SocketAddr::V4(addr))
    }

    #[tokio::test]
    async fn loopback_endpoint_is_not_mapped() {
        let ep = bind().await;
        assert!(start(ep.clone()).is_none());
        ep.close().await;
    }

    #[tokio::test]
    async fn advertises_the_current_mapping_only() {
        let ep = bind().await;
        let first = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 4433);
        let second = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 5544);
        let (tx, rx) = watch::channel(Some(first));
        let task = tokio::spawn({
            let ep = ep.clone();
            async move { advertise(&ep, rx).await }
        });

        assert!(advertised(&ep, first).await);

        tx.send(Some(second)).unwrap();
        assert!(advertised(&ep, second).await);
        assert!(!advertised(&ep, first).await);

        tx.send(None).unwrap();
        assert!(!advertised(&ep, second).await);

        drop(tx);
        task.await.unwrap();
        ep.close().await;
    }
}
