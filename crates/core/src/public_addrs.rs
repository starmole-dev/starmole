//! Every public address a NAT may give this machine.
//!
//! Some networks share several public IPv4 addresses and pick one by destination, keeping the
//! port. iroh only tells peers about one of them, so whether a peer gets a direct path depends
//! on luck: its packets have to go to the address ours come from. This asks each relay which
//! address it sees and advertises all of them, so peers can try them all.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use iroh::dns::DnsResolver;
use iroh::endpoint::VarInt;
use iroh::{Endpoint, RelayConfig, RelayMap, Watcher};
use iroh_relay::quic::QuicClient;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_stream::StreamExt;

/// How often to ask again when nothing changed.
const AGAIN: Duration = Duration::from_secs(10 * 60);
/// How long an address is advertised after a relay last saw it.
const KEEP: Duration = Duration::from_secs(60 * 60);
/// The most addresses to advertise. Peers try each, and iroh takes 32 of all kinds.
const MAX: usize = 8;
/// Sockets to ask from each time. The address can depend on the port it's asked from, so one
/// socket may get the same answer from every relay.
const SOCKETS: usize = 2;
/// How long a relay has to answer.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Advertises every public IPv4 address of `endpoint` the `relays` see.
pub async fn advertise(endpoint: Endpoint, relays: RelayMap) {
    let Some(port) = endpoint
        .bound_sockets()
        .iter()
        .find(|addr| addr.is_ipv4() && !addr.ip().is_loopback())
        .map(|addr| addr.port())
    else {
        return;
    };
    let mut reports = endpoint.net_report();
    let mut known = Known::default();
    let mut advertised = Vec::new();
    let mut due = Instant::now();
    loop {
        let public = reports.get().and_then(|report| report.global_v4);
        let public = public.map(|addr| *addr.ip());
        let moved = public.is_some_and(|ip| !known.contains(ip));
        if moved || Instant::now() >= due {
            if moved {
                known = Known::default();
            }
            known.saw(public, Instant::now());
            match ask(&endpoint, &relays).await {
                Ok(Some(ips)) => known.saw(ips, Instant::now()),
                Ok(None) => {
                    known = Known::default();
                    known.saw(public, Instant::now());
                }
                Err(e) => tracing::debug!("couldn't ask for public addresses: {e:#}"),
            }
            due = Instant::now() + AGAIN;
            let wanted = known.addrs(port);
            if wanted != advertised {
                tracing::info!(addrs = ?wanted, "public addresses");
                replace(&endpoint, &advertised, &wanted).await;
                advertised = wanted;
            }
        }
        let changed = tokio::time::timeout_at(due, reports.updated()).await;
        if let Ok(Err(_)) = changed {
            return;
        }
    }
}

async fn replace(endpoint: &Endpoint, old: &[SocketAddr], new: &[SocketAddr]) {
    for addr in old.iter().filter(|addr| !new.contains(addr)) {
        endpoint.remove_external_addr(addr).await;
    }
    for addr in new.iter().filter(|addr| !old.contains(addr)) {
        endpoint.add_external_addr(*addr).await;
    }
}

/// The public addresses seen lately, and when each last was.
#[derive(Default)]
struct Known(BTreeMap<Ipv4Addr, Instant>);

impl Known {
    fn saw(&mut self, ips: impl IntoIterator<Item = Ipv4Addr>, now: Instant) {
        self.0.extend(ips.into_iter().map(|ip| (ip, now)));
        self.0.retain(|_, seen| now.duration_since(*seen) < KEEP);
        while self.0.len() > MAX {
            let oldest = self.0.iter().min_by_key(|(_, seen)| **seen);
            let oldest = *oldest.expect("more than MAX").0;
            self.0.remove(&oldest);
        }
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        self.0.contains_key(&ip)
    }

    /// What to advertise for a socket on `port`. A single address is left to iroh.
    fn addrs(&self, port: u16) -> Vec<SocketAddr> {
        if self.0.len() < 2 {
            return Vec::new();
        }
        self.0
            .keys()
            .map(|ip| SocketAddr::from((*ip, port)))
            .collect()
    }
}

/// The public IPv4 addresses `relays` see this machine at. `None` if the NAT changes ports, as
/// the port a peer would see can't be known then.
pub async fn ask(endpoint: &Endpoint, relays: &RelayMap) -> Result<Option<Vec<Ipv4Addr>>> {
    let mut asking = JoinSet::new();
    for _ in 0..SOCKETS {
        let socket = noq::Endpoint::client(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))?;
        let port = socket.local_addr()?.port();
        let client = QuicClient::new(socket, endpoint.tls_config().clone());
        for relay in relays.relays::<Vec<_>>() {
            let (client, dns) = (client.clone(), endpoint.dns_resolver()?.clone());
            asking.spawn(async move {
                let seen = tokio::time::timeout(TIMEOUT, seen_by(&client, &dns, &relay)).await;
                let seen = seen.context("no answer").flatten();
                seen.inspect_err(|e| tracing::debug!(relay = %relay.url, "{e:#}"))
                    .ok()
                    .map(|addr| (port, addr))
            });
        }
    }
    Ok(same_port(asking.join_all().await.into_iter().flatten()))
}

/// The addresses in `seen`, pairs of a socket's port and where a relay saw it, or `None` if any
/// was seen on another port.
fn same_port(seen: impl IntoIterator<Item = (u16, SocketAddrV4)>) -> Option<Vec<Ipv4Addr>> {
    let mut ips = Vec::new();
    for (port, addr) in seen {
        if addr.port() != port {
            return None;
        }
        ips.push(*addr.ip());
    }
    ips.sort();
    ips.dedup();
    Some(ips)
}

/// Where `relay` sees `client`'s socket.
async fn seen_by(
    client: &QuicClient,
    dns: &DnsResolver,
    relay: &RelayConfig,
) -> Result<SocketAddrV4> {
    let port = relay.quic.as_ref().context("no address discovery")?.port;
    let host = relay.url.host_str().context("no host")?;
    let ip = match host.parse() {
        Ok(ip) => ip,
        Err(_) => dns
            .lookup_ipv4(host, TIMEOUT)
            .await?
            .next()
            .context("no IPv4 address")?,
    };
    let conn = client.create_conn(SocketAddr::new(ip, port), host).await?;
    let seen = conn.observed_external_addr().next().await;
    conn.close(VarInt::from_u32(0), b"done");
    let seen = seen.context("closed without an answer")?;
    match SocketAddr::new(seen.ip().to_canonical(), seen.port()) {
        SocketAddr::V4(addr) => Ok(addr),
        SocketAddr::V6(addr) => bail!("seen at {addr}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::bind;

    const A: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const B: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 8);

    #[test]
    fn addresses_count_only_when_the_port_is_kept() {
        let kept = [(5000, A), (5000, B), (6000, A)];
        let kept = kept.map(|(port, ip)| (port, SocketAddrV4::new(ip, port)));
        assert_eq!(same_port(kept), Some(vec![A, B]));

        let changed = kept.into_iter().chain([(6000, SocketAddrV4::new(B, 6001))]);
        assert_eq!(same_port(changed), None);
        assert_eq!(
            same_port([]),
            Some(vec![]),
            "no answers say nothing about ports"
        );
    }

    #[test]
    fn several_addresses_are_advertised_until_not_seen_for_a_while() {
        let (mut known, start) = (Known::default(), Instant::now());
        known.saw([A], start);
        assert!(known.addrs(4433).is_empty(), "iroh advertises a single one");

        known.saw([B], start + AGAIN);
        assert_eq!(known.addrs(4433), [A, B].map(|ip| (ip, 4433).into()));

        known.saw([B], start + KEEP);
        assert!(!known.contains(A));
        assert!(known.addrs(4433).is_empty());
    }

    #[test]
    fn the_oldest_go_when_there_are_too_many() {
        let (mut known, start) = (Known::default(), Instant::now());
        known.saw([A], start);
        let more = (0..MAX as u8).map(|n| Ipv4Addr::new(198, 51, 100, n));
        known.saw(more, start + AGAIN);
        assert_eq!(known.0.len(), MAX);
        assert!(!known.contains(A));
    }

    #[tokio::test]
    async fn replacing_advertises_only_the_new_addresses() {
        let ep = bind().await;
        let [a, b] = [A, B].map(|ip| SocketAddr::from((ip, 4433)));
        let advertised = async |addr| {
            // iroh applies external address changes asynchronously.
            tokio::time::sleep(Duration::from_millis(100)).await;
            ep.addr().ip_addrs().any(|other| *other == addr)
        };
        replace(&ep, &[], &[a]).await;
        assert!(advertised(a).await);
        replace(&ep, &[a], &[b]).await;
        assert!(advertised(b).await);
        assert!(!advertised(a).await);
        ep.close().await;
    }

    #[tokio::test]
    async fn loopback_endpoint_has_no_public_addresses() {
        let ep = bind().await;
        let done = advertise(ep.clone(), RelayMap::empty());
        tokio::time::timeout(TIMEOUT, done).await.unwrap();
        ep.close().await;
    }
}
