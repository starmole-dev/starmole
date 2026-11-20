//! Kernel routes over netlink, on Linux.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use anyhow::{Context, Result};
use ipnet::IpNet;
use rtnetlink::RouteMessageBuilder;
use rtnetlink::packet_route::route::RouteMessage;
use tokio::sync::mpsc;

use crate::engine::{RouteEvent, RouteHook};

/// Installs and removes kernel routes through the device with index `device` over
/// netlink, in this process, so a capability granted to the binary is enough. IPv4
/// routes use `ipv4` as their preferred source, so replies come back to this node.
/// Changes are applied in order.
pub(super) fn kernel_routes(device: u32, ipv4: Option<Ipv4Addr>) -> Result<RouteHook> {
    let (connection, handle, _) =
        rtnetlink::new_connection().context("opening a netlink socket")?;
    tokio::spawn(connection);
    let (tx, mut rx) = mpsc::unbounded_channel::<RouteEvent>();
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            let message = route_message(&event, device, ipv4);
            let result = match &event {
                RouteEvent::Added(_) => handle.route().add(message).replace().execute().await,
                RouteEvent::Removed(_) => handle.route().del(message).execute().await,
            };
            match result {
                Ok(()) => tracing::info!(?event, "kernel route updated"),
                Err(e) => tracing::warn!(?event, "kernel route not updated: {e}"),
            }
        }
    });
    Ok(Arc::new(move |event| {
        let _ = tx.send(event);
    }))
}

fn route_message(event: &RouteEvent, device: u32, ipv4: Option<Ipv4Addr>) -> RouteMessage {
    let (RouteEvent::Added(net) | RouteEvent::Removed(net)) = event;
    match net {
        IpNet::V4(net) => {
            let mut builder = RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(net.network(), net.prefix_len())
                .output_interface(device);
            if let (RouteEvent::Added(_), Some(src)) = (event, ipv4) {
                builder = builder.pref_source(src);
            }
            builder.build()
        }
        IpNet::V6(net) => RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(net.network(), net.prefix_len())
            .output_interface(device)
            .build(),
    }
}

#[cfg(test)]
mod tests {
    use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute};

    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn has(message: &RouteMessage, wanted: &RouteAttribute) -> bool {
        message.attributes.iter().any(|a| a == wanted)
    }

    fn has_source(message: &RouteMessage) -> bool {
        message
            .attributes
            .iter()
            .any(|a| matches!(a, RouteAttribute::PrefSource(_)))
    }

    #[test]
    fn added_ipv4_route_has_device_prefix_and_source() {
        let src: Ipv4Addr = "100.64.0.1".parse().unwrap();
        let m = route_message(&RouteEvent::Added(net("192.168.1.0/24")), 7, Some(src));
        assert_eq!(m.header.destination_prefix_length, 24);
        assert!(has(&m, &RouteAttribute::Oif(7)));
        assert!(has(
            &m,
            &RouteAttribute::Destination(RouteAddress::Inet("192.168.1.0".parse().unwrap()))
        ));
        assert!(has(
            &m,
            &RouteAttribute::PrefSource(RouteAddress::Inet(src))
        ));
    }

    #[test]
    fn removal_and_ipv6_routes_have_no_source() {
        let src: Ipv4Addr = "100.64.0.1".parse().unwrap();
        let m = route_message(&RouteEvent::Removed(net("192.168.1.0/24")), 7, Some(src));
        assert!(!has_source(&m));
        let m = route_message(&RouteEvent::Added(net("fd00:1::/64")), 3, Some(src));
        assert_eq!(m.header.destination_prefix_length, 64);
        assert!(!has_source(&m));
        assert!(has(&m, &RouteAttribute::Oif(3)));
    }

    #[test]
    fn host_bits_are_dropped_from_the_prefix() {
        let m = route_message(&RouteEvent::Added(net("10.1.2.3/8")), 1, None);
        assert!(has(
            &m,
            &RouteAttribute::Destination(RouteAddress::Inet("10.0.0.0".parse().unwrap()))
        ));
    }
}
