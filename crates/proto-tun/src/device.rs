//! The real tun device, and kernel routes for subnets peers expose. Needs
//! `CAP_NET_ADMIN`.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use ipnet::IpNet;
use rtnetlink::RouteMessageBuilder;
use rtnetlink::packet_route::route::RouteMessage;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::engine::{RouteEvent, RouteHook};
use crate::frag::{HEADROOM, Packet};

/// IPv6's minimum MTU, so the inner packet fits a datagram on nearly every path.
pub const MTU: u16 = 1280;
/// The overlay network's prefix length; the kernel routes the whole network to the
/// device once the address is assigned.
const OVERLAY_PREFIX: u8 = 48;
/// Read size: the MTU plus slack.
const MAX_READ: usize = MTU as usize + 64;
/// Size of the buffers packets are read into, many packets each.
const ARENA: usize = 256 * 1024;

pub struct DeviceConfig {
    pub name: String,
    pub overlay: Ipv6Addr,
    pub ipv4: Option<Ipv4Addr>,
}

/// An open tun device. Removed from the system when dropped.
pub struct Device {
    pub name: String,
    pub index: u32,
    tasks: Vec<JoinHandle<()>>,
}

impl Device {
    /// Stops reading and writing and waits until the device is gone, so one with the same
    /// name can be opened right after.
    pub async fn close(mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Opens the device and returns it with the packets read from it and a sender for
/// packets to write to it.
pub fn open(
    config: &DeviceConfig,
) -> Result<(Device, mpsc::Receiver<Packet>, mpsc::Sender<Bytes>)> {
    let mut builder = tun_rs::DeviceBuilder::new()
        .name(&config.name)
        .mtu(MTU)
        .ipv6(config.overlay, OVERLAY_PREFIX);
    if let Some(ip) = config.ipv4 {
        builder = builder.ipv4(ip, 32u8, None);
    }
    let device = Arc::new(builder.build_async().with_context(|| {
        format!(
            "creating tun device {} (needs CAP_NET_ADMIN, e.g. sudo setcap cap_net_admin+ep $(which x))",
            config.name
        )
    })?);
    let index = device.if_index().context("reading the tun device index")?;

    let (from_device_tx, from_device) = mpsc::channel(256);
    let (to_device, mut to_device_rx) = mpsc::channel::<Bytes>(256);
    let reader = {
        let device = device.clone();
        tokio::spawn(async move {
            // Packets are read straight into a shared buffer, after HEADROOM spare bytes,
            // and split off it; a new buffer is allocated when this one runs out.
            let mut arena = BytesMut::new();
            loop {
                if arena.len() < HEADROOM + MAX_READ {
                    arena = BytesMut::zeroed(ARENA);
                }
                let Ok(n) = device.recv(&mut arena[HEADROOM..HEADROOM + MAX_READ]).await else {
                    break;
                };
                let packet = Packet::from_headroom(arena.split_to(HEADROOM + n));
                if from_device_tx.send(packet).await.is_err() {
                    break;
                }
            }
        })
    };
    let writer = tokio::spawn(async move {
        while let Some(packet) = to_device_rx.recv().await {
            if let Err(e) = device.send(&packet).await {
                tracing::debug!("tun write failed: {e}");
            }
        }
    });
    Ok((
        Device {
            name: config.name.clone(),
            index,
            tasks: vec![reader, writer],
        },
        from_device,
        to_device,
    ))
}

/// Installs and removes kernel routes through the device with index `device` over
/// netlink, in this process, so a capability granted to the binary is enough. IPv4
/// routes use `ipv4` as their preferred source, so replies come back to this node.
/// Changes are applied in order.
pub fn kernel_routes(device: u32, ipv4: Option<Ipv4Addr>) -> Result<RouteHook> {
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
