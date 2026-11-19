//! The real tun device, and kernel routes for subnets peers expose. Needs
//! `CAP_NET_ADMIN`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::Bytes;
use ipnet::IpNet;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::engine::{RouteEvent, RouteHook};

/// IPv6's minimum MTU, so the inner packet fits a datagram on nearly every path.
pub const MTU: u16 = 1280;
/// The overlay network's prefix length; the kernel routes the whole network to the
/// device once the address is assigned.
const OVERLAY_PREFIX: u8 = 48;

pub struct DeviceConfig {
    pub name: String,
    pub overlay: Ipv6Addr,
    pub ipv4: Option<Ipv4Addr>,
}

/// An open tun device. Removed from the system when dropped.
pub struct Device {
    pub name: String,
    tasks: [JoinHandle<()>; 2],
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
pub fn open(config: &DeviceConfig) -> Result<(Device, mpsc::Receiver<Bytes>, mpsc::Sender<Bytes>)> {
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

    let (from_device_tx, from_device) = mpsc::channel(256);
    let (to_device, mut to_device_rx) = mpsc::channel::<Bytes>(256);
    let reader = {
        let device = device.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; usize::from(MTU) + 64];
            while let Ok(n) = device.recv(&mut buf).await {
                if from_device_tx
                    .send(Bytes::copy_from_slice(&buf[..n]))
                    .await
                    .is_err()
                {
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
            tasks: [reader, writer],
        },
        from_device,
        to_device,
    ))
}

/// Installs and removes kernel routes through `device` with `ip route`. IPv4 routes use
/// `ipv4` as their preferred source, so replies come back to this node.
pub fn kernel_routes(device: String, ipv4: Option<Ipv4Addr>) -> RouteHook {
    Arc::new(move |event| {
        let args = route_args(&event, &device, ipv4);
        tokio::spawn(async move {
            match tokio::process::Command::new("ip")
                .args(&args)
                .output()
                .await
            {
                Ok(out) if out.status.success() => tracing::info!(?args, "route updated"),
                Ok(out) => tracing::warn!(
                    ?args,
                    "ip route failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                Err(e) => tracing::warn!(?args, "running ip: {e}"),
            }
        });
    })
}

fn route_args(event: &RouteEvent, device: &str, ipv4: Option<Ipv4Addr>) -> Vec<String> {
    let (verb, net) = match event {
        RouteEvent::Added(net) => ("replace", net),
        RouteEvent::Removed(net) => ("del", net),
    };
    let mut args = vec![
        family(net).to_string(),
        "route".into(),
        verb.into(),
        net.to_string(),
        "dev".into(),
        device.into(),
    ];
    if let (RouteEvent::Added(IpNet::V4(_)), Some(src)) = (event, ipv4) {
        args.extend(["src".into(), src.to_string()]);
    }
    args
}

fn family(net: &IpNet) -> &'static str {
    match net.addr() {
        IpAddr::V4(_) => "-4",
        IpAddr::V6(_) => "-6",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn ipv4_route_uses_tun_source() {
        let args = route_args(
            &RouteEvent::Added(net("192.168.1.0/24")),
            "x0",
            Some("100.64.0.1".parse().unwrap()),
        );
        assert_eq!(
            args,
            [
                "-4",
                "route",
                "replace",
                "192.168.1.0/24",
                "dev",
                "x0",
                "src",
                "100.64.0.1"
            ]
        );
    }

    #[test]
    fn removal_and_ipv6_have_no_source() {
        let args = route_args(
            &RouteEvent::Removed(net("192.168.1.0/24")),
            "x0",
            Some("100.64.0.1".parse().unwrap()),
        );
        assert_eq!(args, ["-4", "route", "del", "192.168.1.0/24", "dev", "x0"]);
        let args = route_args(&RouteEvent::Added(net("fd00:1::/64")), "x0", None);
        assert_eq!(args, ["-6", "route", "replace", "fd00:1::/64", "dev", "x0"]);
    }
}
