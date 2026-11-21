//! The real tun device, and kernel routes for subnets peers expose. Needs
//! `CAP_NET_ADMIN` on Linux and root on macOS.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::engine::RouteHook;
use crate::frag::{HEADROOM, Packet};

#[cfg(target_os = "linux")]
mod netlink;
mod route_cmd;

#[cfg(target_os = "linux")]
const PRIVILEGE_HINT: &str = "needs CAP_NET_ADMIN, e.g. sudo setcap cap_net_admin+ep $(which knit)";
#[cfg(not(target_os = "linux"))]
const PRIVILEGE_HINT: &str = "needs root";

/// IPv6's minimum MTU, so the inner packet fits a datagram on nearly every path.
pub const MTU: u16 = 1280;
/// The overlay network's prefix length; the kernel routes the whole network to the
/// device once the address is assigned.
const OVERLAY_PREFIX: u8 = 48;
/// Read size: the MTU plus slack.
const MAX_READ: usize = MTU as usize + 64;
/// Size of the buffers packets are read into, many packets each.
const ARENA: usize = 256 * 1024;
/// Most packets read or written in one go.
const BATCH: usize = 64;

pub struct DeviceConfig {
    /// Interface name; the system picks one if `None` (macOS only allows `utunN`).
    pub name: Option<String>,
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
        .mtu(MTU)
        .ipv6(config.overlay, OVERLAY_PREFIX);
    if let Some(name) = &config.name {
        builder = builder.name(name);
    }
    if let Some(ip) = config.ipv4 {
        builder = builder.ipv4(ip, 32u8, None);
    }
    let device = Arc::new(builder.build_async().with_context(|| {
        format!(
            "creating tun device {} ({PRIVILEGE_HINT})",
            config.name.as_deref().unwrap_or("utun")
        )
    })?);
    let name = device.name().context("reading the tun device name")?;
    let index = device.if_index().context("reading the tun device index")?;

    let (from_device_tx, from_device) = mpsc::channel(256);
    let (to_device, mut to_device_rx) = mpsc::channel::<Bytes>(256);
    let reader = {
        let device = device.clone();
        tokio::spawn(async move {
            // Packets are read straight into a shared buffer, after HEADROOM spare bytes,
            // and split off it; a new buffer is allocated when this one runs out. After
            // waiting for one packet, whatever else is ready is read too and passed on in
            // one go.
            let mut arena = BytesMut::new();
            let mut batch = Vec::with_capacity(BATCH);
            loop {
                while batch.len() < BATCH {
                    if arena.len() < HEADROOM + MAX_READ {
                        arena = BytesMut::zeroed(ARENA);
                    }
                    let buf = &mut arena[HEADROOM..HEADROOM + MAX_READ];
                    let n = if batch.is_empty() {
                        match device.recv(buf).await {
                            Ok(n) => n,
                            Err(_) => return,
                        }
                    } else {
                        match device.try_recv(buf) {
                            Ok(n) => n,
                            Err(_) => break,
                        }
                    };
                    batch.push(Packet::from_headroom(arena.split_to(HEADROOM + n)));
                }
                let Ok(permits) = from_device_tx.reserve_many(batch.len()).await else {
                    return;
                };
                for (permit, packet) in permits.zip(batch.drain(..)) {
                    permit.send(packet);
                }
            }
        })
    };
    let writer = tokio::spawn(async move {
        let mut batch = Vec::with_capacity(BATCH);
        while to_device_rx.recv_many(&mut batch, BATCH).await > 0 {
            for packet in batch.drain(..) {
                if let Err(e) = device.send(&packet).await {
                    tracing::debug!("tun write failed: {e}");
                }
            }
        }
    });
    Ok((
        Device {
            name,
            index,
            tasks: vec![reader, writer],
        },
        from_device,
        to_device,
    ))
}

/// Installs and removes kernel routes through `device` as the engine reports them.
/// IPv4 routes prefer `ipv4` as their source where the system allows choosing.
pub fn kernel_routes(device: &Device, ipv4: Option<Ipv4Addr>) -> Result<RouteHook> {
    #[cfg(target_os = "linux")]
    {
        netlink::kernel_routes(device.index, ipv4)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ipv4;
        Ok(route_cmd::kernel_routes(device.name.clone()))
    }
}
