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
const PRIVILEGE_HINT: &str =
    "needs CAP_NET_ADMIN, e.g. sudo setcap cap_net_admin+ep $(which starmole)";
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
/// Packets queued between the device and the engine, each way: room for a full batch
/// plus one offloaded read.
const CHANNEL: usize = 512;
/// Size of the buffers offloaded reads are split into, many packets each.
#[cfg(target_os = "linux")]
const SLOT: usize = 32 * 1024;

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
    let build = |offload: bool| {
        let mut builder = tun_rs::DeviceBuilder::new()
            .mtu(MTU)
            .ipv6(config.overlay, OVERLAY_PREFIX);
        #[cfg(target_os = "linux")]
        {
            builder = builder.offload(offload);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = offload;
        if let Some(name) = &config.name {
            builder = builder.name(name);
        }
        if let Some(ip) = config.ipv4 {
            builder = builder.ipv4(ip, 32u8, None);
        }
        builder.build_async()
    };
    // Offload is Linux only, and some kernels or containers refuse it.
    let offload = cfg!(target_os = "linux");
    let (device, offload) = match build(offload) {
        Ok(device) => Ok((device, offload)),
        Err(e) if offload => {
            tracing::debug!("tun offload unavailable: {e}");
            build(false).map(|device| (device, false))
        }
        Err(e) => Err(e),
    }
    .with_context(|| {
        format!(
            "creating tun device {} ({PRIVILEGE_HINT})",
            config.name.as_deref().unwrap_or("utun")
        )
    })?;
    let device = Arc::new(device);
    let name = device.name().context("reading the tun device name")?;
    let index = device.if_index().context("reading the tun device index")?;

    let (from_device_tx, from_device) = mpsc::channel(CHANNEL);
    let (to_device, to_device_rx) = mpsc::channel::<Bytes>(CHANNEL);
    let tasks = match offload {
        #[cfg(target_os = "linux")]
        true => vec![
            tokio::spawn(read_offloaded(device.clone(), from_device_tx)),
            tokio::spawn(write_offloaded(device, to_device_rx)),
        ],
        _ => vec![
            tokio::spawn(read_plain(device.clone(), from_device_tx)),
            tokio::spawn(write_plain(device, to_device_rx)),
        ],
    };
    Ok((Device { name, index, tasks }, from_device, to_device))
}

/// Reads one packet per system call. Packets are read straight into a shared buffer,
/// after HEADROOM spare bytes, and split off it; a new buffer is allocated when this one
/// runs out. After waiting for one packet, whatever else is ready is read too and passed
/// on in one go.
async fn read_plain(device: Arc<tun_rs::AsyncDevice>, tx: mpsc::Sender<Packet>) {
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
        if !hand_over(&tx, &mut batch).await {
            return;
        }
    }
}

async fn write_plain(device: Arc<tun_rs::AsyncDevice>, mut rx: mpsc::Receiver<Bytes>) {
    let mut batch = Vec::with_capacity(BATCH);
    while rx.recv_many(&mut batch, BATCH).await > 0 {
        for packet in batch.drain(..) {
            if let Err(e) = device.send(&packet).await {
                tracing::debug!("tun write failed: {e}");
            }
        }
    }
}

/// Passes `batch` on to the engine, emptying it. False once the engine is gone.
async fn hand_over(tx: &mpsc::Sender<Packet>, batch: &mut Vec<Packet>) -> bool {
    let Ok(permits) = tx.reserve_many(batch.len()).await else {
        return false;
    };
    for (permit, packet) in permits.zip(batch.drain(..)) {
        permit.send(packet);
    }
    true
}

/// Reads packets with segmentation offload: the kernel hands over TCP (and UDP) data in
/// segments of up to 64 KiB, which tun-rs splits into MTU-sized packets, so a read
/// returns many packets for one system call.
#[cfg(target_os = "linux")]
async fn read_offloaded(device: Arc<tun_rs::AsyncDevice>, tx: mpsc::Sender<Packet>) {
    use tun_rs::{IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

    let mut original = vec![0u8; VIRTIO_NET_HDR_LEN + 65535];
    let mut slots: Vec<BytesMut> = (0..IDEAL_BATCH_SIZE).map(|_| BytesMut::new()).collect();
    let mut sizes = vec![0; IDEAL_BATCH_SIZE];
    let mut batch = Vec::with_capacity(BATCH + IDEAL_BATCH_SIZE);
    loop {
        while batch.len() < BATCH {
            // Each slot is a buffer that packets are split off, like the arena in read_plain.
            for slot in &mut slots {
                if slot.len() < HEADROOM + MAX_READ {
                    *slot = BytesMut::zeroed(SLOT);
                }
            }
            let read = if batch.is_empty() {
                device
                    .recv_multiple(&mut original, &mut slots, &mut sizes, HEADROOM)
                    .await
            } else {
                device.try_recv_multiple(&mut original, &mut slots, &mut sizes, HEADROOM)
            };
            let n = match read {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                // A segment tun-rs couldn't split; the device itself is fine.
                Err(e) if e.raw_os_error().is_none() => {
                    tracing::debug!("tun read: {e}");
                    continue;
                }
                Err(_) => return,
            };
            for (slot, &size) in slots.iter_mut().zip(&sizes).take(n) {
                batch.push(Packet::from_headroom(slot.split_to(HEADROOM + size)));
            }
        }
        if !hand_over(&tx, &mut batch).await {
            return;
        }
    }
}

/// Writes packets with offload: consecutive TCP segments of one flow are merged into
/// one large write, which the kernel splits again (GRO in reverse).
#[cfg(target_os = "linux")]
async fn write_offloaded(device: Arc<tun_rs::AsyncDevice>, mut rx: mpsc::Receiver<Bytes>) {
    use tun_rs::{GROTable, VIRTIO_NET_HDR_LEN};

    let mut gro = GROTable::default();
    let mut bufs: Vec<BytesMut> = Vec::new();
    let mut batch = Vec::with_capacity(BATCH);
    while rx.recv_many(&mut batch, BATCH).await > 0 {
        if bufs.len() < batch.len() {
            bufs.resize_with(batch.len(), BytesMut::new);
        }
        let n = batch.len();
        // Room for the virtio header in front of each packet.
        for (buf, packet) in bufs.iter_mut().zip(batch.drain(..)) {
            buf.clear();
            buf.resize(VIRTIO_NET_HDR_LEN, 0);
            buf.extend_from_slice(&packet);
        }
        if let Err(e) = device
            .send_multiple(&mut gro, &mut bufs[..n], VIRTIO_NET_HDR_LEN)
            .await
        {
            tracing::debug!("tun write failed: {e}");
        }
    }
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

/// The networks this machine's interfaces are directly on, `skip` (the tun device) and
/// loopback aside. Empty if they can't be listed.
pub fn connected_networks(skip: &str) -> Vec<ipnet::IpNet> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills in a list that's freed below.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return Vec::new();
    }
    let mut networks = Vec::new();
    let mut next = list;
    // SAFETY: each entry is valid until freeifaddrs, and its pointers are null or point
    // at a sockaddr of the family they say.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ifa_next;
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_string_lossy();
        if name == skip || entry.ifa_flags & libc::IFF_LOOPBACK as libc::c_uint != 0 {
            continue;
        }
        let (addr, mask) = unsafe { (sockaddr_ip(entry.ifa_addr), sockaddr_ip(entry.ifa_netmask)) };
        let (Some(addr), Some(mask)) = (addr, mask) else {
            continue;
        };
        let prefix = match mask {
            std::net::IpAddr::V4(mask) => u32::from(mask).leading_ones(),
            std::net::IpAddr::V6(mask) => u128::from(mask).leading_ones(),
        };
        if let Ok(net) = ipnet::IpNet::new(addr, prefix as u8) {
            networks.push(net.trunc());
        }
    }
    // SAFETY: the list getifaddrs returned, freed once.
    unsafe { libc::freeifaddrs(list) };
    networks
}

/// The address in a sockaddr, if it's an IPv4 or IPv6 one.
///
/// # Safety
/// `addr` must be null or point at a sockaddr as large as its family says.
unsafe fn sockaddr_ip(addr: *const libc::sockaddr) -> Option<std::net::IpAddr> {
    // SAFETY: the caller's promise.
    let family = libc::c_int::from(unsafe { addr.as_ref() }?.sa_family);
    match family {
        libc::AF_INET => {
            // SAFETY: an AF_INET sockaddr is a sockaddr_in.
            let v4 = unsafe { &*addr.cast::<libc::sockaddr_in>() };
            Some(Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr)).into())
        }
        libc::AF_INET6 => {
            // SAFETY: an AF_INET6 sockaddr is a sockaddr_in6.
            let v6 = unsafe { &*addr.cast::<libc::sockaddr_in6>() };
            Some(Ipv6Addr::from(v6.sin6_addr.s6_addr).into())
        }
        _ => None,
    }
}
