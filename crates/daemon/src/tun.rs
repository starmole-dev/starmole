//! The tun device and its engine, brought up and down at runtime.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};

use anyhow::{Context, Result};
use iroh::EndpointId;
use tailormesh_core::addr::overlay_addr;
use tailormesh_core::config::Config;
use tailormesh_core::policy::Policy;
use tailormesh_proto_tun::device::{self, Device, DeviceConfig};
use tailormesh_proto_tun::engine::{Engine, EngineConfig};
use tailormesh_proto_tun::{ALPN, TunServer};

use crate::Inner;
use crate::ipc::{TunLink, TunRoute, TunStatus};

pub(crate) const DEVICE_NAME: &str = "x0";

struct Running {
    engine: Arc<Engine>,
    device: Device,
    overlay: Ipv6Addr,
    ipv4: Option<Ipv4Addr>,
}

#[derive(Default)]
pub(crate) struct Tun {
    pub(crate) server: TunServer,
    running: Mutex<Option<Running>>,
}

impl Tun {
    /// Brings the device up with `config`, restarting it if it's already up.
    pub(crate) fn up(
        &self,
        config: &Config,
        me: EndpointId,
        policy: Arc<dyn Policy>,
        own_udp_ports: Vec<u16>,
        inner: Weak<Inner>,
    ) -> Result<()> {
        self.down();
        let net = config
            .network
            .id
            .context("the tun device needs [network] id in config.toml")?;
        let overlay = overlay_addr(&net, &me);
        let ipv4 = config.tun.ipv4;
        let (device, from_device, to_device) = device::open(&DeviceConfig {
            name: DEVICE_NAME.into(),
            overlay,
            ipv4,
        })?;
        let engine = Engine::start(
            EngineConfig {
                me,
                overlay,
                ipv4,
                peers: config
                    .peers
                    .iter()
                    .map(|p| (p.node, overlay_addr(&net, &p.node), p.ipv4))
                    .collect(),
                exposed: config.expose.routes.clone(),
                accept_routes: config.tun.accept_routes,
                policy,
                dialer: Arc::new(move |peer| {
                    let inner = inner.clone();
                    Box::pin(async move {
                        let inner = inner.upgrade().context("daemon stopped")?;
                        inner.connection(peer, ALPN).await
                    })
                }),
                on_route: device::kernel_routes(device.index, ipv4)?,
                max_datagram: None,
                own_udp_ports,
            },
            from_device,
            to_device,
        );
        self.server.set(Some(engine.clone()));
        engine.connect_peers();
        tracing::info!(device = DEVICE_NAME, %overlay, ?ipv4, "tun up");
        *self.lock() = Some(Running {
            engine,
            device,
            overlay,
            ipv4,
        });
        Ok(())
    }

    pub(crate) fn down(&self) {
        if let Some(running) = self.lock().take() {
            self.server.set(None);
            running.engine.shutdown();
            tracing::info!(device = %running.device.name, "tun down");
        }
    }

    pub(crate) fn is_up(&self) -> bool {
        self.lock().is_some()
    }

    pub(crate) fn status(&self, name_of: impl Fn(EndpointId) -> String) -> Option<TunStatus> {
        let running = self.lock();
        let running = running.as_ref()?;
        let counters = &running.engine.counters;
        let dropped = [
            &counters.dropped_no_route,
            &counters.dropped_source,
            &counters.dropped_destination,
            &counters.dropped_send,
            &counters.dropped_loop,
        ]
        .iter()
        .map(|c| c.load(Ordering::Relaxed))
        .sum();
        Some(TunStatus {
            device: running.device.name.clone(),
            overlay: running.overlay,
            ipv4: running.ipv4,
            routes: running
                .engine
                .routes()
                .into_iter()
                .map(|(net, peer)| TunRoute {
                    net,
                    peer: name_of(peer),
                })
                .collect(),
            links: running
                .engine
                .links()
                .into_iter()
                .map(|link| TunLink {
                    peer: name_of(link.peer),
                    max_datagram: link.max_datagram,
                    quic_datagrams: link.quic_datagrams,
                    path: link.path,
                })
                .collect(),
            tx_packets: counters.tx_packets.load(Ordering::Relaxed),
            tx_datagrams: counters.tx_datagrams.load(Ordering::Relaxed),
            tx_fragmented: counters.tx_fragmented.load(Ordering::Relaxed),
            rx_packets: counters.rx_packets.load(Ordering::Relaxed),
            dropped,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Running>> {
        self.running.lock().expect("tun lock")
    }
}
