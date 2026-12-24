//! The tun device and its engine, brought up and down at runtime.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use ipnet::IpNet;
use iroh::EndpointId;
use starmole_core::addr::overlay_addr;
use starmole_core::config::AcceptRoutes;
use starmole_proto_tun::device::{self, Device, DeviceConfig};
use starmole_proto_tun::engine::{Engine, EngineConfig, Peer};
use starmole_proto_tun::{ALPN, TunServer};

use crate::Inner;
use crate::ipc::{TunLink, TunRoute, TunStatus};

/// macOS only allows `utunN` names and picks one itself.
const DEVICE_NAME: Option<&str> = if cfg!(target_os = "macos") {
    None
} else {
    Some("starmole0")
};

struct Running {
    engine: Arc<Engine>,
    device: Device,
    settings: Settings,
}

/// What the device and engine were started with; a change needs a restart.
#[derive(Debug, PartialEq, Eq)]
struct Settings {
    overlay: Ipv6Addr,
    ipv4: Option<Ipv4Addr>,
    exposed: Vec<IpNet>,
    accept_routes: AcceptRoutes,
}

#[derive(Default)]
pub(crate) struct Tun {
    pub(crate) server: TunServer,
    running: Mutex<Option<Running>>,
    /// Held while bringing the device up or down.
    changing: tokio::sync::Mutex<()>,
}

impl Tun {
    /// Brings the device up with the daemon's config. If it is already up with the same
    /// settings, only its peers are updated; otherwise it is restarted. The IPv4 address
    /// comes from `[tun]`, or else from this node's certificate.
    pub(crate) async fn up(&self, daemon: &Inner) -> Result<()> {
        let _changing = self.changing.lock().await;
        let settings = {
            let config = daemon.config.read().expect("config lock poisoned");
            let net = config
                .network
                .id
                .context("the tun device needs [network] id in config.toml")?;
            Settings {
                overlay: overlay_addr(&net, &daemon.endpoint.id()),
                ipv4: config.tun.ipv4.or_else(|| daemon.own_member()?.ipv4),
                exposed: config.expose.routes.clone(),
                accept_routes: config.tun.accept_routes.clone(),
            }
        };
        let unchanged = self
            .lock()
            .as_ref()
            .is_some_and(|running| running.settings == settings);
        if unchanged {
            let peers = daemon.tun_peers(&daemon.config.read().expect("config lock poisoned"));
            self.set_peers(peers);
            return Ok(());
        }
        self.stop().await;

        let config = daemon.config.read().expect("config lock poisoned");
        for warning in daemon.exposed_route_warnings(&config) {
            tracing::warn!("{warning}");
        }
        let me = daemon.endpoint.id();
        let (overlay, ipv4) = (settings.overlay, settings.ipv4);
        let own_udp_ports = daemon
            .endpoint
            .bound_sockets()
            .iter()
            .map(|a| a.port())
            .collect();
        let inner = daemon.this.clone();
        let (device, from_device, to_device) = device::open(&DeviceConfig {
            name: DEVICE_NAME.map(String::from),
            overlay,
            ipv4,
        })?;
        let device_name = device.name.clone();
        let engine = Engine::start(
            EngineConfig {
                me,
                overlay,
                ipv4,
                peers: Vec::new(),
                exposed: settings.exposed.clone(),
                accept_routes: settings.accept_routes.clone(),
                connected: Arc::new(move || device::connected_networks(&device_name)),
                policy: daemon.policy.clone(),
                dialer: Arc::new(move |peer| {
                    let inner = inner.clone();
                    Box::pin(async move {
                        let inner = inner.upgrade().context("daemon stopped")?;
                        inner.connection(peer, ALPN).await
                    })
                }),
                on_route: device::kernel_routes(&device, ipv4)?,
                max_datagram: None,
                own_udp_ports,
            },
            from_device,
            to_device,
        );
        drop(config);
        self.server.set(Some(engine.clone()));
        tracing::info!(device = %device.name, %overlay, ?ipv4, "tun up");
        *self.lock() = Some(Running {
            engine,
            device,
            settings,
        });
        // Peers are set once the device counts as up, so a certificate change from here on
        // reaches it through `set_peers` too.
        let peers = daemon.tun_peers(&daemon.config.read().expect("config lock poisoned"));
        self.set_peers(peers);
        Ok(())
    }

    /// Replaces the peers the running device routes to, and dials new ones.
    pub(crate) fn set_peers(&self, peers: Vec<Peer>) {
        if let Some(running) = self.lock().as_ref() {
            running.engine.set_peers(peers);
            running.engine.connect_peers();
        }
    }

    /// Whether a peer the device routes to may no longer use it. See [`Engine::rights_ended`].
    pub(crate) fn rights_ended(&self) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|running| running.engine.rights_ended())
    }

    pub(crate) async fn down(&self) {
        let _changing = self.changing.lock().await;
        self.stop().await;
    }

    /// Takes the device down and waits until it is gone.
    async fn stop(&self) {
        let Some(running) = self.lock().take() else {
            return;
        };
        self.server.set(None);
        running.engine.shutdown();
        let name = running.device.name.clone();
        running.device.close().await;
        tracing::info!(device = %name, "tun down");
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
        ]
        .iter()
        .map(|c| c.load(Ordering::Relaxed))
        .sum();
        Some(TunStatus {
            device: running.device.name.clone(),
            overlay: running.settings.overlay,
            ipv4: running.settings.ipv4,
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

    /// See [`Status::tun_looped`](crate::ipc::Status::tun_looped).
    pub(crate) fn looped(&self) -> u64 {
        self.lock().as_ref().map_or(0, |running| {
            running.engine.counters.dropped_loop.load(Ordering::Relaxed)
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Running>> {
        self.running.lock().expect("tun lock")
    }
}
