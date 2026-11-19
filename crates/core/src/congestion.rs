//! Congestion control choices for QUIC connections.

use std::any::Any;
use std::sync::Arc;
use std::time::Instant;

use iroh::endpoint::{Controller, ControllerFactory, QuicTransportConfig};
use noq_proto::congestion::{Bbr3Config, CubicConfig};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Congestion {
    /// A fixed window that ignores loss, leaving congestion control to the traffic
    /// inside (tunneled TCP), like WireGuard. Fits tun connections only: their
    /// datagrams are never retransmitted.
    #[default]
    Fixed,
    /// Loss-based, the QUIC default.
    Cubic,
    /// Model-based; doesn't back off on random loss.
    Bbr,
}

/// Window of [`Congestion::Fixed`]: enough for a few Gbit/s at typical WAN RTTs.
pub const FIXED_WINDOW: u64 = 8 * 1024 * 1024;

impl Congestion {
    pub fn factory(self) -> Arc<dyn ControllerFactory + Send + Sync> {
        match self {
            Congestion::Fixed => Arc::new(Fixed(FIXED_WINDOW)),
            Congestion::Cubic => Arc::new(CubicConfig::default()),
            Congestion::Bbr => Arc::new(Bbr3Config::default()),
        }
    }

    /// iroh's default transport settings with this congestion controller.
    pub fn transport_config(self) -> QuicTransportConfig {
        QuicTransportConfig::builder()
            .congestion_controller_factory(self.factory())
            .build()
    }
}

#[derive(Debug, Clone)]
struct Fixed(u64);

impl ControllerFactory for Fixed {
    fn build(self: Arc<Self>, _now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
        Box::new((*self).clone())
    }
}

impl Controller for Fixed {
    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _is_ecn: bool,
        _lost_bytes: u64,
        _largest_lost_pn: u64,
    ) {
    }

    fn on_mtu_update(&mut self, _new_mtu: u16) {}

    fn window(&self) -> u64 {
        self.0
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.0
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_window_ignores_loss() {
        let mut controller = Congestion::Fixed.factory().build(Instant::now(), 1200);
        assert_eq!(controller.initial_window(), FIXED_WINDOW);
        let now = Instant::now();
        controller.on_congestion_event(now, now, true, false, 1_000_000, 10);
        controller.on_mtu_update(1400);
        assert_eq!(controller.window(), FIXED_WINDOW);
    }

    #[test]
    fn config_names() {
        #[derive(Deserialize)]
        struct T {
            c: Congestion,
        }
        let parse = |s: &str| toml::from_str::<T>(&format!("c = \"{s}\"")).map(|t| t.c);
        assert_eq!(parse("fixed").unwrap(), Congestion::Fixed);
        assert_eq!(parse("cubic").unwrap(), Congestion::Cubic);
        assert_eq!(parse("bbr").unwrap(), Congestion::Bbr);
        assert!(parse("reno").is_err());
        assert_eq!(Congestion::default(), Congestion::Fixed);
    }
}
