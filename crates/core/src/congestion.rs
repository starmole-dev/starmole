//! Congestion control choices for QUIC connections.

use std::any::Any;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use iroh::endpoint::{
    Controller, ControllerFactory, ControllerMetrics, QuicTransportConfig,
    QuicTransportConfigBuilder, RttEstimator,
};
use noq_proto::congestion::{Bbr3Config, CubicConfig};
use serde::Deserialize;

use crate::limits;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Congestion {
    /// A fixed window that ignores loss, leaving congestion control to the traffic
    /// inside (tunneled TCP), like WireGuard. Fits tun connections only: their
    /// datagrams are never retransmitted.
    #[default]
    Fixed,
    /// Loss-based, the QUIC default, see [`Forgiving`].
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
            Congestion::Cubic => Arc::new(ForgivingConfig),
            Congestion::Bbr => Arc::new(Bbr3Config::default()),
        }
    }

    /// Transport settings for dialing, see [`limits::dialed`], with this congestion
    /// controller.
    pub fn transport_config(self) -> QuicTransportConfig {
        self.build(limits::dialed())
    }

    /// `config` with this congestion controller.
    pub fn build(self, config: QuicTransportConfigBuilder) -> QuicTransportConfig {
        config.congestion_controller_factory(self.factory()).build()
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

/// Cubic, except that losing a few control packets while little else is sent doesn't count
/// as congestion. A download's acknowledgements and window updates go out from the side that
/// barely sends, and one lost update would end slow start there, at a window of 10 packets. The
/// next upload on the connection then takes 10 seconds and more to get up to speed.
#[derive(Debug)]
struct Forgiving {
    cubic: Box<dyn Controller>,
    /// Since when more than half of the window has been in use.
    filled_since: Option<Instant>,
    /// The last loss was let pass, so there's nothing to take back if it wasn't one.
    forgave: bool,
}

#[derive(Debug)]
struct ForgivingConfig;

/// A path probe, which is padded to 1200 bytes, and a few updates. Less than a full packet
/// of data on most paths.
const CONTROL_BYTES: u64 = 1300;

impl ControllerFactory for ForgivingConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Forgiving {
            cubic: Arc::new(CubicConfig::default()).build(now, current_mtu),
            filled_since: None,
            forgave: false,
        })
    }
}

impl Controller for Forgiving {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        pn: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.cubic.on_ack(now, sent, bytes, pn, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.cubic
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        if in_flight > self.cubic.window() / 2 {
            self.filled_since.get_or_insert(now);
        } else {
            self.filled_since = None;
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        is_ecn: bool,
        lost_bytes: u64,
        largest_lost_pn: u64,
    ) {
        let idle = self.filled_since.is_none_or(|since| sent < since);
        if idle && lost_bytes <= CONTROL_BYTES && !is_persistent_congestion && !is_ecn {
            self.forgave = true;
            return;
        }
        self.forgave = false;
        self.cubic.on_congestion_event(
            now,
            sent,
            is_persistent_congestion,
            is_ecn,
            lost_bytes,
            largest_lost_pn,
        );
    }

    fn on_spurious_congestion_event(&mut self) {
        if !std::mem::take(&mut self.forgave) {
            self.cubic.on_spurious_congestion_event();
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.cubic.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        self.cubic.window()
    }

    fn metrics(&self) -> ControllerMetrics {
        self.cubic.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            cubic: self.cubic.clone_box(),
            filled_since: self.filled_since,
            forgave: self.forgave,
        })
    }

    fn initial_window(&self) -> u64 {
        self.cubic.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Congestion control for an accepted connection, picked once its handshake names the
/// ALPN. The server config, controller included, is fixed when the first packet arrives,
/// but a post-quantum ClientHello spans several packets, so the ALPN can't be read from
/// it. Controllers start as [`Congestion::Cubic`], the QUIC default, and switch to the
/// choice on their next event after [`Deferred::choose`].
#[derive(Debug, Default, Clone)]
pub struct Deferred(Arc<OnceLock<Congestion>>);

impl Deferred {
    /// A stranger's transport settings, see [`limits`], with controllers from this.
    pub fn transport_config(&self) -> QuicTransportConfig {
        limits::stranger()
            .congestion_controller_factory(Arc::new(self.clone()))
            .build()
    }

    /// Switches the connection's controllers to `congestion`. Only the first choice counts.
    pub fn choose(&self, congestion: Congestion) {
        let _ = self.0.set(congestion);
    }
}

impl ControllerFactory for Deferred {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let chosen = self.0.get().copied();
        let inner = chosen
            .unwrap_or(Congestion::Cubic)
            .factory()
            .build(now, current_mtu);
        Box::new(DeferredController {
            choice: (*self).clone(),
            chosen: chosen.is_some(),
            inner,
            mtu: current_mtu,
        })
    }
}

#[derive(Debug)]
struct DeferredController {
    choice: Deferred,
    chosen: bool,
    inner: Box<dyn Controller>,
    mtu: u16,
}

impl DeferredController {
    /// Swaps in the chosen controller, if there's a choice it doesn't have yet.
    fn settle(&mut self, now: Instant) {
        if !self.chosen
            && let Some(congestion) = self.choice.0.get()
        {
            self.inner = congestion.factory().build(now, self.mtu);
            self.chosen = true;
        }
    }
}

impl Controller for DeferredController {
    fn on_sent(&mut self, now: Instant, bytes: u64, largest_pn: u64) {
        self.settle(now);
        self.inner.on_sent(now, bytes, largest_pn);
    }

    fn on_packet_sent(&mut self, now: Instant, bytes: u16, pn: u64) {
        self.settle(now);
        self.inner.on_packet_sent(now, bytes, pn);
    }

    fn on_cwnd_limited(&mut self) {
        self.inner.on_cwnd_limited();
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        pn: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.settle(now);
        self.inner.on_ack(now, sent, bytes, pn, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.settle(now);
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        is_ecn: bool,
        lost_bytes: u64,
        largest_lost_pn: u64,
    ) {
        self.settle(now);
        self.inner.on_congestion_event(
            now,
            sent,
            is_persistent_congestion,
            is_ecn,
            lost_bytes,
            largest_lost_pn,
        );
    }

    fn on_packet_lost(&mut self, lost_bytes: u16, pn: u64, now: Instant) {
        self.settle(now);
        self.inner.on_packet_lost(lost_bytes, pn, now);
    }

    fn on_spurious_congestion_event(&mut self) {
        self.inner.on_spurious_congestion_event();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.inner.on_mtu_update(new_mtu);
    }

    fn on_ack_frequency_update(
        &mut self,
        ack_eliciting_threshold: u64,
        requested_max_ack_delay: Duration,
    ) {
        self.inner
            .on_ack_frequency_update(ack_eliciting_threshold, requested_max_ack_delay);
    }

    fn window(&self) -> u64 {
        self.inner.window()
    }

    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            choice: self.choice.clone(),
            chosen: self.chosen,
            inner: self.inner.clone_box(),
            mtu: self.mtu,
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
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

    fn cubic() -> (Box<dyn Controller>, Instant) {
        let now = Instant::now();
        (Congestion::Cubic.factory().build(now, 1452), now)
    }

    #[test]
    fn a_lost_window_update_leaves_cubic_alone() {
        let (mut controller, start) = cubic();
        let state = |c: &dyn Controller| (c.window(), c.metrics().ssthresh);
        let before = state(&*controller);
        let later = start + Duration::from_millis(100);
        controller.on_end_acks(later, 200, true, Some(5));
        controller.on_congestion_event(later, start, false, false, 46, 2);
        controller.on_congestion_event(later, start, false, false, 1200, 3);
        // Also when an upload has just filled the window.
        controller.on_end_acks(later, before.0, false, Some(6));
        controller.on_congestion_event(later, start, false, false, 135, 4);
        assert_eq!(state(&*controller), before);
        controller.on_spurious_congestion_event();
        assert_eq!(state(&*controller), before);
    }

    #[test]
    fn cubic_backs_off_when_it_should() {
        let lose = |in_flight, lost_bytes, persistent, ecn| {
            let (mut controller, start) = cubic();
            let before = controller.window();
            controller.on_end_acks(start, in_flight, false, Some(5));
            let later = start + Duration::from_millis(100);
            controller.on_congestion_event(later, start, persistent, ecn, lost_bytes, 2);
            controller.window() < before
        };
        assert!(lose(200, 1452, false, false), "a full packet");
        assert!(lose(12_000, 46, false, false), "window in use");
        assert!(lose(200, 46, true, false), "nothing gets through");
        assert!(lose(200, 0, false, true), "marked by the network");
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

    #[test]
    fn deferred_runs_cubic_until_chosen_then_switches() {
        let deferred = Deferred::default();
        let factory: Arc<dyn ControllerFactory> = Arc::new(deferred.clone());
        let mut controller = factory.clone().build(Instant::now(), 1200);
        assert!(controller.window() < FIXED_WINDOW);

        deferred.choose(Congestion::Fixed);
        controller.on_sent(Instant::now(), 1200, 0);
        assert_eq!(controller.window(), FIXED_WINDOW);
        assert_eq!(factory.build(Instant::now(), 1200).window(), FIXED_WINDOW);
    }

    #[test]
    fn deferred_keeps_its_first_choice() {
        let deferred = Deferred::default();
        deferred.choose(Congestion::Fixed);
        deferred.choose(Congestion::Cubic);
        let controller = Arc::new(deferred).build(Instant::now(), 1200);
        assert_eq!(controller.window(), FIXED_WINDOW);
    }
}
