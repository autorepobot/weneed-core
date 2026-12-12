#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Custom QUIC congestion control strategies for HTTP/3, XHTTP/H3, and Hysteria 2.
//!
//! Provides:
//! - Profiled BBR (`standard` / `conservative` / `aggressive`) with explicit initial CWND
//! - Hysteria Brutal congestion controller with 5-second sliding ACK/loss rate compensation
//!   calibrated against Quinn's `1.25 * window / rtt` pacer
//! - Dynamic congestion switching for runtime protocol negotiations (e.g. Hysteria 2 `/auth` RX)

use std::{
    any::Any,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use quinn::{
    RttEstimator,
    congestion::{
        Bbr, BbrConfig, Controller, ControllerFactory, ControllerMetrics, CubicConfig, NewRenoConfig,
    },
};

const BASE_MTU_U16: u16 = 1200;
const BASE_MTU: u64 = 1200;
const BRUTAL_SLOT_COUNT: usize = 5;
const BRUTAL_MIN_ACK_NUM: u128 = 4;
const BRUTAL_MIN_ACK_DEN: u128 = 5;
/// Exact denominator converting `(bits/sec * nanoseconds)` into Quinn's `1.25x` pacer window:
/// `8 bits/byte * (5/4 overshoot) * 1_000_000_000 ns/s = 10_000_000_000`.
const BRUTAL_WINDOW_NS_DENOM: u128 = 10_000_000_000;
const BRUTAL_MIN_SAMPLE_MTU_MULT: u64 = 10;
const BRUTAL_DEFAULT_RTT: Duration = Duration::from_millis(100);
const BRUTAL_MIN_RTT: Duration = Duration::from_millis(1);
const BRUTAL_MAX_RTT: Duration = Duration::from_secs(2);
const DEFAULT_BBR_INITIAL_PACKETS: u32 = 32;

/// Tuning profile for BBR congestion control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrProfile {
    Standard,
    Conservative,
    Aggressive,
}

/// Configuration for [`ProfiledBbr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfiledBbrConfig {
    pub profile: BbrProfile,
    pub initial_cwnd_packets: u32,
}

impl ProfiledBbrConfig {
    #[must_use]
    pub const fn new(profile: BbrProfile, initial_cwnd_packets: u32) -> Self {
        Self {
            profile,
            initial_cwnd_packets,
        }
    }

    #[must_use]
    pub fn build_controller(&self, current_mtu: u16) -> ProfiledBbr {
        let mtu = u64::from(current_mtu.max(BASE_MTU_U16));
        let packets = u64::from(self.initial_cwnd_packets.max(2));
        let initial_cwnd_bytes = packets.saturating_mul(mtu);
        let mut cfg = BbrConfig::default();
        cfg.initial_window(initial_cwnd_bytes);
        ProfiledBbr {
            inner: Bbr::new(Arc::new(cfg), current_mtu),
            profile: self.profile,
            initial_cwnd_bytes,
            current_mtu: mtu,
            persistent_congested: false,
        }
    }
}

impl Default for ProfiledBbrConfig {
    fn default() -> Self {
        Self {
            profile: BbrProfile::Standard,
            initial_cwnd_packets: DEFAULT_BBR_INITIAL_PACKETS,
        }
    }
}

impl ControllerFactory for ProfiledBbrConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(self.build_controller(current_mtu))
    }
}

/// Wrapper around Quinn's [`Bbr`] applying `Standard`, `Conservative`, or `Aggressive` bounds.
#[derive(Debug, Clone)]
pub struct ProfiledBbr {
    inner: Bbr,
    profile: BbrProfile,
    initial_cwnd_bytes: u64,
    current_mtu: u64,
    persistent_congested: bool,
}

impl Controller for ProfiledBbr {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.persistent_congested = false;
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if is_persistent_congestion {
            self.persistent_congested = true;
        }
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu.max(BASE_MTU_U16));
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let raw = self.inner.window();
        let min_window = 4 * self.current_mtu;
        match self.profile {
            BbrProfile::Standard => raw,
            BbrProfile::Conservative => {
                if raw > self.initial_cwnd_bytes {
                    self.initial_cwnd_bytes + ((raw - self.initial_cwnd_bytes) * 3) / 4
                } else {
                    (raw * 85 / 100).max(min_window).min(raw)
                }
            }
            BbrProfile::Aggressive => {
                let cap = u64::from(u32::MAX);
                if raw >= self.initial_cwnd_bytes {
                    (self.initial_cwnd_bytes + ((raw - self.initial_cwnd_bytes) * 5) / 4).min(cap)
                } else if self.persistent_congested {
                    raw.max(min_window)
                } else {
                    raw.max((self.initial_cwnd_bytes * 3 / 4).max(min_window))
                }
            }
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = self.inner.metrics();
        metrics.congestion_window = self.window();
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.initial_cwnd_bytes
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Debug)]
struct BrutalShared {
    target_bps: AtomicU64,
    disable_loss_compensation: AtomicBool,
}

/// Runtime control handle for adjusting Brutal target bitrate dynamically.
#[derive(Debug, Clone)]
pub struct BrutalHandle {
    shared: Arc<BrutalShared>,
}

impl BrutalHandle {
    /// Updates the Brutal target bitrate in bits per second.
    pub fn set_bps(&self, target_bps: u64) {
        self.shared
            .target_bps
            .store(target_bps.max(8_000), Ordering::Release);
    }

    /// Returns the currently configured Brutal target bitrate in bits per second.
    #[must_use]
    pub fn bps(&self) -> u64 {
        self.shared.target_bps.load(Ordering::Acquire)
    }

    /// Enables or disables ACK-ratio packet-loss compensation.
    pub fn set_disable_loss_compensation(&self, disabled: bool) {
        self.shared
            .disable_loss_compensation
            .store(disabled, Ordering::Release);
    }
}

/// Configuration & [`ControllerFactory`] for [`BrutalController`].
#[derive(Debug, Clone)]
pub struct BrutalConfig {
    shared: Arc<BrutalShared>,
}

impl BrutalConfig {
    #[must_use]
    pub fn new(target_bps: u64, disable_loss_compensation: bool) -> Self {
        Self {
            shared: Arc::new(BrutalShared {
                target_bps: AtomicU64::new(target_bps.max(8_000)),
                disable_loss_compensation: AtomicBool::new(disable_loss_compensation),
            }),
        }
    }

    #[must_use]
    pub fn from_mbps(up_mbps: u64, disable_loss_compensation: bool) -> Self {
        Self::new(up_mbps.saturating_mul(1_000_000), disable_loss_compensation)
    }

    #[must_use]
    pub fn handle(&self) -> BrutalHandle {
        BrutalHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    #[must_use]
    pub fn build_controller(&self, now: Instant, current_mtu: u16) -> BrutalController {
        BrutalController {
            shared: Arc::clone(&self.shared),
            epoch: now,
            last_slot_sec: 0,
            slots: [BrutalSlot::default(); BRUTAL_SLOT_COUNT],
            smoothed_rtt: BRUTAL_DEFAULT_RTT,
            has_rtt_sample: false,
            current_mtu: u64::from(current_mtu.max(BASE_MTU_U16)),
        }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(self.build_controller(now, current_mtu))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct BrutalSlot {
    sec: u64,
    ack_bytes: u64,
    loss_bytes: u64,
    valid: bool,
}

/// Hysteria Brutal congestion controller tuned for Quinn's pacer.
#[derive(Debug, Clone)]
pub struct BrutalController {
    shared: Arc<BrutalShared>,
    epoch: Instant,
    last_slot_sec: u64,
    slots: [BrutalSlot; BRUTAL_SLOT_COUNT],
    smoothed_rtt: Duration,
    has_rtt_sample: bool,
    current_mtu: u64,
}

impl BrutalController {
    /// Records an acknowledged byte batch along with a concrete smoothed RTT observation.
    pub fn record_ack_with_rtt(&mut self, now: Instant, bytes: u64, rtt: Duration) {
        let clamped_rtt = rtt.clamp(BRUTAL_MIN_RTT, BRUTAL_MAX_RTT);
        self.smoothed_rtt = if self.has_rtt_sample {
            (self.smoothed_rtt.saturating_mul(7) + clamped_rtt) / 8
        } else {
            self.has_rtt_sample = true;
            clamped_rtt
        };
        let slot = self.slot_mut(now);
        slot.ack_bytes = slot.ack_bytes.saturating_add(bytes);
    }

    fn slot_mut(&mut self, now: Instant) -> &mut BrutalSlot {
        let sec = now.saturating_duration_since(self.epoch).as_secs();
        self.last_slot_sec = self.last_slot_sec.max(sec);
        let idx = usize::try_from(sec % (BRUTAL_SLOT_COUNT as u64)).unwrap_or(0);
        let [s0, s1, s2, s3, s4] = &mut self.slots;
        let slot = match idx {
            1 => s1,
            2 => s2,
            3 => s3,
            4 => s4,
            _ => s0,
        };
        if !slot.valid || slot.sec != sec {
            *slot = BrutalSlot {
                sec,
                ack_bytes: 0,
                loss_bytes: 0,
                valid: true,
            };
        }
        slot
    }

    /// Returns `(num, den)` representing the loss-compensated ACK rate clamped to `[4/5, 1/1]`.
    #[must_use]
    fn ack_rate_ratio(&self) -> (u128, u128) {
        if self
            .shared
            .disable_loss_compensation
            .load(Ordering::Acquire)
        {
            return (1, 1);
        }
        let mut ack_total: u64 = 0;
        let mut loss_total: u64 = 0;
        for slot in &self.slots {
            if slot.valid
                && self.last_slot_sec.saturating_sub(slot.sec) < BRUTAL_SLOT_COUNT as u64
            {
                ack_total = ack_total.saturating_add(slot.ack_bytes);
                loss_total = loss_total.saturating_add(slot.loss_bytes);
            }
        }
        let total = ack_total.saturating_add(loss_total);
        if loss_total == 0 || total < BRUTAL_MIN_SAMPLE_MTU_MULT * self.current_mtu {
            (1, 1)
        } else {
            let num = u128::from(ack_total);
            let den = u128::from(total);
            if num.saturating_mul(BRUTAL_MIN_ACK_DEN) < den.saturating_mul(BRUTAL_MIN_ACK_NUM) {
                (BRUTAL_MIN_ACK_NUM, BRUTAL_MIN_ACK_DEN)
            } else {
                (num, den)
            }
        }
    }

    #[must_use]
    const fn min_window(&self) -> u64 {
        4 * self.current_mtu
    }

    #[must_use]
    fn pacing_rate_bps(&self) -> u64 {
        let target_bps = u128::from(self.shared.target_bps.load(Ordering::Acquire).max(8_000));
        let (ack_num, ack_den) = self.ack_rate_ratio();
        let bps = target_bps
            .saturating_mul(ack_den)
            .saturating_add(ack_num / 2)
            / ack_num;
        u64::try_from(bps).unwrap_or(u64::MAX)
    }
}

impl Controller for BrutalController {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, _last_packet_number: u64) {}

    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.record_ack_with_rtt(now, bytes, rtt.get());
    }

    fn on_end_acks(
        &mut self,
        _now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes > 0 {
            let slot = self.slot_mut(now);
            slot.loss_bytes = slot.loss_bytes.saturating_add(lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu.max(BASE_MTU_U16));
    }

    fn window(&self) -> u64 {
        // Quinn's pacer refills at `1.25 * window / rtt` and disables pacing when `window > u32::MAX`.
        // Dividing by 1.25 and clamping to u32::MAX preserves exact transmit bitrate pacing.
        let target_bps = u128::from(self.shared.target_bps.load(Ordering::Acquire).max(8_000));
        let (ack_num, ack_den) = self.ack_rate_ratio();
        let rtt_nanos = self.smoothed_rtt.as_nanos();
        let numer = target_bps
            .saturating_mul(ack_den)
            .saturating_mul(rtt_nanos);
        let denom = ack_num.saturating_mul(BRUTAL_WINDOW_NS_DENOM);
        let rounded = numer.saturating_add(denom / 2) / denom;
        let bounded = u64::try_from(rounded).unwrap_or(u64::MAX);
        bounded.clamp(self.min_window(), u64::from(u32::MAX))
    }

    #[allow(
        clippy::field_reassign_with_default,
        reason = "ControllerMetrics is non_exhaustive and must be initialized via Default"
    )]
    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.ssthresh = None;
        metrics.pacing_rate = Some(self.pacing_rate_bps());
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Strategy descriptor for [`SwitchableCongestionFactory`].
#[derive(Debug, Clone)]
pub enum CongestionStrategy {
    Bbr(ProfiledBbrConfig),
    Cubic { initial_cwnd_packets: Option<u32> },
    NewReno { initial_cwnd_packets: Option<u32> },
    Brutal {
        target_bps: u64,
        disable_loss_compensation: bool,
    },
}

impl CongestionStrategy {
    fn build(&self, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mtu = u64::from(current_mtu.max(BASE_MTU_U16));
        match self {
            Self::Bbr(cfg) => Box::new(cfg.build_controller(current_mtu)),
            Self::Cubic {
                initial_cwnd_packets,
            } => {
                let mut cfg = CubicConfig::default();
                if let Some(packets) = initial_cwnd_packets {
                    cfg.initial_window(u64::from((*packets).max(2)).saturating_mul(mtu));
                }
                Arc::new(cfg).build(now, current_mtu)
            }
            Self::NewReno {
                initial_cwnd_packets,
            } => {
                let mut cfg = NewRenoConfig::default();
                if let Some(packets) = initial_cwnd_packets {
                    cfg.initial_window(u64::from((*packets).max(2)).saturating_mul(mtu));
                }
                Arc::new(cfg).build(now, current_mtu)
            }
            Self::Brutal {
                target_bps,
                disable_loss_compensation,
            } => Box::new(
                BrutalConfig::new(*target_bps, *disable_loss_compensation)
                    .build_controller(now, current_mtu),
            ),
        }
    }

    /// Converts the strategy into a standalone Quinn [`ControllerFactory`] when runtime switching is not needed.
    #[must_use]
    pub fn into_factory(self) -> Arc<dyn ControllerFactory + Send + Sync> {
        match self {
            Self::Bbr(cfg) => Arc::new(cfg),
            Self::Cubic {
                initial_cwnd_packets,
            } => {
                let mut cfg = CubicConfig::default();
                if let Some(packets) = initial_cwnd_packets {
                    cfg.initial_window(u64::from(packets.max(2)).saturating_mul(BASE_MTU));
                }
                Arc::new(cfg)
            }
            Self::NewReno {
                initial_cwnd_packets,
            } => {
                let mut cfg = NewRenoConfig::default();
                if let Some(packets) = initial_cwnd_packets {
                    cfg.initial_window(u64::from(packets.max(2)).saturating_mul(BASE_MTU));
                }
                Arc::new(cfg)
            }
            Self::Brutal {
                target_bps,
                disable_loss_compensation,
            } => Arc::new(BrutalConfig::new(target_bps, disable_loss_compensation)),
        }
    }
}

struct SwitchShared {
    generation: AtomicU64,
    strategy: Mutex<CongestionStrategy>,
}

/// Handle allowing runtime congestion control switching on an active [`SwitchableCongestionFactory`].
#[derive(Clone)]
pub struct SwitchableCongestionHandle {
    shared: Arc<SwitchShared>,
}

impl SwitchableCongestionHandle {
    /// Replaces the active congestion strategy for subsequent builds and existing controllers.
    pub fn switch_to(&self, strategy: CongestionStrategy) {
        let mut guard = self
            .shared
            .strategy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = strategy;
        self.shared.generation.fetch_add(1, Ordering::Release);
    }
}

/// [`ControllerFactory`] producing controllers that can switch strategy at runtime.
pub struct SwitchableCongestionFactory {
    shared: Arc<SwitchShared>,
}

impl SwitchableCongestionFactory {
    #[must_use]
    pub fn new(initial: CongestionStrategy) -> (Arc<Self>, SwitchableCongestionHandle) {
        let shared = Arc::new(SwitchShared {
            generation: AtomicU64::new(0),
            strategy: Mutex::new(initial),
        });
        let handle = SwitchableCongestionHandle {
            shared: Arc::clone(&shared),
        };
        (Arc::new(Self { shared }), handle)
    }
}

impl ControllerFactory for SwitchableCongestionFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let generation = self.shared.generation.load(Ordering::Acquire);
        let strategy = self
            .shared
            .strategy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Box::new(SwitchableController {
            shared: Arc::clone(&self.shared),
            generation,
            current_mtu,
            inner: strategy.build(now, current_mtu),
        })
    }
}

struct SwitchableController {
    shared: Arc<SwitchShared>,
    generation: u64,
    current_mtu: u16,
    inner: Box<dyn Controller>,
}

impl SwitchableController {
    fn sync_strategy(&mut self, now: Instant) {
        let desired_gen = self.shared.generation.load(Ordering::Acquire);
        if desired_gen != self.generation {
            let strategy = self
                .shared
                .strategy
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            self.inner = strategy.build(now, self.current_mtu);
            self.generation = desired_gen;
        }
    }
}

impl Controller for SwitchableController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.sync_strategy(now);
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.sync_strategy(now);
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.sync_strategy(now);
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.sync_strategy(now);
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = new_mtu;
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        self.inner.window()
    }

    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            shared: Arc::clone(&self.shared),
            generation: self.generation,
            current_mtu: self.current_mtu,
            inner: self.inner.clone_box(),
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
    fn brutal_maintains_rate_and_compensates_loss_up_to_limit() {
        let now = Instant::now();
        let cfg = Arc::new(BrutalConfig::from_mbps(100, false));
        let handle = cfg.handle();
        let mut ctrl = cfg.build_controller(now, 1200);

        let before = ctrl.window();
        // Simulate 100ms RTT with 120KB acked and 24KB lost (ack_rate = 120 / 144 = 0.8333 > 0.8)
        let rtt = Duration::from_millis(100);
        for step in 0..10 {
            let t = now + Duration::from_millis(step * 10);
            ctrl.record_ack_with_rtt(t, 12_000, rtt);
        }
        ctrl.on_congestion_event(now + Duration::from_millis(100), now, false, 24_000);
        let compensated = ctrl.window();
        // 100 Mbps = 12.5 MB/s; with ack_rate = 5/6, effective = 15 MB/s; window = 15MB/s * 0.1s / 1.25 = 1.2MB
        assert!(compensated > before, "expected compensated window {compensated} > {before}");
        assert!(
            (1_150_000..=1_250_000).contains(&compensated),
            "unexpected Brutal compensated window {compensated}"
        );

        // Heavy loss (50%) must still be capped at MIN_ACK_RATE = 0.8 (1.25x boost).
        ctrl.on_congestion_event(now + Duration::from_millis(200), now, false, 200_000);
        let capped = ctrl.window();
        // 12.5 MB/s / 0.8 = 15.625 MB/s -> * 0.1 / 1.25 = 1.25 MB
        assert!(
            (1_200_000..=1_260_000).contains(&capped),
            "expected loss boost cap around 1.25 MB, got {capped}"
        );
        assert_eq!(ctrl.metrics().pacing_rate, Some(125_000_000));

        // Disabling loss compensation drops effective pacing back to exact target bitrate (1.0 MB).
        handle.set_disable_loss_compensation(true);
        let uncompensated = ctrl.window();
        assert!(
            (980_000..=1_020_000).contains(&uncompensated),
            "expected uncompensated window ~1 MB, got {uncompensated}"
        );

        // Runtime bitrate update scales window down cleanly.
        handle.set_bps(25_000_000);
        let scaled = ctrl.window();
        assert!((240_000..=260_000).contains(&scaled), "got {scaled}");
    }

    #[test]
    fn bbr_profiles_differentiate_bounds_and_initial_cwnd() {
        let now = Instant::now();
        let mut std_ctrl = Arc::new(ProfiledBbrConfig::new(BbrProfile::Standard, 48)).build(now, 1200);
        let mut cons_ctrl = Arc::new(ProfiledBbrConfig::new(BbrProfile::Conservative, 48)).build(now, 1200);
        let mut aggr_ctrl = Arc::new(ProfiledBbrConfig::new(BbrProfile::Aggressive, 48)).build(now, 1200);

        assert_eq!(std_ctrl.initial_window(), 48 * 1200);
        assert_eq!(cons_ctrl.initial_window(), 48 * 1200);
        assert_eq!(aggr_ctrl.initial_window(), 48 * 1200);

        // Apply non-persistent congestion event and verify Aggressive keeps >= Standard >= Conservative
        std_ctrl.on_congestion_event(now + Duration::from_millis(20), now, false, 12_000);
        cons_ctrl.on_congestion_event(now + Duration::from_millis(20), now, false, 12_000);
        aggr_ctrl.on_congestion_event(now + Duration::from_millis(20), now, false, 12_000);

        assert!(aggr_ctrl.window() >= std_ctrl.window());
        assert!(std_ctrl.window() >= cons_ctrl.window());
    }

    #[test]
    fn switchable_factory_switches_from_bbr_to_brutal_dynamically() {
        let now = Instant::now();
        let (factory, handle) =
            SwitchableCongestionFactory::new(CongestionStrategy::Bbr(ProfiledBbrConfig::default()));
        let mut ctrl = factory.build(now, 1200);
        assert_eq!(ctrl.initial_window(), 32 * 1200);

        handle.switch_to(CongestionStrategy::Brutal {
            target_bps: 80_000_000,
            disable_loss_compensation: false,
        });
        ctrl.on_sent(now + Duration::from_millis(10), 1200, 1);
        // 80 Mbps at default 100ms RTT -> 10MB/s * 0.1s / 1.25 = 800_000; pacing_rate = 80_000_000 bps
        assert_eq!(ctrl.window(), 800_000);
        assert_eq!(ctrl.metrics().pacing_rate, Some(80_000_000));
    }
}
