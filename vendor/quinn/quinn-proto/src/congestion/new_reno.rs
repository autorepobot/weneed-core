use std::any::Any;
use std::sync::Arc;

use super::{BASE_DATAGRAM_SIZE, Controller, ControllerFactory};
use crate::Instant;
use crate::connection::RttEstimator;

/// A simple, standard congestion controller
#[derive(Debug, Clone)]
pub struct NewReno {
    config: Arc<NewRenoConfig>,
    current_mtu: u64,
    /// Maximum number of bytes in flight that may be sent.
    window: u64,
    /// Slow start threshold in bytes. When the congestion window is below ssthresh, the mode is
    /// slow start and the window grows by the number of bytes acknowledged.
    ssthresh: u64,
    boundary: FlightBoundary,
    /// Bytes which had been acked by the peer since leaving slow start
    bytes_acked: u64,
}

/// A replacement controller can inherit feedback for earlier transmissions.
/// The first send may share the construction timestamp. Only an actual
/// congestion event makes that timestamp part of the excluded flight.
#[derive(Debug, Clone, Copy)]
enum FlightBoundary {
    Initial(Instant),
    Recovery(Instant),
}

impl FlightBoundary {
    fn excludes(self, sent: Instant) -> bool {
        match self {
            Self::Initial(created) => sent < created,
            Self::Recovery(start) => sent <= start,
        }
    }
}

impl NewReno {
    /// Construct a state using the given `config` and current time `now`
    pub fn new(config: Arc<NewRenoConfig>, now: Instant, current_mtu: u16) -> Self {
        Self {
            window: config.initial_window,
            ssthresh: u64::MAX,
            boundary: FlightBoundary::Initial(now),
            current_mtu: current_mtu as u64,
            config,
            bytes_acked: 0,
        }
    }

    fn minimum_window(&self) -> u64 {
        2 * self.current_mtu
    }
}

impl Controller for NewReno {
    fn on_ack(
        &mut self,
        _now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        _rtt: &RttEstimator,
    ) {
        if app_limited || self.boundary.excludes(sent) {
            return;
        }

        if self.window < self.ssthresh {
            // Slow start
            self.window += bytes;

            if self.window >= self.ssthresh {
                // Exiting slow start
                // Initialize `bytes_acked` for congestion avoidance. The idea
                // here is that any bytes over `sshthresh` will already be counted
                // towards the congestion avoidance phase - independent of when
                // how close to `sshthresh` the `window` was when switching states,
                // and independent of datagram sizes.
                self.bytes_acked = self.window - self.ssthresh;
            }
        } else {
            // Congestion avoidance
            // This implementation uses the method which does not require
            // floating point math, which also increases the window by 1 datagram
            // for every round trip.
            // This mechanism is called Appropriate Byte Counting in
            // https://tools.ietf.org/html/rfc3465
            self.bytes_acked += bytes;

            if self.bytes_acked >= self.window {
                self.bytes_acked -= self.window;
                self.window += self.current_mtu;
            }
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
        if self.boundary.excludes(sent) {
            return;
        }

        self.boundary = FlightBoundary::Recovery(now);
        self.window = (self.window as f32 * self.config.loss_reduction_factor) as u64;
        self.window = self.window.max(self.minimum_window());
        self.ssthresh = self.window;

        if is_persistent_congestion {
            self.window = self.minimum_window();
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = new_mtu as u64;
        self.window = self.window.max(self.minimum_window());
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn metrics(&self) -> super::ControllerMetrics {
        super::ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: Some(self.ssthresh),
            pacing_rate: None,
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Configuration for the `NewReno` congestion controller
#[derive(Debug, Clone)]
pub struct NewRenoConfig {
    initial_window: u64,
    loss_reduction_factor: f32,
}

impl NewRenoConfig {
    /// Default limit on the amount of outstanding data in bytes.
    ///
    /// Recommended value: `min(10 * max_datagram_size, max(2 * max_datagram_size, 14720))`
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }

    /// Reduction in congestion window when a new loss event is detected.
    pub fn loss_reduction_factor(&mut self, value: f32) -> &mut Self {
        self.loss_reduction_factor = value;
        self
    }
}

impl Default for NewRenoConfig {
    fn default() -> Self {
        Self {
            initial_window: 14720.clamp(2 * BASE_DATAGRAM_SIZE, 10 * BASE_DATAGRAM_SIZE),
            loss_reduction_factor: 0.5,
        }
    }
}

impl ControllerFactory for NewRenoConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(NewReno::new(self, now, current_mtu))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Duration;

    #[test]
    fn first_flight_and_recovery_have_distinct_time_boundaries() {
        let tick = Duration::from_micros(1);
        let earlier = Instant::now();
        let created = earlier + tick;
        let detected = created + Duration::from_millis(40);
        for sent in [created, created + tick] {
            for lost in [0, BASE_DATAGRAM_SIZE] {
                let mut cc = NewReno::new(Arc::default(), created, 1200);
                let window = cc.window();
                cc.on_congestion_event(detected, earlier, false, lost);
                assert_eq!(cc.window(), window);
                cc.on_congestion_event(detected, sent, false, lost);
                assert_eq!(cc.window(), window / 2);
                cc.on_congestion_event(detected + tick, sent, false, BASE_DATAGRAM_SIZE - lost);
                cc.on_congestion_event(detected + tick, detected, false, lost);
                assert_eq!(cc.window(), window / 2);
                cc.on_congestion_event(detected + tick * 2, detected + tick, false, lost);
                assert_eq!(cc.window(), window / 4);
            }
        }
    }

    #[test]
    fn persistent_congestion_can_collapse_the_first_flight() {
        let created = Instant::now();
        let mut cc = NewReno::new(Arc::default(), created, 1200);
        cc.on_congestion_event(
            created + Duration::from_secs(1),
            created,
            true,
            3 * BASE_DATAGRAM_SIZE,
        );
        assert_eq!(cc.window(), 2 * BASE_DATAGRAM_SIZE);
        assert_eq!(cc.metrics().ssthresh, Some(cc.initial_window() / 2));
    }
}
