// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Value-only accounting for H1 requests waiting on packet inbox capacity.
//! Waiting payloads remain in their original request futures, never here.

use weneed_reality_server_flight::CancellationToken;
use std::sync::Mutex;
use std::time::Instant;

/// The original H1 request authority, never a renewed timeout or cancel domain.
pub struct H1PacketAdmissionLifetime {
    pub deadline: Instant,
    pub forced: CancellationToken,
}

impl H1PacketAdmissionLifetime {
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.forced.is_cancelled() || Instant::now() >= self.deadline
    }
}

#[derive(Clone, Copy)]
pub struct H1PacketAdmissionContext<'a> {
    pub observation: &'a H1PacketBackpressureObserver,
    pub lifetime: &'a H1PacketAdmissionLifetime,
}

/// H1 packet-capacity waits; byte fields cover the retained payload Vec only.
/// HTTP headers, codec buffers and request futures remain in the ordinary
/// connection/request owners and are not added to these payload byte counts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H1PacketBackpressureSnapshot {
    pub waits_started: usize,
    pub waits_admitted: usize,
    pub waits_failed_or_dropped: usize,
    pub live_waiters: usize,
    pub peak_waiters: usize,
    pub live_payload_bytes: usize,
    pub peak_payload_bytes: usize,
    pub live_payload_capacity_bytes: usize,
    pub peak_payload_capacity_bytes: usize,
    pub total_wait_nanos: u128,
    pub max_wait_nanos: u128,
}

impl H1PacketBackpressureSnapshot {
    /// Every started wait has finished and relinquished its pending payload.
    #[must_use]
    pub const fn is_drained(self) -> bool {
        self.live_waiters == 0
            && self.live_payload_bytes == 0
            && self.live_payload_capacity_bytes == 0
            && self.waits_started == self.waits_admitted + self.waits_failed_or_dropped
    }
}

#[derive(Default)]
pub struct H1PacketBackpressureObserver {
    state: Mutex<H1PacketBackpressureSnapshot>,
}

impl H1PacketBackpressureObserver {
    pub fn snapshot(&self) -> H1PacketBackpressureSnapshot {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn begin(&self, payload: &[u8], capacity: usize) -> H1PacketCapacityWait<'_> {
        let started = Instant::now();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.waits_started += 1;
        state.live_waiters += 1;
        state.peak_waiters = state.peak_waiters.max(state.live_waiters);
        state.live_payload_bytes += payload.len();
        state.peak_payload_bytes = state.peak_payload_bytes.max(state.live_payload_bytes);
        state.live_payload_capacity_bytes += capacity;
        state.peak_payload_capacity_bytes = state
            .peak_payload_capacity_bytes
            .max(state.live_payload_capacity_bytes);
        H1PacketCapacityWait {
            observer: self,
            bytes: payload.len(),
            capacity,
            started,
            admitted: false,
        }
    }
}

pub struct H1PacketCapacityWait<'a> {
    observer: &'a H1PacketBackpressureObserver,
    bytes: usize,
    capacity: usize,
    started: Instant,
    admitted: bool,
}

impl H1PacketCapacityWait<'_> {
    pub fn admitted(&mut self) {
        self.admitted = true;
    }
}

impl Drop for H1PacketCapacityWait<'_> {
    fn drop(&mut self) {
        let elapsed = self.started.elapsed().as_nanos();
        let mut state = self
            .observer
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.live_waiters -= 1;
        state.live_payload_bytes -= self.bytes;
        state.live_payload_capacity_bytes -= self.capacity;
        if self.admitted {
            state.waits_admitted += 1;
        } else {
            state.waits_failed_or_dropped += 1;
        }
        state.total_wait_nanos += elapsed;
        state.max_wait_nanos = state.max_wait_nanos.max(elapsed);
    }
}
