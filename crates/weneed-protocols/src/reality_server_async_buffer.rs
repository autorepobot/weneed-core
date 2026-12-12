// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Numeric accounting for publicly owned handshake buffers. Rustls private
//! capacities remain unobserved; derived wire bounds are named as bounds.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RealityHandshakeBufferSnapshot {
    pub client_wire_bytes: usize,
    pub client_wire_peak: usize,
    pub client_wire_capacity: usize,
    pub client_wire_capacity_peak: usize,
    pub target_replay_bytes: usize,
    pub target_replay_peak: usize,
    pub observed_target_bytes_peak: usize,
    pub observed_target_records_peak: usize,
    pub preview_wire_peak: usize,
    pub preview_capacity_peak: usize,
    pub shaped_encrypted_bytes_peak: usize,
    pub shaped_tls_output_bound_peak: usize,
    pub rustls_capacity_unobserved: bool,
}

#[derive(Default)]
pub struct RealityHandshakeBufferState {
    client_wire_bytes: AtomicUsize,
    client_wire_peak: AtomicUsize,
    client_wire_capacity: AtomicUsize,
    client_wire_capacity_peak: AtomicUsize,
    target_replay_bytes: AtomicUsize,
    target_replay_peak: AtomicUsize,
    observed_target_bytes_peak: AtomicUsize,
    observed_target_records_peak: AtomicUsize,
    preview_wire_peak: AtomicUsize,
    preview_capacity_peak: AtomicUsize,
    shaped_encrypted_bytes_peak: AtomicUsize,
    shaped_tls_output_bound_peak: AtomicUsize,
}

impl RealityHandshakeBufferState {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn snapshot(&self) -> RealityHandshakeBufferSnapshot {
        RealityHandshakeBufferSnapshot {
            client_wire_bytes: self.client_wire_bytes.load(Ordering::Acquire),
            client_wire_peak: self.client_wire_peak.load(Ordering::Acquire),
            client_wire_capacity: self.client_wire_capacity.load(Ordering::Acquire),
            client_wire_capacity_peak: self.client_wire_capacity_peak.load(Ordering::Acquire),
            target_replay_bytes: self.target_replay_bytes.load(Ordering::Acquire),
            target_replay_peak: self.target_replay_peak.load(Ordering::Acquire),
            observed_target_bytes_peak: self.observed_target_bytes_peak.load(Ordering::Acquire),
            observed_target_records_peak: self.observed_target_records_peak.load(Ordering::Acquire),
            preview_wire_peak: self.preview_wire_peak.load(Ordering::Acquire),
            preview_capacity_peak: self.preview_capacity_peak.load(Ordering::Acquire),
            shaped_encrypted_bytes_peak: self.shaped_encrypted_bytes_peak.load(Ordering::Acquire),
            shaped_tls_output_bound_peak: self.shaped_tls_output_bound_peak.load(Ordering::Acquire),
            rustls_capacity_unobserved: true,
        }
    }

    pub fn preview(&self, wire_bytes: usize, wire_capacity: usize) {
        self.preview_wire_peak.fetch_max(wire_bytes, Ordering::AcqRel);
        self.preview_capacity_peak.fetch_max(wire_capacity, Ordering::AcqRel);
    }

    pub fn shaped(&self, encrypted_bytes: usize) {
        self.shaped_encrypted_bytes_peak.fetch_max(encrypted_bytes, Ordering::AcqRel);
        // The extra 1280B local ServerHello and 6B CCS are a source-level
        // envelope, not a peek into the private output buffer.
        self.shaped_tls_output_bound_peak.fetch_max(encrypted_bytes + 1286, Ordering::AcqRel);
    }

    /// Per-connection maxima of actual successful socket reads and observer
    /// completed records. They do not count the target's generated/written
    /// total and are distinct from aggregate owned replay gauges.
    pub fn observed_target(&self, bytes: usize, completed_records: usize) {
        self.observed_target_bytes_peak.fetch_max(bytes, Ordering::AcqRel);
        self.observed_target_records_peak.fetch_max(completed_records, Ordering::AcqRel);
    }
}

#[derive(Clone, Copy)]
pub enum BufferKind { ClientWire, TargetReplay }

pub struct BufferLease {
    state: Arc<RealityHandshakeBufferState>,
    kind: BufferKind,
    bytes: usize,
    capacity: usize,
}

impl BufferLease {
    pub fn new(state: &Arc<RealityHandshakeBufferState>, kind: BufferKind) -> Self {
        Self { state: Arc::clone(state), kind, bytes: 0, capacity: 0 }
    }

    pub fn set(&mut self, bytes: usize, capacity: usize) {
        let (current, peak) = match self.kind {
            BufferKind::ClientWire => (&self.state.client_wire_bytes, &self.state.client_wire_peak),
            BufferKind::TargetReplay => (&self.state.target_replay_bytes, &self.state.target_replay_peak),
        };
        replace_gauge(current, peak, self.bytes, bytes);
        if matches!(self.kind, BufferKind::ClientWire) {
            replace_gauge(&self.state.client_wire_capacity, &self.state.client_wire_capacity_peak,
                self.capacity, capacity);
        }
        self.bytes = bytes;
        self.capacity = capacity;
    }

    #[must_use]
    pub fn state(&self) -> &Arc<RealityHandshakeBufferState> { &self.state }
}

fn replace_gauge(current: &AtomicUsize, peak: &AtomicUsize, old: usize, new: usize) {
    if new >= old {
        let value = current.fetch_add(new - old, Ordering::AcqRel) + new - old;
        peak.fetch_max(value, Ordering::AcqRel);
    } else {
        current.fetch_sub(old - new, Ordering::AcqRel);
    }
}

impl Drop for BufferLease {
    fn drop(&mut self) { self.set(0, 0); }
}

/// Carries the actual Vec and its accounting lease across pure worker jobs.
pub struct OwnedClientWire {
    bytes: Vec<u8>,
    lease: BufferLease,
}

impl OwnedClientWire {
    #[must_use]
    pub fn new(bytes: Vec<u8>, mut lease: BufferLease) -> Self {
        lease.set(bytes.len(), bytes.capacity());
        Self { bytes, lease }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] { &self.bytes }

    #[must_use]
    pub fn state(&self) -> &Arc<RealityHandshakeBufferState> { self.lease.state() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_wire_move_and_drop_preserve_current_and_peak() {
        let state = RealityHandshakeBufferState::new();
        let mut lease = BufferLease::new(&state, BufferKind::ClientWire);
        lease.set(5, 0);
        let wire = OwnedClientWire::new(vec![0; 17], lease);
        assert_eq!(state.snapshot().client_wire_bytes, 17);
        let moved = wire;
        assert_eq!(state.snapshot().client_wire_bytes, 17);
        drop(moved);
        let result = state.snapshot();
        assert_eq!(result.client_wire_bytes, 0);
        assert_eq!(result.client_wire_capacity, 0);
        assert_eq!(result.client_wire_peak, 17);
        assert!(result.rustls_capacity_unobserved);
    }
}
