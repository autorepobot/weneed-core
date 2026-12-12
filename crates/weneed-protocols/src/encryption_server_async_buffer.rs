// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual-capacity registration for the async VLESS Encryption server driver
//! (independent review R2, batch contract §3.2). Every driver-owned
//! allocation is leased at its real `Vec`/`VecDeque` capacity and classified
//! by owner lifetime: handshake/header buffers are connection-temporary,
//! fill/facade/codec state lives exactly as long as its session half. The
//! service-level ticket/replay cache stays owned by `ServerEncryptionRuntime`
//! and is named in the snapshot instead of being gauge-registered per
//! connection (§3.3: it need not masquerade as zero; the Core-stop owner
//! recycles it).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Terminal numeric view of the Encryption server buffer registration.
/// Current values must converge to zero once every connection owner drops;
/// peaks keep the observed high water for boundedness audits.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EncryptionServerBufferSnapshot {
    /// Live/peak actual heap capacity of connection-temporary handshake
    /// reads (IV+relays, ticket/PFS ciphertext, padding body), response flight
    /// and schedule, pending record material, and expired-ticket rejection.
    pub handshake_capacity: usize,
    pub handshake_capacity_peak: usize,
    /// Live/peak actual heap capacity of the decrypted header accumulation,
    /// owned by the session (as uplink prefix) until the relay ends.
    pub header_capacity: usize,
    pub header_capacity_peak: usize,
    /// Live/peak actual capacity of the per-session socket fill buffer.
    pub fill_capacity: usize,
    pub fill_capacity_peak: usize,
    /// Live/peak queued ciphertext bytes in the read/write facades.
    pub facade_bytes: usize,
    pub facade_bytes_peak: usize,
    /// Live/peak actual capacity of the read/write facade queues.
    pub facade_capacity: usize,
    pub facade_capacity_peak: usize,
    /// Live/peak actual capacity of record-codec state (inbound wire,
    /// decrypted plaintext, outbound prefix, pending record buffers).
    pub codec_capacity: usize,
    pub codec_capacity_peak: usize,
    /// The ticket/replay cache is service-level: owned by the shared
    /// `ServerEncryptionRuntime`, recycled with it at Core stop. Named here
    /// so the per-connection gauges above stay honestly scoped.
    pub ticket_cache_service_owned: bool,
}

#[derive(Default)]
struct CapacityPair {
    current: AtomicUsize,
    peak: AtomicUsize,
}

impl CapacityPair {
    fn replace(&self, old: usize, new: usize) {
        if new >= old {
            let value = self.current.fetch_add(new - old, Ordering::AcqRel) + (new - old);
            self.peak.fetch_max(value, Ordering::AcqRel);
        } else {
            self.current.fetch_sub(old - new, Ordering::AcqRel);
        }
    }

    fn get(&self) -> usize {
        self.current.load(Ordering::Acquire)
    }

    fn get_peak(&self) -> usize {
        self.peak.load(Ordering::Acquire)
    }
}

/// Numeric registration shared by every encrypted session of one raw async
/// server generation. The state owns only numbers, never a buffer.
#[derive(Default)]
pub struct EncryptionServerBufferState {
    handshake_capacity: CapacityPair,
    header_capacity: CapacityPair,
    fill_capacity: CapacityPair,
    facade_bytes: CapacityPair,
    facade_capacity: CapacityPair,
    codec_capacity: CapacityPair,
}

impl EncryptionServerBufferState {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn snapshot(&self) -> EncryptionServerBufferSnapshot {
        EncryptionServerBufferSnapshot {
            handshake_capacity: self.handshake_capacity.get(),
            handshake_capacity_peak: self.handshake_capacity.get_peak(),
            header_capacity: self.header_capacity.get(),
            header_capacity_peak: self.header_capacity.get_peak(),
            fill_capacity: self.fill_capacity.get(),
            fill_capacity_peak: self.fill_capacity.get_peak(),
            facade_bytes: self.facade_bytes.get(),
            facade_bytes_peak: self.facade_bytes.get_peak(),
            facade_capacity: self.facade_capacity.get(),
            facade_capacity_peak: self.facade_capacity.get_peak(),
            codec_capacity: self.codec_capacity.get(),
            codec_capacity_peak: self.codec_capacity.get_peak(),
            ticket_cache_service_owned: true,
        }
    }
}

/// Registered allocation class, one per owner lifetime (design §6).
#[derive(Clone, Copy)]
pub enum EncryptionBufferKind {
    /// Connection-temporary handshake input and response owners.
    Handshake,
    /// Decrypted header accumulation carried as the session uplink prefix.
    Header,
    /// Session-lifetime socket fill buffer of the encrypted reader.
    Fill,
    /// Session-lifetime ciphertext queues of the read/write facades.
    Facade,
    /// Session-lifetime record-codec state buffers.
    Codec,
}

/// RAII account for one registered allocation: `set` publishes the current
/// actual bytes/capacity (peak retained), `Drop` returns the gauges to zero
/// exactly with the owner's lifetime, including cancel and error paths.
pub struct EncryptionBufferLease {
    state: Arc<EncryptionServerBufferState>,
    kind: EncryptionBufferKind,
    bytes: usize,
    capacity: usize,
}

impl EncryptionBufferLease {
    pub fn new(
        state: &Arc<EncryptionServerBufferState>,
        kind: EncryptionBufferKind,
    ) -> Self {
        Self {
            state: Arc::clone(state),
            kind,
            bytes: 0,
            capacity: 0,
        }
    }

    pub fn set(&mut self, bytes: usize, capacity: usize) {
        match self.kind {
            EncryptionBufferKind::Handshake => self
                .state
                .handshake_capacity
                .replace(self.capacity, capacity),
            EncryptionBufferKind::Header => {
                self.state.header_capacity.replace(self.capacity, capacity);
            }
            EncryptionBufferKind::Fill => self.state.fill_capacity.replace(self.capacity, capacity),
            EncryptionBufferKind::Codec => {
                self.state.codec_capacity.replace(self.capacity, capacity);
            }
            EncryptionBufferKind::Facade => {
                self.state.facade_bytes.replace(self.bytes, bytes);
                self.state.facade_capacity.replace(self.capacity, capacity);
            }
        }
        self.bytes = bytes;
        self.capacity = capacity;
    }
}

impl Drop for EncryptionBufferLease {
    fn drop(&mut self) {
        self.set(0, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_tracks_actual_values_and_zeroes_on_drop_per_owner() {
        let state = EncryptionServerBufferState::new();
        let mut handshake = EncryptionBufferLease::new(&state, EncryptionBufferKind::Handshake);
        let mut facade = EncryptionBufferLease::new(&state, EncryptionBufferKind::Facade);
        handshake.set(0, 1_104);
        facade.set(128, 256);
        let active = state.snapshot();
        assert_eq!(active.handshake_capacity, 1_104);
        assert_eq!((active.facade_bytes, active.facade_capacity), (128, 256));
        assert!(active.ticket_cache_service_owned);
        handshake.set(0, 1_104 + 1_136);
        facade.set(0, 256);
        assert_eq!(state.snapshot().handshake_capacity, 2_240);
        drop(handshake);
        let after = state.snapshot();
        assert_eq!(after.handshake_capacity, 0);
        assert_eq!(after.handshake_capacity_peak, 2_240);
        assert_eq!((after.facade_bytes, after.facade_capacity), (0, 256));
        drop(facade);
        let drained = state.snapshot();
        assert_eq!(drained.facade_bytes, 0);
        assert_eq!(drained.facade_capacity, 0);
        assert_eq!(drained.facade_bytes_peak, 128);
        assert_eq!(drained.facade_capacity_peak, 256);
    }
}
