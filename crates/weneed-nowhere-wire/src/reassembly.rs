// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-QUIC-connection bounded UDP fragment `ReassemblyPool` (max 64 partial
//! packets, 10s monotonic `Instant` TTL, out-of-order/duplicate/conflict
//! handling, per-`FlowId` purge) and shared connection `UdpByteBudget`.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};

use crate::quic_frames::{
    FlowId, decode_addressed_udp_body, validate_fragment_fields,
};
use crate::wire::{NowhereAddress, WireError};

/// Maximum concurrent partial fragmented packets retained per QUIC connection (`64`).
pub const REASSEMBLY_MAX_PARTIAL_PACKETS: usize = 64;

/// Time-to-live for an incomplete fragmented packet reassembly (`10` seconds).
pub const REASSEMBLY_TTL: Duration = Duration::from_secs(10);

/// Default per-QUIC-connection `udpQueueBytes` quota (`1_048_576` = `1 MiB`).
pub const DEFAULT_UDP_QUEUE_BYTES: usize = 1_048_576;

/// Minimum allowed `udpQueueBytes` (`65_536` = `64 KiB`).
pub const MIN_UDP_QUEUE_BYTES: usize = 65_536;

/// Maximum allowed `udpQueueBytes` (`67_108_864` = `64 MiB`).
pub const MAX_UDP_QUEUE_BYTES: usize = 67_108_864;

/// Shared lock-free per-connection byte quota shared by queued `DATA` datagrams
/// and in-progress / completed `FRAGMENT` reassemblies up to `udp_queue_bytes`.
#[derive(Debug)]
pub struct UdpByteBudget {
    capacity: usize,
    used: AtomicUsize,
}

impl UdpByteBudget {
    /// Creates a shared byte budget with `capacity` bytes (`udp_queue_bytes`).
    #[must_use]
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            used: AtomicUsize::new(0),
        })
    }

    /// Total configured byte capacity (`udp_queue_bytes`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Currently reserved bytes across all queued datagrams and partial reassemblies.
    #[must_use]
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    /// Remaining unreserved byte capacity.
    #[must_use]
    pub fn available(&self) -> usize {
        self.capacity.saturating_sub(self.used())
    }

    /// Atomically reserves `bytes` if `used + bytes <= capacity`, returning an
    /// RAII [`UdpByteLease`] that automatically releases the reservation on drop.
    #[must_use]
    pub fn try_reserve(self: &Arc<Self>, bytes: usize) -> Option<UdpByteLease> {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                let next = current.checked_add(bytes)?;
                if next <= self.capacity {
                    Some(next)
                } else {
                    None
                }
            })
            .ok()?;
        Some(UdpByteLease {
            budget: Arc::clone(self),
            bytes,
        })
    }
}

/// RAII byte reservation guard tied to a connection's [`UdpByteBudget`].
///
/// Automatically decrements the connection's reserved byte counter when dropped.
#[derive(Debug)]
pub struct UdpByteLease {
    budget: Arc<UdpByteBudget>,
    bytes: usize,
}

impl UdpByteLease {
    /// Number of bytes held by this lease.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for UdpByteLease {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget.used.fetch_sub(self.bytes, Ordering::Release);
        }
    }
}

/// Completed datagram produced by [`ReassemblyPool`], carrying its contiguous
/// `Address || Payload` body alongside the original `total_len` [`UdpByteLease`]
/// so quota remains held while queued for Flow delivery.
#[derive(Debug)]
pub struct ReassembledDatagram {
    /// Target 30-bit Flow ID.
    pub flow_id: FlowId,
    /// Packet ID that identified this fragmented datagram.
    pub packet_id: NonZeroU32,
    /// Reassembled contiguous `Address || Payload` body (`total_len` bytes).
    pub body: Bytes,
    /// Connection byte quota lease for `body.len()` bytes; drop after delivery.
    pub lease: UdpByteLease,
}

impl ReassembledDatagram {
    /// Parses `self.body` into `(NowhereAddress, payload_bytes)`.
    ///
    /// # Errors
    /// Returns [`WireError`] if the reassembled body does not start with a valid `NowhereAddress`.
    pub fn decode_addressed(&self) -> Result<(NowhereAddress, Bytes), WireError> {
        decode_addressed_udp_body(&self.body)
    }
}

/// Outcome of inserting one `FRAGMENT` into [`ReassemblyPool`].
#[derive(Debug)]
pub enum ReassemblyOutcome {
    /// Fragment stored; waiting for remaining indices.
    Pending,
    /// All `0..count` indices arrived with exact `total_len`; reassembly succeeded.
    Complete(ReassembledDatagram),
    /// Identical duplicate slice at an already populated index was ignored.
    DuplicateIgnored,
    /// Conflicting `count`, `total_len`, slice bytes, or byte sum discarded the partial assembly and freed its quota.
    ConflictDiscarded,
    /// Malformed standalone fragment was dropped without creating state.
    InvalidFragmentDropped,
    /// Connection already has `max_partial_packets` (64) active assemblies; fragment dropped.
    CapacityDropped,
    /// Connection `UdpByteBudget` (`udp_queue_bytes`) could not reserve `total_len` bytes; fragment dropped.
    QuotaDropped,
}

#[derive(Debug)]
struct PartialAssembly {
    count: u8,
    total_len: u16,
    present_count: usize,
    accumulated_bytes: usize,
    expires_at: Instant,
    slices: Vec<Option<Bytes>>,
    lease: UdpByteLease,
}

/// Per-connection bounded QUIC UDP fragment reassembly pool.
#[derive(Debug)]
pub struct ReassemblyPool {
    budget: Arc<UdpByteBudget>,
    max_partial_packets: usize,
    ttl: Duration,
    entries: HashMap<(FlowId, NonZeroU32), PartialAssembly>,
}

impl ReassemblyPool {
    /// Creates a reassembly pool sharing `budget` with the specification defaults
    /// (`64` max partial packets, `10s` monotonic TTL).
    #[must_use]
    pub fn new(budget: Arc<UdpByteBudget>) -> Self {
        Self::with_limits(budget, REASSEMBLY_MAX_PARTIAL_PACKETS, REASSEMBLY_TTL)
    }

    /// Creates a reassembly pool owning a fresh [`UdpByteBudget`] of `udp_queue_bytes`.
    #[must_use]
    pub fn with_capacity_bytes(udp_queue_bytes: usize) -> Self {
        Self::new(UdpByteBudget::new(udp_queue_bytes))
    }

    /// Creates a reassembly pool with explicit partial packet cap and monotonic TTL.
    #[must_use]
    pub fn with_limits(
        budget: Arc<UdpByteBudget>,
        max_partial_packets: usize,
        ttl: Duration,
    ) -> Self {
        Self {
            budget,
            max_partial_packets,
            ttl,
            entries: HashMap::new(),
        }
    }

    /// Shared connection byte quota budget (`udp_queue_bytes`).
    #[must_use]
    pub const fn budget(&self) -> &Arc<UdpByteBudget> {
        &self.budget
    }

    /// Number of currently active incomplete reassemblies.
    #[must_use]
    pub fn active_assemblies(&self) -> usize {
        self.entries.len()
    }

    /// Evicts all incomplete assemblies whose `expires_at <= now`, immediately
    /// releasing their [`UdpByteLease`] reservations. Returns evicted count.
    pub fn evict_expired(&mut self, now: Instant) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| now < entry.expires_at);
        before - self.entries.len()
    }

    /// Purges all incomplete assemblies belonging to `flow_id` when its QUIC
    /// UDP control stream ends, immediately releasing their byte quota.
    pub fn purge_flow(&mut self, flow_id: FlowId) -> usize {
        let before = self.entries.len();
        self.entries.retain(|&(entry_flow, _), _| entry_flow != flow_id);
        before - self.entries.len()
    }

    /// Clears all incomplete assemblies across the entire connection.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Inserts one `FRAGMENT` for an active `flow_id` at monotonic timestamp `now`.
    ///
    /// Note: the caller must verify `flow_id` refers to an active, `READY` UDP
    /// route before calling `insert_fragment`, per NW3 specification ("Discard all
    /// frames for unknown or not-yet-ready routes without creating state").
    #[allow(clippy::too_many_arguments)]
    pub fn insert_fragment(
        &mut self,
        flow_id: FlowId,
        packet_id: NonZeroU32,
        index: u8,
        count: u8,
        total_len: u16,
        slice: Bytes,
        now: Instant,
    ) -> ReassemblyOutcome {
        self.evict_expired(now);

        let key = (flow_id, packet_id);
        if self.entries.contains_key(&key) {
            return self.insert_into_existing(key, index, count, total_len, slice);
        }

        if validate_fragment_fields(index, count, total_len, slice.len()).is_err() {
            return ReassemblyOutcome::InvalidFragmentDropped;
        }
        if self.entries.len() >= self.max_partial_packets {
            return ReassemblyOutcome::CapacityDropped;
        }
        let total_usize = usize::from(total_len);
        let Some(lease) = self.budget.try_reserve(total_usize) else {
            return ReassemblyOutcome::QuotaDropped;
        };

        let count_usize = usize::from(count);
        let mut slices = vec![None; count_usize];
        let slice_len = slice.len();
        slices[usize::from(index)] = Some(slice);

        let expires_at = now.checked_add(self.ttl).unwrap_or(now);
        self.entries.insert(
            key,
            PartialAssembly {
                count,
                total_len,
                present_count: 1,
                accumulated_bytes: slice_len,
                expires_at,
                slices,
                lease,
            },
        );
        ReassemblyOutcome::Pending
    }

    fn insert_into_existing(
        &mut self,
        key: (FlowId, NonZeroU32),
        index: u8,
        count: u8,
        total_len: u16,
        slice: Bytes,
    ) -> ReassemblyOutcome {
        let Some(entry) = self.entries.get_mut(&key) else {
            return ReassemblyOutcome::InvalidFragmentDropped;
        };

        if count != entry.count
            || total_len != entry.total_len
            || validate_fragment_fields(index, count, total_len, slice.len()).is_err()
        {
            self.entries.remove(&key);
            return ReassemblyOutcome::ConflictDiscarded;
        }

        let idx_usize = usize::from(index);
        if let Some(existing) = &entry.slices[idx_usize] {
            if existing == &slice {
                return ReassemblyOutcome::DuplicateIgnored;
            }
            self.entries.remove(&key);
            return ReassemblyOutcome::ConflictDiscarded;
        }

        let total_usize = usize::from(entry.total_len);
        let count_usize = usize::from(entry.count);
        let new_accumulated = match entry.accumulated_bytes.checked_add(slice.len()) {
            Some(sum) if sum <= total_usize => sum,
            _ => {
                self.entries.remove(&key);
                return ReassemblyOutcome::ConflictDiscarded;
            }
        };
        let new_present = entry.present_count + 1;
        let remaining_slots = count_usize - new_present;

        // Every remaining empty slot requires >= 1 byte, and when remaining_slots == 0
        // the total accumulated bytes must equal total_len exactly.
        if (remaining_slots == 0 && new_accumulated != total_usize)
            || (remaining_slots > 0 && new_accumulated + remaining_slots > total_usize)
        {
            self.entries.remove(&key);
            return ReassemblyOutcome::ConflictDiscarded;
        }

        entry.slices[idx_usize] = Some(slice);
        entry.accumulated_bytes = new_accumulated;
        entry.present_count = new_present;

        if new_present < count_usize {
            return ReassemblyOutcome::Pending;
        }

        let Some(completed) = self.entries.remove(&key) else {
            return ReassemblyOutcome::ConflictDiscarded;
        };
        let mut out = BytesMut::with_capacity(total_usize);
        for part in completed.slices.into_iter().flatten() {
            out.extend_from_slice(&part);
        }
        if out.len() != total_usize {
            return ReassemblyOutcome::ConflictDiscarded;
        }
        ReassemblyOutcome::Complete(ReassembledDatagram {
            flow_id: key.0,
            packet_id: key.1,
            body: out.freeze(),
            lease: completed.lease,
        })
    }
}
