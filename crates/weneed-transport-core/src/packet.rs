// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};

const PACKET_MAX_ATTEMPTS: u8 = 3;
const PACKET_MIN_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const PACKET_MAX_WRITE_TIMEOUT: Duration = Duration::from_mins(1);
const PACKET_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);
const PACKET_RETRY_DELAY: Duration = Duration::from_millis(200);
const PACKET_MIN_WRITE_BYTES_PER_SECOND: usize = 32 * 1024;
const PACKET_MIN_TRACKED_SEQUENCES: usize = 128;
const PACKET_MAX_TRACKED_SEQUENCES: usize = 8192;
const PACKET_TRACKED_SEQUENCES_PER_QUEUE_SLOT: usize = 64;

/// Standard XHTTP packet-up timeout and preflight retry policy without owning timers or a clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketRetryPolicy {
    max_attempts: u8,
    min_write_timeout: Duration,
    max_write_timeout: Duration,
    response_timeout: Duration,
    retry_delay: Duration,
    min_write_bytes_per_second: usize,
}

impl PacketRetryPolicy {
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_attempts: PACKET_MAX_ATTEMPTS,
            min_write_timeout: PACKET_MIN_WRITE_TIMEOUT,
            max_write_timeout: PACKET_MAX_WRITE_TIMEOUT,
            response_timeout: PACKET_RESPONSE_TIMEOUT,
            retry_delay: PACKET_RETRY_DELAY,
            min_write_bytes_per_second: PACKET_MIN_WRITE_BYTES_PER_SECOND,
        }
    }

    #[must_use]
    pub const fn max_attempts(self) -> u8 {
        self.max_attempts
    }

    #[must_use]
    pub fn write_timeout(self, payload_bytes: usize) -> Duration {
        let whole_seconds = payload_bytes / self.min_write_bytes_per_second;
        let payload_time = Duration::from_secs(u64::try_from(whole_seconds).unwrap_or(u64::MAX));
        self.min_write_timeout
            .saturating_add(payload_time)
            .min(self.max_write_timeout)
    }

    #[must_use]
    pub const fn response_timeout(self) -> Duration {
        self.response_timeout
    }

    /// Returns the delay after a one-based attempt that failed before HTTP handoff.
    #[must_use]
    pub fn preflight_retry_delay(self, failed_attempt: u8) -> Option<Duration> {
        (1..self.max_attempts)
            .contains(&failed_attempt)
            .then(|| self.retry_delay.saturating_mul(u32::from(failed_attempt)))
    }
}

impl Default for PacketRetryPolicy {
    fn default() -> Self {
        Self::standard()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketSendError {
    SequenceExhausted,
    BadStatus(u16),
}

impl fmt::Display for PacketSendError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SequenceExhausted => formatter.write_str("packet sequence is exhausted"),
            Self::BadStatus(status) => write!(formatter, "packet response status is {status}"),
        }
    }
}

impl std::error::Error for PacketSendError {}

#[must_use]
pub fn packet_payload_digest(payload: &[u8]) -> [u8; 32] {
    let value = digest(&SHA256, payload);
    let mut output = [0u8; 32];
    output.copy_from_slice(value.as_ref());
    output
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketInboxLimits {
    packet_capacity: usize,
    byte_capacity: usize,
    payload_limit: usize,
    dedup_capacity: usize,
}

impl PacketInboxLimits {
    /// Builds explicit packet and byte budgets.
    ///
    /// # Errors
    ///
    /// Zero limits, a byte budget smaller than one maximum payload, or a
    /// deduplication budget smaller than the packet budget are rejected.
    pub const fn new(
        max_buffered_packets: usize,
        max_buffered_bytes: usize,
        max_payload_bytes: usize,
        max_tracked_sequences: usize,
    ) -> Result<Self, PacketLimitsError> {
        if max_buffered_packets == 0
            || max_buffered_bytes == 0
            || max_payload_bytes == 0
            || max_tracked_sequences == 0
        {
            return Err(PacketLimitsError::ZeroLimit);
        }
        if max_buffered_bytes < max_payload_bytes {
            return Err(PacketLimitsError::ByteBudgetTooSmall);
        }
        if max_tracked_sequences < max_buffered_packets {
            return Err(PacketLimitsError::DedupBudgetTooSmall);
        }
        Ok(Self {
            packet_capacity: max_buffered_packets,
            byte_capacity: max_buffered_bytes,
            payload_limit: max_payload_bytes,
            dedup_capacity: max_tracked_sequences,
        })
    }

    /// Derives packet deduplication history and a strict byte budget from packet count and
    /// maximum packet size.
    ///
    /// # Errors
    ///
    /// Rejects zero limits, packet capacities above the retained deduplication
    /// ceiling, and capacities whose worst-case byte budget overflows `usize`.
    pub fn from_bounds(
        max_buffered_packets: usize,
        max_payload_bytes: usize,
    ) -> Result<Self, PacketLimitsError> {
        if max_buffered_packets == 0 || max_payload_bytes == 0 {
            return Err(PacketLimitsError::ZeroLimit);
        }
        if max_buffered_packets > PACKET_MAX_TRACKED_SEQUENCES {
            return Err(PacketLimitsError::QueueExceedsDedupLimit);
        }
        let max_buffered_bytes = max_buffered_packets
            .checked_mul(max_payload_bytes)
            .ok_or(PacketLimitsError::BudgetOverflow)?;
        let tracked = max_buffered_packets
            .saturating_mul(PACKET_TRACKED_SEQUENCES_PER_QUEUE_SLOT)
            .clamp(PACKET_MIN_TRACKED_SEQUENCES, PACKET_MAX_TRACKED_SEQUENCES);
        Self::new(
            max_buffered_packets,
            max_buffered_bytes,
            max_payload_bytes,
            tracked,
        )
    }

    /// Overrides the per-session buffered-byte limit after derivation.
    ///
    /// # Errors
    ///
    /// Rejects zero limits or byte budgets smaller than one maximum payload.
    pub const fn with_byte_capacity(
        mut self,
        max_buffered_bytes: usize,
    ) -> Result<Self, PacketLimitsError> {
        if max_buffered_bytes == 0 {
            return Err(PacketLimitsError::ZeroLimit);
        }
        if max_buffered_bytes < self.payload_limit {
            return Err(PacketLimitsError::ByteBudgetTooSmall);
        }
        self.byte_capacity = max_buffered_bytes;
        Ok(self)
    }

    /// Default XHTTP packet-up limits (30 buffered posts, 1 MiB max payload).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            packet_capacity: 30,
            byte_capacity: 30 * 1_000_000,
            payload_limit: 1_000_000,
            dedup_capacity: 30 * PACKET_TRACKED_SEQUENCES_PER_QUEUE_SLOT,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketLimitsError {
    ZeroLimit,
    ByteBudgetTooSmall,
    DedupBudgetTooSmall,
    QueueExceedsDedupLimit,
    BudgetOverflow,
}

impl fmt::Display for PacketLimitsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ZeroLimit => "packet limits must be non-zero",
            Self::ByteBudgetTooSmall => "packet byte budget cannot hold one maximum payload",
            Self::DedupBudgetTooSmall => "packet deduplication budget is smaller than the queue",
            Self::QueueExceedsDedupLimit => {
                "packet queue exceeds the retained sequence deduplication ceiling"
            }
            Self::BudgetOverflow => "packet byte budget overflows usize",
        })
    }
}

impl std::error::Error for PacketLimitsError {}

struct QueuedPacket {
    payload: Vec<u8>,
    offset: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketUpAccept {
    New,
    Duplicate,
    StaleDuplicate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketDrain {
    Pending,
    Data(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketInboxError {
    Closed,
    SequenceExhausted,
    PayloadTooLarge { actual: usize, maximum: usize },
    PacketBudgetExceeded,
    ByteBudgetExceeded,
    DuplicatePayloadConflict,
    EmptyReadBuffer,
    InvariantViolation,
}

impl fmt::Display for PacketInboxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => formatter.write_str("packet inbox is closed"),
            Self::SequenceExhausted => formatter.write_str("packet sequence is exhausted"),
            Self::PayloadTooLarge { actual, maximum } => {
                write!(
                    formatter,
                    "packet payload is {actual} bytes; maximum is {maximum}"
                )
            }
            Self::PacketBudgetExceeded => formatter.write_str("packet queue budget exceeded"),
            Self::ByteBudgetExceeded => formatter.write_str("packet byte budget exceeded"),
            Self::DuplicatePayloadConflict => {
                formatter.write_str("duplicate packet sequence has a different payload")
            }
            Self::EmptyReadBuffer => formatter.write_str("packet read buffer is empty"),
            Self::InvariantViolation => formatter.write_str("packet inbox invariant violated"),
        }
    }
}

impl std::error::Error for PacketInboxError {}

/// Single-owner ordered packet ingestion. Callers serialize access rather than
/// hiding ownership behind detached workers.
pub struct PacketInbox {
    limits: PacketInboxLimits,
    next_sequence: u64,
    first_missing: u64,
    buffered_bytes: usize,
    buffered: BTreeMap<u64, QueuedPacket>,
    digests: BTreeMap<u64, [u8; 32]>,
    closed: bool,
}

impl PacketInbox {
    #[must_use]
    pub const fn new(limits: PacketInboxLimits) -> Self {
        Self {
            limits,
            next_sequence: 0,
            first_missing: 0,
            buffered_bytes: 0,
            buffered: BTreeMap::new(),
            digests: BTreeMap::new(),
            closed: false,
        }
    }

    /// Atomically validates, deduplicates, and admits one packet.
    ///
    /// # Errors
    ///
    /// Rejects closed or exhausted sessions, oversized or conflicting
    /// payloads, exhausted queue/byte budgets, and violated internal ordering
    /// invariants.
    pub fn accept(
        &mut self,
        sequence: u64,
        payload: Vec<u8>,
    ) -> Result<PacketUpAccept, PacketInboxError> {
        self.accept_retaining(sequence, &mut Some(payload))
    }

    /// Validates and admits a packet while retaining rejected input ownership.
    ///
    /// Pre-admission errors leave the same `Vec` in `payload`, so an adapter
    /// may retry a queue/byte budget rejection after capacity is released.
    /// `New`, `Duplicate`, and `StaleDuplicate` consume the offered vector.
    ///
    /// # Errors
    ///
    /// Missing input returns `InvariantViolation` without changing the inbox.
    /// With input present, validation and error precedence match `accept`.
    /// An invariant error after insertion can leave the input consumed and
    /// the inbox changed; it does not authorize retrying the same admission.
    pub fn accept_retaining(
        &mut self,
        sequence: u64,
        payload: &mut Option<Vec<u8>>,
    ) -> Result<PacketUpAccept, PacketInboxError> {
        self.accept_retaining_with_budget(sequence, payload, |_| true)
    }

    /// Same atomic admission as [`Self::accept_retaining`], checking an
    /// external listener-wide buffered-byte budget only when inserting new bytes.
    ///
    /// # Errors
    ///
    /// Returns the same admission, capacity, or conflict errors as
    /// [`Self::accept_retaining`], or [`PacketInboxError::ByteBudgetExceeded`]
    /// if `reserve_new_bytes` rejects the reservation.
    pub fn accept_retaining_with_budget(
        &mut self,
        sequence: u64,
        payload: &mut Option<Vec<u8>>,
        reserve_new_bytes: impl FnOnce(usize) -> bool,
    ) -> Result<PacketUpAccept, PacketInboxError> {
        let offered = payload
            .as_ref()
            .ok_or(PacketInboxError::InvariantViolation)?;
        if self.closed {
            return Err(PacketInboxError::Closed);
        }
        if sequence == u64::MAX {
            return Err(PacketInboxError::SequenceExhausted);
        }
        if offered.len() > self.limits.payload_limit {
            return Err(PacketInboxError::PayloadTooLarge {
                actual: offered.len(),
                maximum: self.limits.payload_limit,
            });
        }
        let payload_digest = packet_payload_digest(offered);
        if let Some(existing) = self.digests.get(&sequence) {
            if existing != &payload_digest {
                return Err(PacketInboxError::DuplicatePayloadConflict);
            }
            drop(payload.take());
            return Ok(PacketUpAccept::Duplicate);
        }
        if sequence < self.next_sequence {
            drop(payload.take());
            return Ok(PacketUpAccept::StaleDuplicate);
        }
        if self.buffered.len() >= self.limits.packet_capacity {
            return Err(PacketInboxError::PacketBudgetExceeded);
        }
        let new_byte_total = self
            .buffered_bytes
            .checked_add(offered.len())
            .ok_or(PacketInboxError::ByteBudgetExceeded)?;
        if new_byte_total > self.limits.byte_capacity {
            return Err(PacketInboxError::ByteBudgetExceeded);
        }
        if !offered.is_empty() && !reserve_new_bytes(offered.len()) {
            return Err(PacketInboxError::ByteBudgetExceeded);
        }

        let payload = payload.take().ok_or(PacketInboxError::InvariantViolation)?;
        self.buffered
            .insert(sequence, QueuedPacket { payload, offset: 0 });
        self.digests.insert(sequence, payload_digest);
        self.buffered_bytes = new_byte_total;
        self.prune_digests()?;
        // Each accepted position is crossed at most once. Advance before
        // empty records can be removed, including an empty gap filler.
        if sequence == self.first_missing {
            while self.buffered.contains_key(&self.first_missing) {
                // u64::MAX is rejected before admission.
                self.first_missing += 1;
            }
        }
        self.advance_empty_packets()?;
        Ok(PacketUpAccept::New)
    }

    /// Copies ready bytes in sequence order without blocking.
    ///
    /// # Errors
    ///
    /// Rejects an empty output slice, a closed or exhausted session, and any
    /// violated queue-accounting invariant.
    pub fn copy_ready(&mut self, output: &mut [u8]) -> Result<PacketDrain, PacketInboxError> {
        if output.is_empty() {
            return Err(PacketInboxError::EmptyReadBuffer);
        }
        if self.closed {
            return Err(PacketInboxError::Closed);
        }
        self.advance_empty_packets()?;
        let Some(packet) = self.buffered.get_mut(&self.next_sequence) else {
            return Ok(PacketDrain::Pending);
        };
        let remaining = packet
            .payload
            .get(packet.offset..)
            .ok_or(PacketInboxError::InvariantViolation)?;
        let copied = remaining.len().min(output.len());
        let (dst, _) = output
            .split_at_mut_checked(copied)
            .ok_or(PacketInboxError::InvariantViolation)?;
        let (src, _) = remaining
            .split_at_checked(copied)
            .ok_or(PacketInboxError::InvariantViolation)?;
        dst.copy_from_slice(src);
        packet.offset += copied;
        self.buffered_bytes = self
            .buffered_bytes
            .checked_sub(copied)
            .ok_or(PacketInboxError::InvariantViolation)?;
        if packet.offset == packet.payload.len() {
            self.buffered.remove(&self.next_sequence);
            self.next_sequence = self
                .next_sequence
                .checked_add(1)
                .ok_or(PacketInboxError::SequenceExhausted)?;
            self.advance_empty_packets()?;
        }
        Ok(PacketDrain::Data(copied))
    }

    pub fn close(&mut self) {
        self.closed = true;
        self.buffered.clear();
        self.digests.clear();
        self.buffered_bytes = 0;
    }

    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// First missing request, which may be ahead of the application's
    /// first unread request. Later packets do not close an earlier hole.
    #[must_use]
    pub const fn first_missing(&self) -> u64 {
        self.first_missing
    }

    #[must_use]
    pub fn buffered_packets(&self) -> usize {
        self.buffered.len()
    }

    /// True when the application can make progress without another POST.
    #[must_use]
    pub fn has_next_packet(&self) -> bool {
        self.buffered.contains_key(&self.next_sequence)
    }

    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    fn advance_empty_packets(&mut self) -> Result<(), PacketInboxError> {
        loop {
            let empty = self
                .buffered
                .get(&self.next_sequence)
                .is_some_and(|packet| packet.offset == packet.payload.len());
            if !empty {
                return Ok(());
            }
            self.buffered.remove(&self.next_sequence);
            self.next_sequence = self
                .next_sequence
                .checked_add(1)
                .ok_or(PacketInboxError::SequenceExhausted)?;
        }
    }

    fn prune_digests(&mut self) -> Result<(), PacketInboxError> {
        while self.digests.len() > self.limits.dedup_capacity {
            let Some((&oldest, _)) = self.digests.first_key_value() else {
                return Err(PacketInboxError::InvariantViolation);
            };
            if oldest >= self.next_sequence {
                return Err(PacketInboxError::InvariantViolation);
            }
            self.digests.remove(&oldest);
        }
        Ok(())
    }
}

impl fmt::Debug for PacketInbox {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketInbox")
            .field("limits", &self.limits)
            .field("next_sequence", &self.next_sequence)
            .field("first_missing", &self.first_missing)
            .field("buffered_packets", &self.buffered.len())
            .field("buffered_bytes", &self.buffered_bytes)
            .field("tracked_sequences", &self.digests.len())
            .field("closed", &self.closed)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(packets: usize, bytes: usize, payload: usize, tracked: usize) -> PacketInboxLimits {
        PacketInboxLimits::new(packets, bytes, payload, tracked).unwrap()
    }

    fn next_permutation(values: &mut [u64]) -> bool {
        let Some(pivot) = (0..values.len().saturating_sub(1))
            .rev()
            .find(|&index| values[index] < values[index + 1])
        else {
            return false;
        };
        let successor = (pivot + 1..values.len())
            .rev()
            .find(|&index| values[pivot] < values[index])
            .expect("a permutation pivot must have a successor");
        values.swap(pivot, successor);
        values[pivot + 1..].reverse();
        true
    }

    #[test]
    fn sha256_matches_the_frozen_algorithm() {
        assert_eq!(
            packet_payload_digest(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[test]
    fn write_timeout_matches_standard_floor_rate_and_cap() {
        let policy = PacketRetryPolicy::standard();
        assert_eq!(policy.write_timeout(0), Duration::from_secs(15));
        assert_eq!(policy.write_timeout(32 * 1024 - 1), Duration::from_secs(15));
        assert_eq!(policy.write_timeout(32 * 1024), Duration::from_secs(16));
        assert_eq!(
            policy.write_timeout(100 * 1024 * 1024),
            Duration::from_mins(1)
        );
        assert_eq!(policy.response_timeout(), Duration::from_secs(15));
    }

    #[test]
    fn standard_preflight_backoff_has_three_attempts() {
        let policy = PacketRetryPolicy::standard();
        assert_eq!(policy.max_attempts(), 3);
        assert_eq!(policy.preflight_retry_delay(0), None);
        assert_eq!(
            policy.preflight_retry_delay(1),
            Some(Duration::from_millis(200))
        );
        assert_eq!(
            policy.preflight_retry_delay(2),
            Some(Duration::from_millis(400))
        );
        assert_eq!(policy.preflight_retry_delay(3), None);
    }

    #[test]
    fn inbox_reorders_and_supports_partial_reads() {
        let mut inbox = PacketInbox::new(limits(4, 64, 32, 8));
        assert_eq!(
            inbox.accept(1, b"world".to_vec()).unwrap(),
            PacketUpAccept::New
        );
        assert_eq!(inbox.buffered_packets(), 1);
        let mut output = [0u8; 3];
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Pending);

        assert_eq!(
            inbox.accept(0, b"hello".to_vec()).unwrap(),
            PacketUpAccept::New
        );
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(3));
        assert_eq!(&output, b"hel");
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(2));
        assert_eq!(&output[..2], b"lo");
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(3));
        assert_eq!(&output, b"wor");
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(2));
        assert_eq!(&output[..2], b"ld");
        assert_eq!(inbox.next_sequence(), 2);
        assert_eq!(inbox.buffered_bytes(), 0);
    }

    #[test]
    fn inbox_preserves_bytes_across_arrival_and_read_interleavings() {
        let payloads = [
            b"abc".to_vec(),
            Vec::new(),
            b"d".to_vec(),
            b"efgh".to_vec(),
            b"ij".to_vec(),
        ];
        let expected = payloads.concat();
        let mut arrival_order = [0, 1, 2, 3, 4];

        loop {
            for chunk_size in 1..=7 {
                let mut inbox = PacketInbox::new(limits(5, 16, 4, 16));
                let mut delivered = Vec::new();
                let mut output = vec![0u8; chunk_size];

                for (arrival_index, sequence) in arrival_order.iter().copied().enumerate() {
                    let payload = payloads[usize::try_from(sequence).unwrap()].clone();
                    assert_eq!(
                        inbox.accept(sequence, payload.clone()).unwrap(),
                        PacketUpAccept::New
                    );

                    let snapshot = (
                        inbox.next_sequence(),
                        inbox.buffered_packets(),
                        inbox.buffered_bytes(),
                    );
                    let mut conflicting = payload.clone();
                    if conflicting.is_empty() {
                        conflicting.push(0xff);
                    } else {
                        conflicting[0] ^= 0xff;
                    }
                    assert_eq!(
                        inbox.accept(sequence, conflicting).unwrap_err(),
                        PacketInboxError::DuplicatePayloadConflict
                    );
                    assert_eq!(
                        (
                            inbox.next_sequence(),
                            inbox.buffered_packets(),
                            inbox.buffered_bytes(),
                        ),
                        snapshot
                    );
                    assert_eq!(
                        inbox.accept(sequence, payload).unwrap(),
                        PacketUpAccept::Duplicate
                    );

                    for _ in 0..(arrival_index % 3) {
                        match inbox.copy_ready(&mut output).unwrap() {
                            PacketDrain::Data(copied) => {
                                delivered.extend_from_slice(&output[..copied]);
                            }
                            PacketDrain::Pending => break,
                        }
                    }
                }

                while let PacketDrain::Data(copied) = inbox.copy_ready(&mut output).unwrap() {
                    delivered.extend_from_slice(&output[..copied]);
                }

                assert_eq!(delivered, expected, "arrival_order={arrival_order:?}");
                assert_eq!(inbox.next_sequence(), 5);
                assert_eq!(inbox.buffered_packets(), 0);
                assert_eq!(inbox.buffered_bytes(), 0);
            }

            if !next_permutation(&mut arrival_order) {
                break;
            }
        }
    }

    #[test]
    fn inbox_deduplicates_conflicts_and_eventually_accepts_stale_retries() {
        let mut inbox = PacketInbox::new(limits(1, 8, 8, 1));
        assert_eq!(inbox.accept(0, b"a".to_vec()).unwrap(), PacketUpAccept::New);
        assert_eq!(
            inbox.accept(0, b"a".to_vec()).unwrap(),
            PacketUpAccept::Duplicate
        );
        assert_eq!(
            inbox.accept(0, b"b".to_vec()).unwrap_err(),
            PacketInboxError::DuplicatePayloadConflict
        );
        let mut output = [0u8; 1];
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(1));
        assert_eq!(inbox.accept(1, b"b".to_vec()).unwrap(), PacketUpAccept::New);
        assert_eq!(
            inbox
                .accept(0, b"different but already delivered".to_vec())
                .unwrap_err(),
            PacketInboxError::PayloadTooLarge {
                actual: 31,
                maximum: 8,
            }
        );
        assert_eq!(
            inbox.accept(0, b"z".to_vec()).unwrap(),
            PacketUpAccept::StaleDuplicate
        );
    }

    #[test]
    fn inbox_enforces_packet_byte_and_payload_budgets_without_partial_admission() {
        let mut inbox = PacketInbox::new(limits(2, 6, 4, 2));
        assert_eq!(inbox.accept(1, vec![1; 4]).unwrap(), PacketUpAccept::New);
        assert_eq!(
            inbox.accept(2, vec![2; 3]).unwrap_err(),
            PacketInboxError::ByteBudgetExceeded
        );
        assert_eq!(inbox.buffered_packets(), 1);
        assert_eq!(inbox.buffered_bytes(), 4);
        assert_eq!(
            inbox.accept(2, vec![2; 5]).unwrap_err(),
            PacketInboxError::PayloadTooLarge {
                actual: 5,
                maximum: 4,
            }
        );
        assert_eq!(inbox.accept(2, vec![2; 2]).unwrap(), PacketUpAccept::New);
        assert_eq!(
            inbox.accept(3, Vec::new()).unwrap_err(),
            PacketInboxError::PacketBudgetExceeded
        );
    }

    #[test]
    fn inbox_accept_retaining_retries_budget_rejections_without_cloning_or_readmitting() {
        for (budget, offered_len, expected_error) in [
            (
                limits(1, 8, 8, 1),
                4,
                PacketInboxError::PacketBudgetExceeded,
            ),
            (limits(2, 6, 4, 2), 3, PacketInboxError::ByteBudgetExceeded),
        ] {
            let mut inbox = PacketInbox::new(budget);
            inbox.accept(0, vec![7; 4]).unwrap();
            let mut bytes = Vec::with_capacity(16);
            bytes.resize(offered_len, 8);
            let pointer = bytes.as_ptr();
            let capacity = bytes.capacity();
            let mut offered = Some(bytes);
            for _ in 0..2 {
                assert_eq!(inbox.accept_retaining(1, &mut offered), Err(expected_error));
                let retained = offered.as_ref().unwrap();
                assert_eq!(retained.as_ptr(), pointer);
                assert_eq!(retained.capacity(), capacity);
                assert_eq!(retained, &vec![8; offered_len]);
                assert_eq!(inbox.buffered_packets(), 1);
                assert_eq!(inbox.buffered_bytes(), 4);
                assert_eq!(inbox.next_sequence(), 0);
                assert!(!inbox.digests.contains_key(&1));
            }
            let mut output = [0; 4];
            assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(4));
            assert_eq!(output, [7; 4]);
            assert_eq!(
                inbox.accept_retaining(1, &mut offered).unwrap(),
                PacketUpAccept::New
            );
            assert!(offered.is_none());
            assert_eq!(inbox.buffered.get(&1).unwrap().payload.as_ptr(), pointer);
            assert_eq!(inbox.buffered_packets(), 1);
            assert_eq!(inbox.buffered_bytes(), offered_len);
            assert_eq!(
                inbox.copy_ready(&mut output).unwrap(),
                PacketDrain::Data(offered_len)
            );
            assert_eq!(&output[..offered_len], vec![8; offered_len]);
            assert_eq!(inbox.next_sequence(), 2);
            assert_eq!(inbox.buffered_packets(), 0);
            assert_eq!(inbox.buffered_bytes(), 0);
            assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Pending);
        }
    }

    #[test]
    fn inbox_accept_retaining_keeps_dedup_and_stale_error_precedence() {
        let mut inbox = PacketInbox::new(limits(1, 8, 8, 1));
        inbox.accept(0, b"a".to_vec()).unwrap();
        let original_pointer = inbox.buffered.get(&0).unwrap().payload.as_ptr();
        let mut duplicate = Some(b"a".to_vec());
        assert_eq!(
            inbox.accept_retaining(0, &mut duplicate).unwrap(),
            PacketUpAccept::Duplicate
        );
        assert!(duplicate.is_none());
        assert_eq!(
            inbox.buffered.get(&0).unwrap().payload.as_ptr(),
            original_pointer
        );
        let mut conflict = Some(b"b".to_vec());
        let conflict_pointer = conflict.as_ref().unwrap().as_ptr();
        assert_eq!(
            inbox.accept_retaining(0, &mut conflict),
            Err(PacketInboxError::DuplicatePayloadConflict)
        );
        assert_eq!(conflict.as_ref().unwrap().as_ptr(), conflict_pointer);
        assert_eq!(conflict.as_deref(), Some(b"b".as_slice()));
        let mut output = [0; 1];
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(1));
        assert_eq!(output, *b"a");
        assert_eq!(
            inbox.accept_retaining(1, &mut conflict).unwrap(),
            PacketUpAccept::New
        );
        assert!(conflict.is_none());
        assert!(!inbox.digests.contains_key(&0));
        let mut stale = Some(b"z".to_vec());
        assert_eq!(
            inbox.accept_retaining(0, &mut stale).unwrap(),
            PacketUpAccept::StaleDuplicate
        );
        assert!(stale.is_none());
        for sequence in [0, 1] {
            let mut oversized = Some(vec![9; 9]);
            assert_eq!(
                inbox.accept_retaining(sequence, &mut oversized),
                Err(PacketInboxError::PayloadTooLarge {
                    actual: 9,
                    maximum: 8,
                })
            );
            assert_eq!(oversized, Some(vec![9; 9]));
        }
        assert_eq!(inbox.buffered_packets(), 1);
        assert_eq!(inbox.buffered_bytes(), 1);
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(1));
        assert_eq!(output, *b"b");
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Pending);
    }

    #[test]
    fn inbox_accept_retaining_none_and_precommit_errors_preserve_state() {
        let mut inbox = PacketInbox::new(limits(1, 8, 8, 1));
        inbox.accept(0, b"live".to_vec()).unwrap();
        let original_pointer = inbox.buffered.get(&0).unwrap().payload.as_ptr();
        let original_digests = inbox.digests.clone();
        let mut missing = None;
        for sequence in [0, u64::MAX] {
            assert_eq!(
                inbox.accept_retaining(sequence, &mut missing),
                Err(PacketInboxError::InvariantViolation)
            );
            assert!(missing.is_none());
            assert_eq!(inbox.next_sequence(), 0);
            assert_eq!(inbox.buffered_packets(), 1);
            assert_eq!(inbox.buffered_bytes(), 4);
            assert_eq!(inbox.digests, original_digests);
            assert_eq!(
                inbox.buffered.get(&0).unwrap().payload.as_ptr(),
                original_pointer
            );
            assert_eq!(inbox.buffered.get(&0).unwrap().payload, b"live");
        }
        let mut oversized = Some(vec![9; 9]);
        let pointer = oversized.as_ref().unwrap().as_ptr();
        let capacity = oversized.as_ref().unwrap().capacity();
        assert_eq!(
            inbox.accept_retaining(u64::MAX, &mut oversized),
            Err(PacketInboxError::SequenceExhausted)
        );
        assert_eq!(oversized.as_ref().unwrap().as_ptr(), pointer);
        assert_eq!(oversized.as_ref().unwrap().capacity(), capacity);
        assert_eq!(inbox.buffered_bytes(), 4);
        inbox.close();
        assert_eq!(
            inbox.accept_retaining(u64::MAX, &mut oversized),
            Err(PacketInboxError::Closed)
        );
        assert_eq!(oversized.as_ref().unwrap().as_ptr(), pointer);
        assert_eq!(oversized, Some(vec![9; 9]));
        assert_eq!(
            inbox.accept_retaining(0, &mut missing),
            Err(PacketInboxError::InvariantViolation)
        );
        assert!(inbox.is_closed());
        assert_eq!(inbox.buffered_packets(), 0);
        assert_eq!(inbox.buffered_bytes(), 0);
    }

    #[test]
    fn inbox_accept_retaining_post_commit_invariant_consumes_input() {
        let mut inbox = PacketInbox::new(limits(1, 8, 8, 1));
        inbox.digests.insert(1, packet_payload_digest(b"orphan"));
        let mut offered = Some(b"a".to_vec());
        let pointer = offered.as_ref().unwrap().as_ptr();
        assert_eq!(
            inbox.accept_retaining(0, &mut offered),
            Err(PacketInboxError::InvariantViolation)
        );
        assert!(offered.is_none());
        assert_eq!(inbox.buffered_packets(), 1);
        assert_eq!(inbox.buffered_bytes(), 1);
        assert_eq!(inbox.buffered.get(&0).unwrap().payload.as_ptr(), pointer);
        assert_eq!(inbox.next_sequence(), 0);
    }

    #[test]
    fn empty_packets_advance_sequence_and_close_discards_state() {
        let mut inbox = PacketInbox::new(limits(2, 8, 8, 2));
        assert_eq!(inbox.accept(0, Vec::new()).unwrap(), PacketUpAccept::New);
        assert_eq!(inbox.next_sequence(), 1);
        assert_eq!(inbox.buffered_packets(), 0);
        inbox.accept(1, b"x".to_vec()).unwrap();
        inbox.close();
        assert!(inbox.is_closed());
        assert_eq!(inbox.buffered_packets(), 0);
        assert_eq!(inbox.buffered_bytes(), 0);
        assert_eq!(
            inbox.accept(2, Vec::new()).unwrap_err(),
            PacketInboxError::Closed
        );
        assert_eq!(
            inbox.copy_ready(&mut [0u8; 1]).unwrap_err(),
            PacketInboxError::Closed
        );
    }

    #[test]
    fn invalid_limits_and_sequence_wrap_are_rejected() {
        assert_eq!(
            PacketInboxLimits::new(0, 1, 1, 1).unwrap_err(),
            PacketLimitsError::ZeroLimit
        );
        assert_eq!(
            PacketInboxLimits::new(2, 1, 2, 2).unwrap_err(),
            PacketLimitsError::ByteBudgetTooSmall
        );
        assert_eq!(
            PacketInboxLimits::new(2, 2, 1, 1).unwrap_err(),
            PacketLimitsError::DedupBudgetTooSmall
        );
        assert_eq!(
            PacketInboxLimits::from_bounds(PACKET_MAX_TRACKED_SEQUENCES + 1, 1).unwrap_err(),
            PacketLimitsError::QueueExceedsDedupLimit
        );
        let mut inbox = PacketInbox::new(limits(1, 1, 1, 1));
        assert_eq!(
            inbox.accept(u64::MAX, Vec::new()).unwrap_err(),
            PacketInboxError::SequenceExhausted
        );
    }
}
