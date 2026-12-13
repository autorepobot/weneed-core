// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared bounded native SOCKS result storage; the caller owns its mutex.

use std::collections::VecDeque;

/// Container storage observations, not allocator commit or resident memory.
/// Batch drain values describe ownership handed to callers, whose later
/// retention and destruction cannot be observed through the returned `Vec` API.
/// Cumulative counters saturate at `usize::MAX`. Struct sizes describe the
/// current build, including its test-only fields when compiled for tests.
/// String accounting covers only enqueued records, excluding in-flight session
/// reports and any copies retained by external consumers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoreNativeSocksMemorySnapshot {
    pub record_bytes: usize,
    pub report_bytes: usize,
    pub observer_bytes: usize,
    pub observation_state_bytes: usize,
    pub queue_limit: usize,
    pub queue_len: usize,
    pub queue_capacity: usize,
    /// Current container capacity times record size; excludes record Strings.
    pub queue_capacity_bytes: usize,
    pub queue_initial_capacity_bytes: usize,
    pub queue_len_peak: usize,
    pub queue_capacity_peak: usize,
    pub queue_string_len_bytes: usize,
    pub queue_string_capacity_bytes: usize,
    pub queue_string_capacity_bytes_peak: usize,
    pub queue_growth_events: usize,
    /// Sum of existing lengths when a push increased capacity: bounds distinct
    /// live records exposed to each growth, not copy count or allocator traffic.
    pub queue_growth_existing_records_upper_bound: usize,
    /// Single-record reads are reported separately from batch transfers.
    pub single_reads: usize,
    pub single_records_taken: usize,
    pub single_string_capacity_bytes_total: usize,
    pub drain_calls: usize,
    pub drain_nonempty_calls: usize,
    pub drained_records: usize,
    pub last_drain_len: usize,
    pub last_drain_capacity: usize,
    pub last_drain_capacity_bytes: usize,
    pub drain_capacity_bytes_total: usize,
    pub drain_capacity_bytes_peak: usize,
    pub drained_string_len_bytes_total: usize,
    pub drained_string_capacity_bytes_total: usize,
    /// Logical record bytes moved by drain collection, not a deep String copy.
    /// An already aligned storage transfer contributes zero.
    pub drain_record_move_bytes_total: usize,
    /// Whole record-storage allocations returned without collecting records.
    pub record_storage_transfer_events: usize,
    /// Unavailable without separate allocator instrumentation.
    pub allocator_actual_move_bytes: Option<usize>,
    /// Unavailable: callers may retain, modify, clone or drop drained records.
    pub consumer_retained_bytes: Option<usize>,
}

/// Heap payload already owned by one candidate record. The caller reports
/// only the record fields covered by the public storage-observation contract.
#[derive(Clone, Copy)]
pub struct RecordHeap {
    pub string_len: usize,
    pub string_capacity: usize,
}

/// Lazily grown FIFO. The owning observer serializes all operations.
pub struct SessionRecords<R> {
    records: VecDeque<R>,
    memory: CoreNativeSocksMemorySnapshot,
}

impl<R> SessionRecords<R> {
    #[must_use]
    pub fn new(memory: CoreNativeSocksMemorySnapshot) -> Self {
        Self {
            records: VecDeque::new(),
            memory,
        }
    }

    /// Build the record only after admission under the observation lock.
    ///
    /// # Errors
    /// Returns the unused constructor when full so its captures can be
    /// released after the caller has unlocked the observer.
    pub fn try_push_with<F>(&mut self, limit: usize, build: F) -> Result<(), F>
    where
        F: FnOnce() -> (R, RecordHeap),
    {
        let Self { records, memory } = self;
        if records.len() >= limit {
            return Err(build);
        }
        let (record, heap) = build();
        let previous_capacity = records.capacity();
        let previous_len = records.len();
        if previous_len == previous_capacity {
            // Logical admission is independent of allocated capacity,
            // including non-power-of-two limits and allocator rounding.
            let target = if previous_capacity == 0 {
                4.min(limit)
            } else {
                previous_capacity.saturating_mul(2).min(limit)
            };
            records.reserve_exact(target - previous_len);
        }
        records.push_back(record);
        let capacity = records.capacity();
        let len = records.len();
        memory.queue_len_peak = memory.queue_len_peak.max(len);
        memory.queue_capacity_peak = memory.queue_capacity_peak.max(capacity);
        memory.queue_string_len_bytes += heap.string_len;
        memory.queue_string_capacity_bytes += heap.string_capacity;
        memory.queue_string_capacity_bytes_peak = memory
            .queue_string_capacity_bytes_peak
            .max(memory.queue_string_capacity_bytes);
        if capacity > previous_capacity {
            memory.queue_growth_events = memory.queue_growth_events.saturating_add(1);
            memory.queue_growth_existing_records_upper_bound = memory
                .queue_growth_existing_records_upper_bound
                .saturating_add(previous_len);
        }
        Ok(())
    }

    /// Remove one record in FIFO order, releasing the allocation when empty.
    pub fn pop(&mut self, heap: impl FnOnce(&R) -> RecordHeap) -> Option<R> {
        let Self { records, memory } = self;
        memory.single_reads = memory.single_reads.saturating_add(1);
        let record = records.pop_front()?;
        let bytes = heap(&record);
        memory.single_records_taken = memory.single_records_taken.saturating_add(1);
        memory.single_string_capacity_bytes_total = memory
            .single_string_capacity_bytes_total
            .saturating_add(bytes.string_capacity);
        memory.queue_string_len_bytes -= bytes.string_len;
        memory.queue_string_capacity_bytes -= bytes.string_capacity;
        if records.is_empty() {
            *records = VecDeque::new();
        }
        Some(record)
    }

    /// Hand the entire allocation to the caller. A preceding single-record
    /// read can require a ring to be realigned during conversion to a vector.
    pub fn take_batch(&mut self) -> Vec<R> {
        let Self { records, memory } = self;
        let allocation = std::mem::take(records);
        let first = allocation.as_slices().0.as_ptr();
        let records: Vec<R> = allocation.into();
        if !records.is_empty() && first != records.as_ptr() {
            memory.drain_record_move_bytes_total = memory
                .drain_record_move_bytes_total
                .saturating_add(records.len().saturating_mul(memory.record_bytes));
        }
        memory.drain_calls = memory.drain_calls.saturating_add(1);
        memory.drain_nonempty_calls = memory
            .drain_nonempty_calls
            .saturating_add(usize::from(!records.is_empty()));
        memory.drained_records = memory.drained_records.saturating_add(records.len());
        memory.last_drain_len = records.len();
        memory.last_drain_capacity = records.capacity();
        memory.last_drain_capacity_bytes = records.capacity() * memory.record_bytes;
        memory.drain_capacity_bytes_total = memory
            .drain_capacity_bytes_total
            .saturating_add(memory.last_drain_capacity_bytes);
        memory.drain_capacity_bytes_peak = memory
            .drain_capacity_bytes_peak
            .max(memory.last_drain_capacity_bytes);
        memory.drained_string_len_bytes_total = memory
            .drained_string_len_bytes_total
            .saturating_add(memory.queue_string_len_bytes);
        memory.drained_string_capacity_bytes_total = memory
            .drained_string_capacity_bytes_total
            .saturating_add(memory.queue_string_capacity_bytes);
        memory.record_storage_transfer_events = memory
            .record_storage_transfer_events
            .saturating_add(usize::from(records.capacity() != 0));
        memory.queue_string_len_bytes = 0;
        memory.queue_string_capacity_bytes = 0;
        records
    }

    /// Snapshot the current allocation and all cumulative counters.
    #[must_use]
    pub fn snapshot(&self, limit: usize) -> CoreNativeSocksMemorySnapshot {
        let mut memory = self.memory;
        memory.queue_limit = limit;
        memory.queue_len = self.records.len();
        memory.queue_capacity = self.records.capacity();
        memory.queue_capacity_bytes = memory.queue_capacity * memory.record_bytes;
        memory
    }
}
