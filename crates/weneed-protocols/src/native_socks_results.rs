// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared bounded native SOCKS result storage; the caller owns its mutex.

/// Container storage observations, not allocator commit or resident memory.
/// Cumulative drain values describe ownership handed to callers, whose later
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
    /// Transferring an entire storage allocation contributes zero.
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

/// Append under the caller's existing observation mutex. Rejection returns
/// the unchanged record so the caller can release it after unlocking.
///
/// # Errors
///
/// Returns `Err(record)` when `records.len()` has reached `limit`.
pub fn q2_try_push<R>(
    records: &mut Vec<R>,
    memory: &mut CoreNativeSocksMemorySnapshot,
    limit: usize,
    record: R,
    heap: impl FnOnce(&R) -> RecordHeap,
) -> Result<(), R> {
    if records.len() == limit {
        return Err(record);
    }
    let previous_capacity = records.capacity();
    let previous_len = records.len();
    let heap = heap(&record);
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
    records.push(record);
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

/// Transfer the allocation with its records. The observer keeps no historical
/// batch capacity; the returned Vec owns its later release.
pub fn q2_take_batch<R>(
    records: &mut Vec<R>,
    memory: &mut CoreNativeSocksMemorySnapshot,
) -> Vec<R> {
    let records = std::mem::take(records);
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

/// Snapshot live Vec allocation while preserving every cumulative field.
#[must_use]
pub fn q2_snapshot<R>(
    records: &Vec<R>,
    mut memory: CoreNativeSocksMemorySnapshot,
) -> CoreNativeSocksMemorySnapshot {
    memory.queue_len = records.len();
    memory.queue_capacity = records.capacity();
    memory.queue_capacity_bytes = memory.queue_capacity * memory.record_bytes;
    memory
}
