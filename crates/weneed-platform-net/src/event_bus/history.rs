// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One ordered history per host. Over-budget publications consume a sequence
//! number but no slot. Their gaps need no placeholders or second index.

use std::collections::VecDeque;
use std::sync::Arc;

use weneed_config_adapter::GeneralLimits;

use super::{EVENT_RING_CAPACITY, EventRecord};

pub(super) const HISTORY_BYTES: usize = 8 * 1024 * 1024;

// Upper bounds on metadata are the same on every target. They include
// queue slack and, for large records, the separate shared allocation.
// Allocator rounding and consumers' output buffers are outside the ring.
pub(super) const RECORD_BYTES: usize = 128;
pub(super) const SHARED_BYTES: usize = 80;
const SPARE_FACTOR: usize = 2;
const INLINE_COPY_LIMIT: usize = 4096;
const _: () = assert!(SPARE_FACTOR * size_of::<StoredEvent>() <= RECORD_BYTES);
const _: () = assert!(size_of::<EventRecord>() + 2 * size_of::<usize>() <= SHARED_BYTES);

// Keep ordinary notifications inline. For large payloads a reader takes
// only a handle under the lock and copies the body after releasing it.
#[derive(Clone)]
pub(super) enum StoredEvent {
    Inline(EventRecord),
    Shared(Arc<EventRecord>),
}

impl StoredEvent {
    fn new(record: EventRecord) -> Self {
        if record.data_json.len() <= INLINE_COPY_LIMIT {
            Self::Inline(record)
        } else {
            Self::Shared(Arc::new(record))
        }
    }

    fn record(&self) -> &EventRecord {
        match self {
            Self::Inline(record) => record,
            Self::Shared(record) => record,
        }
    }

    pub(super) fn seq(&self) -> u64 {
        self.record().seq
    }

    pub(super) fn into_record(self) -> EventRecord {
        match self {
            Self::Inline(record) => record,
            Self::Shared(record) => Arc::unwrap_or_clone(record),
        }
    }
}

fn charge(record: &EventRecord) -> usize {
    let overhead = if record.data_json.len() > INLINE_COPY_LIMIT {
        RECORD_BYTES + SHARED_BYTES
    } else {
        RECORD_BYTES
    };
    overhead
        .saturating_add(record.timestamp.len())
        .saturating_add(record.kind.len())
        .saturating_add(record.data_json.len())
}

fn limit(value: usize) -> usize {
    if value == 0 {
        EVENT_RING_CAPACITY
    } else {
        value.min(usize::from(GeneralLimits::MAX_MANAGEMENT_EVENTS))
    }
}

pub(super) struct History {
    entries: VecDeque<StoredEvent>,
    capacity: usize,
    bytes: usize,
    removed_through: u64,
}

impl History {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity: limit(capacity),
            bytes: 0,
            removed_through: 0,
        }
    }

    pub(super) fn oldest(&self, next: u64) -> u64 {
        self.entries.front().map_or(next, StoredEvent::seq)
    }

    pub(super) fn has_evicted(&self, cursor: u64) -> bool {
        cursor <= self.removed_through
    }

    pub(super) fn at_or_after(&self, cursor: u64) -> Option<&StoredEvent> {
        let first = self.entries.front()?;
        if cursor <= first.seq() {
            return Some(first);
        }
        // Use the constant-time dense path until a skipped event breaks it.
        let index = usize::try_from(cursor - first.seq()).ok();
        if let Some(record) = index.and_then(|n| self.entries.get(n))
            && record.seq() == cursor
        {
            return Some(record);
        }
        let offset = self.entries.partition_point(|event| event.seq() < cursor);
        self.entries.get(offset)
    }

    pub(super) fn retain(&mut self, value: EventRecord) {
        let bytes = charge(&value);
        if bytes > HISTORY_BYTES {
            return;
        }
        self.trim_for(self.capacity - 1, HISTORY_BYTES - bytes);
        // An unconstrained doubling followed by shrink_to_fit on every push
        // would repeatedly reallocate the tail of any non-power-of-two limit.
        let len = self.entries.len();
        if len == self.entries.capacity() {
            self.entries
                .reserve_exact(len.max(1).min(self.capacity - len));
        }
        self.entries.push_back(StoredEvent::new(value));
        self.bytes += bytes;
        self.release_spare();
    }

    pub(super) fn resize(&mut self, requested: usize) {
        self.capacity = limit(requested);
        self.trim_for(self.capacity, HISTORY_BYTES);
        self.release_spare();
    }

    pub(super) fn clear(&mut self) {
        self.entries = VecDeque::new();
        self.bytes = 0;
        self.removed_through = 0;
    }

    fn trim_for(&mut self, count_limit: usize, byte_limit: usize) {
        while self.entries.len() > count_limit || self.bytes > byte_limit {
            let Some(oldest) = self.entries.pop_front() else {
                break;
            };
            self.bytes -= charge(oldest.record());
            self.removed_through = oldest.seq();
        }
    }

    fn release_spare(&mut self) {
        if self.entries.capacity() > self.capacity
            || self.entries.capacity() > self.entries.len() * SPARE_FACTOR
        {
            self.entries.shrink_to_fit();
        }
    }

    #[cfg(test)]
    pub(super) fn accounting(&self) -> (usize, usize, usize, usize) {
        (
            self.entries.len(),
            self.entries.capacity(),
            self.bytes,
            self.capacity,
        )
    }
}
