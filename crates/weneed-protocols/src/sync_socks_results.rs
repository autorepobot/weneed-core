// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Opt-in bounded Sync records using the same Q2 allocation-transfer helpers.
use crate::native_socks_results::{
    CoreNativeSocksMemorySnapshot, RecordHeap, q2_snapshot, q2_take_batch, q2_try_push,
};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// All offsets share this session's actual listener admission Instant.
/// Dispatch and relay return are separate Sync boundaries, not Native
/// `UploadReady` or its independent Close. Missing reached stages stay None.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SyncSocksSessionTimings {
    pub handshake_finished: Option<Duration>,
    pub dispatch_finished: Option<Duration>,
    pub connect_reply: Option<Duration>,
    pub relay_returned: Option<Duration>,
    pub session_finished: Option<Duration>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncSocksSessionRecord {
    pub inbound_index: usize,
    /// One-based accepted sequence, scoped to this original listener/Core.
    pub id: usize,
    pub admitted_at: Instant,
    pub peer_addr: SocketAddr,
    pub timings: Option<SyncSocksSessionTimings>,
    /// None plus panicked=true preserves the original unwind; no fake result.
    pub result: Option<Result<crate::SocksSessionTermination, crate::SocksSessionError>>,
    pub panicked: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncSocksSessionObservationSnapshot {
    pub records_observed: usize,
    pub records_dropped: usize,
    pub memory: CoreNativeSocksMemorySnapshot,
}
struct State {
    records: Vec<SyncSocksSessionRecord>,
    observed: usize,
    dropped: usize,
    memory: CoreNativeSocksMemorySnapshot,
}
pub struct SyncSocksSessionResults(Mutex<State>);
impl SyncSocksSessionResults {
    #[must_use]
    pub fn new(active: usize) -> Self {
        Self(Mutex::new(State {
            records: Vec::new(),
            observed: 0,
            dropped: 0,
            memory: CoreNativeSocksMemorySnapshot {
                record_bytes: std::mem::size_of::<SyncSocksSessionRecord>(),
                report_bytes: std::mem::size_of::<SyncSocksSessionTimings>(),
                observer_bytes: std::mem::size_of::<Self>(),
                observation_state_bytes: std::mem::size_of::<State>(),
                queue_limit: 2 * active,
                ..CoreNativeSocksMemorySnapshot::default()
            },
        }))
    }
    pub fn record(&self, record: SyncSocksSessionRecord) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.observed = state.observed.saturating_add(1);
        let limit = state.memory.queue_limit;
        let State {
            records, memory, ..
        } = &mut *state;
        if q2_try_push(records, memory, limit, record, |_| RecordHeap {
            string_len: 0,
            string_capacity: 0,
        })
        .is_err()
        {
            state.dropped = state.dropped.saturating_add(1);
        }
    }
    pub fn drain(&self) -> Vec<SyncSocksSessionRecord> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let State {
            records, memory, ..
        } = &mut *state;
        q2_take_batch(records, memory)
    }
    pub fn snapshot(&self) -> SyncSocksSessionObservationSnapshot {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        SyncSocksSessionObservationSnapshot {
            records_observed: state.observed,
            records_dropped: state.dropped,
            memory: q2_snapshot(&state.records, state.memory),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn record(id: usize) -> SyncSocksSessionRecord {
        SyncSocksSessionRecord {
            inbound_index: 0,
            id,
            admitted_at: Instant::now(),
            peer_addr: "127.0.0.1:1".parse().unwrap(),
            timings: None,
            result: None,
            panicked: true,
        }
    }
    #[test]
    fn sync_q2_limit_rejects_and_transfers_without_historical_capacity() {
        let store = SyncSocksSessionResults::new(1);
        assert_eq!(store.snapshot().memory.queue_capacity, 0);
        store.record(record(1));
        store.record(record(2));
        store.record(record(3));
        let s = store.snapshot();
        assert_eq!(
            (s.records_observed, s.records_dropped, s.memory.queue_len),
            (3, 1, 2)
        );
        let batch = store.drain();
        assert_eq!(batch.iter().map(|r| r.id).collect::<Vec<_>>(), vec![1, 2]);
        let s = store.snapshot();
        assert_eq!(
            (
                s.memory.queue_len,
                s.memory.queue_capacity,
                s.memory.drained_records
            ),
            (0, 0, 2)
        );
        assert_eq!(s.memory.drain_record_move_bytes_total, 0);
        assert_eq!(s.memory.consumer_retained_bytes, None);
        store.record(record(4));
        assert_eq!(store.drain()[0].id, 4);
    }
}
