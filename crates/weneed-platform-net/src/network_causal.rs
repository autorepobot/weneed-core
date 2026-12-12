// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded, structured network-source/lease causal observation.
//!
//! Events contain identities and state transitions only. The recorder owns no
//! socket, task, lease, or authority strong reference and performs no I/O.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use crate::{NetworkPath, ResolverScope};

pub const NETWORK_CAUSAL_EVENT_CAPACITY: usize = 512;
pub const NETWORK_CAUSAL_EXPORT_LIMIT: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkCausalEventKind {
    AuthorityStarted,
    SourceAccepted,
    LeaseCommitted,
    LeaseSelectedForCancellation,
    CancellationSignalled,
    AbortTaken,
    AbortInvoked,
    AbortReturned,
    OwnerCancellationObserved,
    TransportError,
    TransportEof,
    LeaseDropped,
    AuthorityStopped,
}

impl NetworkCausalEventKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthorityStarted => "authority_started",
            Self::SourceAccepted => "source_accepted",
            Self::LeaseCommitted => "lease_committed",
            Self::LeaseSelectedForCancellation => "lease_selected_for_cancellation",
            Self::CancellationSignalled => "cancellation_signalled",
            Self::AbortTaken => "abort_taken",
            Self::AbortInvoked => "abort_invoked",
            Self::AbortReturned => "abort_returned",
            Self::OwnerCancellationObserved => "owner_cancellation_observed",
            Self::TransportError => "transport_error",
            Self::TransportEof => "transport_eof",
            Self::LeaseDropped => "lease_dropped",
            Self::AuthorityStopped => "authority_stopped",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkCancellationCause {
    SourceSnapshot,
    ConfirmedNegativeFact,
    ScopeStop,
    AuthorityDrop,
    Unknown,
}

impl NetworkCancellationCause {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceSnapshot => "source_snapshot",
            Self::ConfirmedNegativeFact => "confirmed_negative_fact",
            Self::ScopeStop => "scope_stop",
            Self::AuthorityDrop => "authority_drop",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkOwnerKind {
    RawIo,
    RawEstablishment,
    DirectTcpRead,
    DirectTcpWrite,
    DirectUdp,
    GrpcParent,
    GrpcStream,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    QuicParent,
    ConfiguredDoh,
    Unknown,
    /// TUN flow supervisor consuming an already-signalled lease while handling
    /// its generic stop; this does not claim a physical read or write poll.
    TunFlowStop,
}

impl NetworkOwnerKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RawIo => "raw_io",
            Self::RawEstablishment => "raw_establishment",
            Self::DirectTcpRead => "direct_tcp_read",
            Self::DirectTcpWrite => "direct_tcp_write",
            Self::DirectUdp => "direct_udp",
            Self::GrpcParent => "grpc_parent",
            Self::GrpcStream => "grpc_stream",
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            Self::QuicParent => "quic_parent",
            Self::ConfiguredDoh => "configured_doh",
            Self::Unknown => "unknown",
            Self::TunFlowStop => "tun_flow_stop",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkTransportOperation {
    Read,
    Write,
    Flush,
    Shutdown,
}

impl NetworkTransportOperation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Flush => "flush",
            Self::Shutdown => "shutdown",
        }
    }
}

#[derive(Clone, Debug)]
pub struct NetworkCausalEvent {
    pub event_sequence: u64,
    /// Capture time at the instrumented operation. Concurrent records can
    /// arrive out of capture-time order; append order is not causal order.
    pub monotonic_nanos: u64,
    /// Recorder append time, assigned under the recorder lock.
    pub recorded_monotonic_nanos: u64,
    pub authority_id: u64,
    pub kind: NetworkCausalEventKind,
    pub lease_id: Option<u64>,
    pub scope: Option<ResolverScope>,
    pub path: Option<NetworkPath>,
    pub source_epoch: Option<u64>,
    pub source_sequence: Option<u64>,
    pub cause: Option<NetworkCancellationCause>,
    pub first_effective: Option<bool>,
    pub related_event: Option<u64>,
    pub owner: Option<NetworkOwnerKind>,
    pub transport_operation: Option<NetworkTransportOperation>,
    pub transport_error: Option<io::ErrorKind>,
    pub late_abort: Option<bool>,
    pub invalidated_paths: Vec<crate::PathId>,
    pub confirmed_losses: Option<usize>,
}

impl NetworkCausalEvent {
    #[must_use]
    pub fn new(authority_id: u64, kind: NetworkCausalEventKind) -> Self {
        Self {
            event_sequence: 0,
            monotonic_nanos: monotonic_nanos(),
            recorded_monotonic_nanos: 0,
            authority_id,
            kind,
            lease_id: None,
            scope: None,
            path: None,
            source_epoch: None,
            source_sequence: None,
            cause: None,
            first_effective: None,
            related_event: None,
            owner: None,
            transport_operation: None,
            transport_error: None,
            late_abort: None,
            invalidated_paths: Vec::new(),
            confirmed_losses: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkCausalSummary {
    pub authority_id: u64,
    pub process_id: u32,
    pub capacity: usize,
    pub latest_sequence: u64,
    pub retained_first_sequence: Option<u64>,
    pub dropped_events: u64,
    pub sequence_exhausted: bool,
    pub authority_stopped: bool,
    pub authority_drop_started: bool,
}

#[derive(Clone, Debug)]
pub struct NetworkCausalExport {
    pub summary: NetworkCausalSummary,
    pub after_sequence: u64,
    pub export_limit: usize,
    pub events: Vec<NetworkCausalEvent>,
    pub gap: bool,
    pub truncated: bool,
    pub complete: bool,
}

#[derive(Debug)]
struct RecorderState {
    events: VecDeque<NetworkCausalEvent>,
    next_sequence: u64,
    dropped_events: u64,
    sequence_exhausted: bool,
    authority_stopped: bool,
    authority_drop_started: bool,
}

/// One per-authority bounded ring. Cloning this handle retains only the log.
#[derive(Clone, Debug)]
pub struct NetworkCausalRecorder {
    authority_id: u64,
    state: Arc<Mutex<RecorderState>>,
}

impl NetworkCausalRecorder {
    #[must_use]
    pub fn new(authority_id: u64) -> Self {
        let recorder = Self {
            authority_id,
            state: Arc::new(Mutex::new(RecorderState {
                events: VecDeque::with_capacity(NETWORK_CAUSAL_EVENT_CAPACITY),
                next_sequence: 1,
                dropped_events: 0,
                sequence_exhausted: false,
                authority_stopped: false,
                authority_drop_started: false,
            })),
        };
        recorder.record(NetworkCausalEvent::new(
            authority_id,
            NetworkCausalEventKind::AuthorityStarted,
        ));
        recorder
    }

    #[must_use]
    pub fn authority_id(&self) -> u64 {
        self.authority_id
    }

    /// Returns the actual recorded sequence, or zero only when sequence space
    /// is exhausted. Callers must not treat zero as a valid correlation ID.
    pub fn record(&self, mut event: NetworkCausalEvent) -> u64 {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.next_sequence == 0 {
            state.sequence_exhausted = true;
            state.dropped_events = state.dropped_events.saturating_add(1);
            return 0;
        }
        let sequence = state.next_sequence;
        event.event_sequence = sequence;
        event.recorded_monotonic_nanos = monotonic_nanos();
        if state.events.len() == NETWORK_CAUSAL_EVENT_CAPACITY {
            let _ = state.events.pop_front();
            state.dropped_events = state.dropped_events.saturating_add(1);
        }
        state.events.push_back(event);
        state.next_sequence = state.next_sequence.checked_add(1).unwrap_or(0);
        if state.next_sequence == 0 {
            state.sequence_exhausted = true;
        }
        sequence
    }

    pub fn mark_stopped(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.authority_stopped = true;
    }

    pub fn mark_drop_started(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.authority_drop_started = true;
    }

    fn summary_locked(&self, state: &RecorderState) -> NetworkCausalSummary {
        NetworkCausalSummary {
            authority_id: self.authority_id,
            process_id: std::process::id(),
            capacity: NETWORK_CAUSAL_EVENT_CAPACITY,
            latest_sequence: state
                .events
                .back()
                .map_or(state.next_sequence.saturating_sub(1), |event| {
                    event.event_sequence
                }),
            retained_first_sequence: state.events.front().map(|event| event.event_sequence),
            dropped_events: state.dropped_events,
            sequence_exhausted: state.sequence_exhausted,
            authority_stopped: state.authority_stopped,
            authority_drop_started: state.authority_drop_started,
        }
    }

    pub fn summary(&self) -> NetworkCausalSummary {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.summary_locked(&state)
    }

    pub fn export(&self, after: u64, limit: usize) -> NetworkCausalExport {
        let limit = limit.clamp(1, NETWORK_CAUSAL_EXPORT_LIMIT);
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let summary = self.summary_locked(&state);
        let retained_first = summary.retained_first_sequence;
        let gap = retained_first.is_some_and(|first| first > after.saturating_add(1))
            || (retained_first.is_none() && summary.latest_sequence > after);
        let mut events = state
            .events
            .iter()
            .filter(|event| event.event_sequence > after)
            .take(limit)
            .cloned()
            .collect::<Vec<_>>();
        let truncated = events.last().is_some_and(|last| {
            state
                .events
                .back()
                .is_some_and(|back| back.event_sequence > last.event_sequence)
        });
        if gap {
            events.clear();
        }
        // Ring overwrites behind an already exported cursor do not lose the
        // consumer's accumulated log. Only a real cursor gap loses its data.
        let complete = !summary.sequence_exhausted && !gap && !truncated;
        NetworkCausalExport {
            summary,
            after_sequence: after,
            export_limit: limit,
            events,
            gap,
            truncated,
            complete,
        }
    }

    #[cfg(test)]
    pub fn exhaust_sequence_for_test(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .next_sequence = 0;
    }
}

pub fn monotonic_nanos() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let elapsed = EPOCH.get_or_init(Instant::now).elapsed();
    u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
}

#[derive(Clone, Debug)]
pub struct NetworkCausalEventBuilder(pub NetworkCausalEvent);

impl NetworkCausalEventBuilder {
    #[must_use]
    pub fn new(authority_id: u64, kind: NetworkCausalEventKind) -> Self {
        Self(NetworkCausalEvent::new(authority_id, kind))
    }
    #[must_use]
    pub fn lease(mut self, lease_id: u64, scope: ResolverScope) -> Self {
        self.0.lease_id = Some(lease_id);
        self.0.scope = Some(scope);
        self
    }
    #[must_use]
    pub fn source(mut self, epoch: u64, sequence: u64) -> Self {
        self.0.source_epoch = Some(epoch);
        self.0.source_sequence = Some(sequence);
        self
    }
    #[must_use]
    pub fn cause(mut self, cause: NetworkCancellationCause) -> Self {
        self.0.cause = Some(cause);
        self
    }
    #[must_use]
    pub fn related(mut self, event: u64) -> Self {
        self.0.related_event = (event != 0).then_some(event);
        self
    }
}

/// Weak-in-effect owner observation: this handle retains only the bounded log,
/// never the lease, socket, authority, or task.
#[derive(Clone, Debug)]
pub struct NetworkPathObserver {
    recorder: NetworkCausalRecorder,
    scope: ResolverScope,
    lease_id: u64,
    owner: NetworkOwnerKind,
}

impl NetworkPathObserver {
    #[must_use]
    pub fn new(
        recorder: NetworkCausalRecorder,
        scope: ResolverScope,
        lease_id: u64,
        owner: NetworkOwnerKind,
    ) -> Self {
        Self {
            recorder,
            scope,
            lease_id,
            owner,
        }
    }

    pub fn transport_error(
        &self,
        operation: NetworkTransportOperation,
        error: io::ErrorKind,
    ) {
        let mut event = NetworkCausalEventBuilder::new(
            self.scope.authority_id(),
            NetworkCausalEventKind::TransportError,
        )
        .lease(self.lease_id, self.scope)
        .0;
        event.owner = Some(self.owner);
        event.transport_operation = Some(operation);
        event.transport_error = Some(error);
        self.recorder.record(event);
    }

    pub fn transport_eof(&self, operation: NetworkTransportOperation) {
        let mut event = NetworkCausalEventBuilder::new(
            self.scope.authority_id(),
            NetworkCausalEventKind::TransportEof,
        )
        .lease(self.lease_id, self.scope)
        .0;
        event.owner = Some(self.owner);
        event.transport_operation = Some(operation);
        self.recorder.record(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_capture_keeps_occurrence_time_distinct_from_append_order() {
        let recorder = NetworkCausalRecorder::new(1);
        let earlier = NetworkCausalEvent::new(1, NetworkCausalEventKind::TransportError);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let later = NetworkCausalEvent::new(1, NetworkCausalEventKind::SourceAccepted);
        let later_sequence = recorder.record(later);
        let earlier_sequence = recorder.record(earlier);
        let batch = recorder.export(0, NETWORK_CAUSAL_EXPORT_LIMIT);
        let later = batch
            .events
            .iter()
            .find(|event| event.event_sequence == later_sequence)
            .unwrap();
        let earlier = batch
            .events
            .iter()
            .find(|event| event.event_sequence == earlier_sequence)
            .unwrap();
        assert!(later.event_sequence < earlier.event_sequence);
        assert!(earlier.monotonic_nanos < later.monotonic_nanos);
        assert!(later.recorded_monotonic_nanos <= earlier.recorded_monotonic_nanos);
        assert!(
            batch
                .events
                .iter()
                .all(|event| event.monotonic_nanos <= event.recorded_monotonic_nanos)
        );
    }

    #[test]
    fn acknowledged_history_eviction_does_not_make_the_next_export_incomplete() {
        let recorder = NetworkCausalRecorder::new(1);
        let mut cursor = 0;
        let mut received = 0;
        for _ in 0..(NETWORK_CAUSAL_EVENT_CAPACITY * 2) {
            recorder.record(NetworkCausalEvent::new(
                1,
                NetworkCausalEventKind::SourceAccepted,
            ));
            let batch = recorder.export(cursor, NETWORK_CAUSAL_EXPORT_LIMIT);
            assert!(batch.complete && !batch.gap && !batch.truncated);
            for event in batch.events {
                assert_eq!(event.event_sequence, cursor + 1);
                cursor = event.event_sequence;
                received += 1;
            }
        }
        assert_eq!(received, NETWORK_CAUSAL_EVENT_CAPACITY * 2 + 1);
        assert!(recorder.summary().dropped_events > 0);
        assert!(recorder.export(0, NETWORK_CAUSAL_EXPORT_LIMIT).gap);
    }
}
