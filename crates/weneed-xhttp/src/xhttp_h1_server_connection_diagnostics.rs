// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit, endpoint-owned H1 connection observations. No socket ownership,
//! logging, helper threads or timers are introduced by this optional sink.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;

use super::{H1ServerConnectionEnd, H1ServerConnectionReport};

pub const H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_EVENTS: usize = 8192;
pub const H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_TARGET_BYTES: usize = 256;

/// The last operation entered; it is not a claim that the operation completed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1ServerConnectionDiagnosticPhase {
    Accepted,
    TlsHandshake,
    RequestIdleRead,
    RequestHeadRead,
    RequestBodyRead,
    Handler,
    ResponseHead,
    FiniteResponse,
    StreamWaitEvent,
    ChunkPrefix,
    ChunkData,
    ChunkTerminator,
    ChunkFlush,
    ZeroChunkWrite,
    ZeroChunkFlush,
    ResponseComplete,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H1ServerChunkedCompletion {
    pub finish_seen: bool,
    pub zero_chunk_write_complete: bool,
    pub zero_chunk_flush_complete: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H1ServerCancellationState {
    pub forced: bool,
    pub draining: bool,
}

/// Exactly one terminal snapshot for an observed physical connection.
///
/// `end == None` means the owned future was dropped before producing a report.
/// It does not assert cancellation, a lifetime expiry, or another product end.
/// Times use the process's monotonic clock. `born` is the original H1 execution
/// start, which can differ from TCP accept and can be absent before H1 starts.
#[derive(Debug)]
pub struct H1ServerConnectionDiagnostic {
    pub connection: u64,
    pub local: Option<SocketAddr>,
    pub peer: Option<SocketAddr>,
    pub accepted_at: Instant,
    pub born: Option<Instant>,
    pub lifetime_deadline: Option<Instant>,
    pub at: Instant,
    pub last_request_at: Option<Instant>,
    pub last_request_target: String,
    pub target_omitted: bool,
    pub phase: H1ServerConnectionDiagnosticPhase,
    pub end: Option<H1ServerConnectionEnd>,
    pub requests: usize,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub stream_body_wire_bytes: u64,
    pub response_head_complete: bool,
    pub chunked_completion: H1ServerChunkedCompletion,
    pub cancellation: H1ServerCancellationState,
}

#[derive(Debug)]
pub struct H1ServerConnectionDiagnosticReport {
    pub capacity: usize,
    pub observed: u64,
    pub dropped: u64,
    pub records: Vec<H1ServerConnectionDiagnostic>,
}

#[derive(Debug, Default)]
struct State {
    observed: u64,
    dropped: u64,
    records: Vec<H1ServerConnectionDiagnostic>,
}

/// Disabled until explicitly attached to an endpoint. The sink retains values
/// only; holding it cannot keep a connection, application, or endpoint alive.
#[derive(Debug)]
pub struct H1ServerConnectionDiagnostics {
    capacity: usize,
    next_connection: AtomicU64,
    state: Mutex<State>,
}

impl H1ServerConnectionDiagnostics {
    /// Creates a bounded sink for both ordinary and failed connection ends.
    ///
    /// # Errors
    /// Rejects capacity zero or a value above the fixed diagnostic ceiling.
    pub fn new(capacity: usize) -> io::Result<Arc<Self>> {
        if !(1..=H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_EVENTS).contains(&capacity) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid H1 server connection diagnostic capacity",
            ));
        }
        Ok(Arc::new(Self {
            capacity,
            next_connection: AtomicU64::new(1),
            state: Mutex::new(State::default()),
        }))
    }

    /// Drain after the endpoint owner is joined. Observed/dropped totals stay
    /// cumulative; a dropped record cannot silently become a successful end.
    #[must_use]
    pub fn take_report(&self) -> H1ServerConnectionDiagnosticReport {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        H1ServerConnectionDiagnosticReport {
            capacity: self.capacity,
            observed: state.observed,
            dropped: state.dropped,
            records: std::mem::take(&mut state.records),
        }
    }

    pub(super) fn start(
        self: &Arc<Self>,
        local: Option<SocketAddr>,
        peer: Option<SocketAddr>,
        forced: CancellationToken,
        draining: CancellationToken,
    ) -> Option<Box<ConnectionDiagnosticGuard>> {
        let Ok(connection) =
            self.next_connection
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                    next.checked_add(1)
                })
        else {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.observed = state.observed.saturating_add(1);
            state.dropped = state.dropped.saturating_add(1);
            return None;
        };
        let accepted_at = Instant::now();
        Some(Box::new(ConnectionDiagnosticGuard {
            sink: Arc::clone(self),
            forced,
            draining,
            streaming_body: false,
            record: Some(H1ServerConnectionDiagnostic {
                connection,
                local,
                peer,
                accepted_at,
                born: None,
                lifetime_deadline: None,
                at: accepted_at,
                last_request_at: None,
                last_request_target: String::new(),
                target_omitted: false,
                phase: H1ServerConnectionDiagnosticPhase::Accepted,
                end: None,
                requests: 0,
                bytes_read: 0,
                bytes_written: 0,
                stream_body_wire_bytes: 0,
                response_head_complete: false,
                chunked_completion: H1ServerChunkedCompletion::default(),
                cancellation: H1ServerCancellationState::default(),
            }),
        }))
    }

    fn record(&self, record: H1ServerConnectionDiagnostic) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.observed = state.observed.saturating_add(1);
        if state.records.len() < self.capacity {
            state.records.push(record);
        } else {
            state.dropped = state.dropped.saturating_add(1);
        }
    }
}

pub(super) struct ConnectionDiagnosticGuard {
    sink: Arc<H1ServerConnectionDiagnostics>,
    forced: CancellationToken,
    draining: CancellationToken,
    streaming_body: bool,
    record: Option<H1ServerConnectionDiagnostic>,
}

impl ConnectionDiagnosticGuard {
    pub(super) fn begin_h1(&mut self, born: Instant, deadline: Option<Instant>) {
        if let Some(record) = self.record.as_mut() {
            record.born = Some(born);
            record.lifetime_deadline = deadline;
        }
    }

    pub(super) fn phase(&mut self, phase: H1ServerConnectionDiagnosticPhase) {
        if let Some(record) = self.record.as_mut() {
            record.phase = phase;
        }
    }

    pub(super) fn request_head(&mut self, target: &str) {
        self.streaming_body = false;
        if let Some(record) = self.record.as_mut() {
            let mut length = target
                .len()
                .min(H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_TARGET_BYTES);
            while !target.is_char_boundary(length) {
                length -= 1;
            }
            target[..length].clone_into(&mut record.last_request_target);
            record.target_omitted = length != target.len();
            record.last_request_at = Some(Instant::now());
            record.stream_body_wire_bytes = 0;
            record.response_head_complete = false;
            record.chunked_completion = H1ServerChunkedCompletion::default();
        }
    }

    pub(super) fn request_started(&mut self, requests: usize) {
        if let Some(record) = self.record.as_mut() {
            record.requests = requests;
        }
        self.phase(H1ServerConnectionDiagnosticPhase::Handler);
    }

    pub(super) fn read(&mut self, bytes: usize) {
        if let Some(record) = self.record.as_mut() {
            record.bytes_read = record.bytes_read.saturating_add(bytes as u64);
        }
    }

    pub(super) fn written(&mut self, bytes: usize) {
        if let Some(record) = self.record.as_mut() {
            record.bytes_written = record.bytes_written.saturating_add(bytes as u64);
            if self.streaming_body {
                record.stream_body_wire_bytes =
                    record.stream_body_wire_bytes.saturating_add(bytes as u64);
            }
        }
    }

    pub(super) fn begin_stream_body(&mut self) {
        self.streaming_body = true;
        if let Some(record) = self.record.as_mut() {
            record.response_head_complete = true;
        }
    }

    pub(super) fn finish_seen(&mut self) {
        if let Some(record) = self.record.as_mut() {
            record.chunked_completion.finish_seen = true;
        }
    }

    pub(super) fn zero_written(&mut self) {
        if let Some(record) = self.record.as_mut() {
            record.chunked_completion.zero_chunk_write_complete = true;
        }
    }

    pub(super) fn zero_flushed(&mut self) {
        if let Some(record) = self.record.as_mut() {
            record.chunked_completion.zero_chunk_flush_complete = true;
        }
    }

    pub(super) fn finish(&mut self, report: H1ServerConnectionReport) {
        if let Some(record) = self.record.as_mut() {
            record.end = Some(report.end());
            record.requests = report.requests();
            record.bytes_read = report.bytes_read();
            record.bytes_written = report.bytes_written();
        }
        self.publish();
    }

    fn publish(&mut self) {
        if let Some(mut record) = self.record.take() {
            record.at = Instant::now();
            record.cancellation = H1ServerCancellationState {
                forced: self.forced.is_cancelled(),
                draining: self.draining.is_cancelled(),
            };
            self.sink.record(record);
        }
    }
}

impl Drop for ConnectionDiagnosticGuard {
    fn drop(&mut self) {
        // No product report was obtained: retain phase/counters without
        // inventing the reason why the owned future disappeared.
        self.publish();
    }
}

#[cfg(test)]
#[path = "unit_tests/xhttp_h1_server_connection_diagnostics_tests.rs"]
mod tests;
