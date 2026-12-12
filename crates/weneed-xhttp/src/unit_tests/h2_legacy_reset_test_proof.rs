// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only exact producer facts; identities name real owner invocations.
use std::fmt;
use std::io;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Instant;

fn next_owner() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestIdentity {
    pub physical_owner: u64,
    pub request_owner: u64,
    pub stream_id: u32,
    pub method: String,
    pub method_truncated: bool,
    pub created_at: Instant,
}
/// Five independent observations of one original h2 error, packed without
/// assuming any pair of predicates is mutually exclusive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct ErrorFlags(u8);

impl ErrorFlags {
    const REMOTE: u8 = 1;
    const RESET: u8 = 1 << 1;
    const IO: u8 = 1 << 2;
    const GO_AWAY: u8 = 1 << 3;
    const LIBRARY: u8 = 1 << 4;

    pub fn capture(error: &h2::Error) -> Self {
        // Keep all five original producer calls in their original order.
        let remote = error.is_remote();
        let reset = error.is_reset();
        let io = error.is_io();
        let go_away = error.is_go_away();
        let library = error.is_library();
        Self(
            u8::from(remote)
                | (u8::from(reset) << 1)
                | (u8::from(io) << 2)
                | (u8::from(go_away) << 3)
                | (u8::from(library) << 4),
        )
    }
    #[must_use]
    pub const fn remote(self) -> bool { self.0 & Self::REMOTE != 0 }
    #[must_use]
    pub const fn reset(self) -> bool { self.0 & Self::RESET != 0 }
    #[must_use]
    pub const fn io(self) -> bool { self.0 & Self::IO != 0 }
    #[must_use]
    pub const fn go_away(self) -> bool { self.0 & Self::GO_AWAY != 0 }
    #[must_use]
    pub const fn library(self) -> bool { self.0 & Self::LIBRARY != 0 }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ErrorFacts {
    pub reason: Option<h2::Reason>,
    flags: ErrorFlags,
    pub debug: String,
    pub truncated: bool,
}
impl ErrorFacts {
    fn capture(error: &h2::Error) -> Self {
        let full = format!("{error:?}");
        Self {
            reason: error.reason(),
            flags: ErrorFlags::capture(error),
            truncated: full.chars().count() > 512,
            debug: full.chars().take(512).collect(),
        }
    }
}
impl ErrorFacts {
    #[must_use]
    pub const fn remote(&self) -> bool { self.flags.remote() }
    #[must_use]
    pub const fn reset(&self) -> bool { self.flags.reset() }
    #[must_use]
    pub const fn io(&self) -> bool { self.flags.io() }
    #[must_use]
    pub const fn go_away(&self) -> bool { self.flags.go_away() }
    #[must_use]
    pub const fn library(&self) -> bool { self.flags.library() }
}

impl std::fmt::Debug for ErrorFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ErrorFacts")
            .field("reason", &self.reason)
            .field("remote", &self.flags.remote())
            .field("reset", &self.reset())
            .field("io", &self.io())
            .field("go_away", &self.go_away())
            .field("library", &self.library())
            .field("debug", &self.debug)
            .field("truncated", &self.truncated)
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResetReturn {
    PollOk(h2::Reason),
    PollErr(ErrorFacts),
    RecvErr(ErrorFacts),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResetEvent {
    pub id: usize,
    pub request: RequestIdentity,
    pub producer: &'static str,
    pub at: Instant,
    pub returned: ResetReturn,
    pub observed_stream_id: u32,
}
impl ResetEvent {
    #[must_use]
    pub fn peer_cancel(&self) -> bool {
        if self.observed_stream_id != self.request.stream_id {
            return false;
        }
        match &self.returned {
            ResetReturn::PollOk(reason) => *reason == h2::Reason::CANCEL,
            ResetReturn::PollErr(error) | ResetReturn::RecvErr(error) => {
                error.remote()
                    && error.reset()
                    && error.reason == Some(h2::Reason::CANCEL)
                    && !error.truncated
            }
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerResetProof {
    pub event: Arc<ResetEvent>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CancellationSource {
    Peer(PeerResetProof),
}
#[derive(Debug, Default)]
struct CancelState {
    first: FirstObservation<CancellationSource>,
    first_in_progress: bool,
    overlapped: bool,
}

/// Distinguishes no observation from an observed boundary with unknown source.
/// An unknown first observation must never be replaced by a later known one.
#[derive(Clone, Debug, Default)]
pub enum FirstObservation<T> {
    #[default]
    Unobserved,
    Observed(Option<T>),
}
impl<T> FirstObservation<T> {
    pub const fn is_unobserved(&self) -> bool {
        matches!(self, Self::Unobserved)
    }

    pub const fn value(&self) -> Option<&T> {
        match self {
            Self::Observed(value) => value.as_ref(),
            Self::Unobserved => None,
        }
    }
}
#[derive(Debug, Default)]
pub struct FirstCancellation {
    state: Mutex<CancelState>,
}
impl FirstCancellation {
    // Record invocation order, release the lock BEFORE original token/watch
    // wakeups, and conservatively reject overlapping transition provenance.
    pub fn begin(&self, proof: Option<PeerResetProof>) -> bool {
        self.begin_source(proof.map(CancellationSource::Peer))
    }
    fn begin_source(&self, proof: Option<CancellationSource>) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.first.is_unobserved() {
            state.first = FirstObservation::Observed(proof);
            state.first_in_progress = true;
            true
        } else {
            if state.first_in_progress {
                state.overlapped = true;
            }
            false
        }
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn end(&self, first: bool) {
        if first {
            self.state.lock().unwrap().first_in_progress = false;
        }
    }
    // Only call at an ORIGINAL branch that already observed is_cancelled=true.
    // This method never rereads a token and cannot replace an earlier unknown.
    pub fn at_cancelled_branch(&self) -> Option<PeerResetProof> {
        match self.source_at_cancelled_branch() {
            Some(CancellationSource::Peer(proof)) => Some(proof),
            _ => None,
        }
    }
    fn source_at_cancelled_branch(&self) -> Option<CancellationSource> {
        let state = self.state.lock().unwrap();
        if state.overlapped {
            None
        } else {
            state.first.value().cloned()
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestSnapshot {
    pub tcp: Option<TcpTuple>,
    pub http_path: Option<String>,
    pub request_completion: Option<CompletionKind>,
    pub request_completed_at: Option<Instant>,
    pub completion_detail: Option<String>,
    pub identity: RequestIdentity,
    pub events: Vec<ResetEvent>,
    pub failure_sources: Vec<(&'static str, Option<PeerResetProof>)>,
    pub selected_failure: Option<PeerResetProof>,
    pub legacy_failed: Option<bool>,
    pub finished_at: Option<Instant>,
    pub invalid: bool,
    pub legacy_return_debug: Option<String>,
}
/// Actual connected TCP endpoints, normalized client -> Reality server.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct TcpTuple {
    pub client: std::net::SocketAddr,
    pub server: std::net::SocketAddr,
}
/// Original `RequestCompletion` discriminant, not a reclassified error string.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionKind {
    Legacy,
    Handled,
    PacketAdmissionRejected { response_failed: bool },
    ApplicationDispatched,
    RouteFailure,
    PeerCancelledControl,
    LegacyFailure,
    ApplicationDispatchFailure,
}
impl CompletionKind {
    #[must_use]
    pub fn successful(self) -> bool {
        matches!(
            self,
            Self::Legacy | Self::Handled | Self::ApplicationDispatched
        )
    }
    #[must_use]
    pub fn known_control_cancel(self) -> bool {
        matches!(self, Self::PeerCancelledControl)
    }
}
pub struct RequestTrace {
    state: Mutex<RequestSnapshot>,
}
impl RequestTrace {
    fn new(identity: RequestIdentity) -> Self {
        let invalid = identity.method_truncated;
        Self {
            state: Mutex::new(RequestSnapshot {
                tcp: None,
                http_path: None,
                request_completion: None,
                request_completed_at: None,
                completion_detail: None,
                identity,
                events: Vec::new(),
                failure_sources: Vec::new(),
                selected_failure: None,
                legacy_failed: None,
                finished_at: None,
                invalid,
                legacy_return_debug: None,
            }),
        }
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn http_path(&self, path: &str) {
        let mut state = self.state.lock().unwrap();
        state.invalid |= state.http_path.is_some() || path.len() > 1024;
        state.http_path = Some(path.chars().take(1024).collect());
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn finished_request(&self, kind: CompletionKind, detail: Option<&str>) {
        let mut state = self.state.lock().unwrap();
        state.invalid |=
            state.request_completion.is_some() || detail.is_some_and(|d| d.len() > 2048);
        state.request_completion = Some(kind);
        state.request_completed_at = Some(Instant::now());
        state.completion_detail = detail.map(|d| d.chars().take(2048).collect());
    }
    fn event(
        &self,
        producer: &'static str,
        returned: ResetReturn,
        observed_stream_id: u32,
    ) -> Option<PeerResetProof> {
        let mut state = self.state.lock().unwrap();
        if state.events.len() >= 8 {
            state.invalid = true;
            return None;
        }
        state.invalid |= state.identity.stream_id != observed_stream_id;
        let event = ResetEvent {
            id: state.events.len(),
            request: state.identity.clone(),
            producer,
            at: Instant::now(),
            returned,
            observed_stream_id,
        };
        state.events.push(event.clone());
        event.peer_cancel().then(|| PeerResetProof { event: Arc::new(event) })
    }
    pub fn poll_reset(
        &self,
        producer: &'static str,
        returned: &Result<h2::Reason, h2::Error>,
        stream_id: u32,
    ) -> Option<PeerResetProof> {
        self.event(
            producer,
            match returned {
                Ok(reason) => ResetReturn::PollOk(*reason),
                Err(error) => ResetReturn::PollErr(ErrorFacts::capture(error)),
            },
            stream_id,
        )
    }
    pub fn recv_error(&self, error: &h2::Error, stream_id: u32) -> Option<PeerResetProof> {
        self.event(
            "RecvStream.data",
            ResetReturn::RecvErr(ErrorFacts::capture(error)),
            stream_id,
        )
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn failure_source(&self, path: &'static str, proof: Option<PeerResetProof>) {
        let mut state = self.state.lock().unwrap();
        if state.failure_sources.iter().any(|(old, _)| *old == path)
            || state.failure_sources.len() >= 3
        {
            state.invalid = true;
        } else {
            state.failure_sources.push((path, proof));
        }
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn select_failure(&self, path: &'static str) {
        let mut state = self.state.lock().unwrap();
        state.selected_failure = state
            .failure_sources
            .iter()
            .find(|(name, _)| *name == path)
            .and_then(|(_, proof)| proof.clone());
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn finished(&self, failed: bool) {
        let mut state = self.state.lock().unwrap();
        if state.finished_at.is_some() {
            state.invalid = true;
            return;
        }
        state.legacy_failed = Some(failed);
        state.finished_at = Some(Instant::now());
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn returned_debug(&self, debug: &str) {
        let mut state = self.state.lock().unwrap();
        state.invalid |= debug.chars().count() > 2048;
        state.legacy_return_debug = Some(debug.chars().take(2048).collect());
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn snapshot(&self) -> RequestSnapshot {
        self.state.lock().unwrap().clone()
    }
}
#[derive(Default)]
struct TraceState {
    tcp: Option<TcpTuple>,
    soak_pruned_successes: usize,
    soak_compacted_control_cancellations: usize,
    soak_peak_retained: usize,
    requests: Vec<Arc<RequestTrace>>,
    overflow: bool,
}
#[cfg(test)]
impl TraceState {
    fn compact_soak_history(&mut self) {
        let before = self.requests.len();
        let mut successes = 0;
        let mut controls = 0;
        self.requests.retain(|request| {
            if Arc::strong_count(request) > 1 {
                return true;
            }
            let fact = request.snapshot();
            if fact.invalid || fact.request_completed_at.is_none() {
                return true;
            }
            match fact.request_completion {
                Some(kind) if kind.successful() => {
                    successes += 1;
                    false
                }
                Some(kind) if kind.known_control_cancel() => {
                    controls += 1;
                    false
                }
                _ => true,
            }
        });
        debug_assert_eq!(before - self.requests.len(), successes + controls);
        self.soak_pruned_successes += successes;
        self.soak_compacted_control_cancellations += controls;
    }
}

#[derive(Clone)]
pub struct ConnectionTrace {
    owner: u64,
    state: Arc<Mutex<TraceState>>,
}
impl Default for ConnectionTrace {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionTrace {
    #[must_use]
    pub fn new() -> Self {
        Self {
            owner: next_owner(),
            state: Arc::default(),
        }
    }
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn with_soak_tcp(self, tcp: Option<TcpTuple>) -> Self {
        self.state.lock().unwrap().tcp = tcp;
        self
    }
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn request(&self, stream_id: u32, method: &str) -> Arc<RequestTrace> {
        let request = Arc::new(RequestTrace::new(RequestIdentity {
            physical_owner: self.owner,
            request_owner: next_owner(),
            stream_id,
            method: method.chars().take(16).collect(),
            method_truncated: method.chars().count() > 16,
            created_at: Instant::now(),
        }));
        let mut state = self.state.lock().unwrap();
        request.state.lock().unwrap().tcp = state.tcp;
        state.soak_peak_retained = state
            .soak_peak_retained
            .max(state.requests.len().saturating_add(1).min(128));
        if state.requests.len() == 128 {
            state.overflow = true;
        } else {
            state.requests.push(Arc::clone(&request));
        }
        request
    }
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn snapshots(&self) -> Vec<RequestSnapshot> {
        self.state
            .lock()
            .unwrap()
            .requests
            .iter()
            .map(|request| request.snapshot())
            .filter(|request| {
                !request.events.is_empty()
                    || request.legacy_failed == Some(true)
                    || request
                        .request_completion
                        .is_some_and(|kind| !kind.successful() && !kind.known_control_cancel())
            })
            .collect()
    }
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn overflow(&self) -> bool {
        self.state.lock().unwrap().overflow
    }
}
impl fmt::Debug for ConnectionTrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (pruned, controls, peak) = {
            let state = self.state.lock().unwrap();
            (
                state.soak_pruned_successes,
                state.soak_compacted_control_cancellations,
                state.soak_peak_retained,
            )
        };
        f.debug_struct("ConnectionTrace")
            .field("owner", &self.owner)
            .field("soak_pruned_successes", &pruned)
            .field("soak_compacted_control_cancellations", &controls)
            .field("soak_peak_retained", &peak)
            .field("events", &self.snapshots())
            .field("overflow", &self.overflow())
            .finish()
    }
}
impl PartialEq for ConnectionTrace {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
            || self.snapshots() == other.snapshots() && self.overflow() == other.overflow()
    }
}
impl Eq for ConnectionTrace {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyResetIo {
    pub proof: PeerResetProof,
    pub site: &'static str,
    pub kind: io::ErrorKind,
    pub message: String,
    pub at: Instant,
}
impl fmt::Display for LegacyResetIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for LegacyResetIo {}
#[must_use]
pub fn bound_io(
    kind: io::ErrorKind,
    message: &str,
    site: &'static str,
    proof: Option<PeerResetProof>,
) -> io::Error {
    let message = message.to_string();
    match proof {
        Some(proof) => io::Error::new(
            kind,
            LegacyResetIo {
                proof,
                site,
                kind,
                message,
                at: Instant::now(),
            },
        ),
        None => io::Error::new(kind, message),
    }
}


#[cfg(test)]
mod controls {
    use super::*;
    fn sample() -> (Arc<RequestTrace>, PeerResetProof) {
        let trace = ConnectionTrace::new().request(1, "POST");
        let proof = trace
            .poll_reset("controlled.poll_reset", &Ok(h2::Reason::CANCEL), 1)
            .unwrap();
        (trace, proof)
    }
    #[test]
    fn reset_result_requires_remote_cancel_and_original_stream() {
        let trace = ConnectionTrace::new().request(1, "POST");
        assert!(
            trace
                .poll_reset("controlled", &Ok(h2::Reason::NO_ERROR), 1)
                .is_none()
        );
        let locally_created: h2::Error = h2::Reason::CANCEL.into();
        assert!(trace.recv_error(&locally_created, 1).is_none());
        assert!(
            trace
                .poll_reset("controlled", &Ok(h2::Reason::CANCEL), 3)
                .is_none()
        );
        assert!(trace.snapshot().invalid);
        assert_eq!(trace.snapshot().events.len(), 3);
    }
    #[test]
    fn first_unknown_or_overlapping_cancellation_is_never_rewritten_by_late_reset() {
        let (_, proof) = sample();
        let unknown = FirstCancellation::default();
        let first = unknown.begin(None);
        unknown.end(first);
        let later = unknown.begin(Some(proof.clone()));
        unknown.end(later);
        assert!(unknown.at_cancelled_branch().is_none());
        let overlap = FirstCancellation::default();
        let first = overlap.begin(Some(proof.clone()));
        let reentrant = overlap.begin(None);
        overlap.end(reentrant);
        overlap.end(first);
        assert!(overlap.at_cancelled_branch().is_none());
        let known = FirstCancellation::default();
        let first = known.begin(Some(proof.clone()));
        known.end(first);
        let later = known.begin(None);
        known.end(later);
        assert_eq!(known.at_cancelled_branch(), Some(proof));
    }
    #[test]
    fn request_uses_original_selected_failure_not_any_secondary_reset() {
        let (trace, proof) = sample();
        trace.failure_source("upload", None);
        trace.failure_source("downlink", Some(proof.clone()));
        trace.select_failure("upload");
        assert!(trace.snapshot().selected_failure.is_none());
        trace.select_failure("downlink");
        assert_eq!(trace.snapshot().selected_failure, Some(proof));
    }

}

#[cfg(test)]
#[test]
fn soak_completion_compacts_handled_without_erasing_active_failure_or_control_kind() {
    let connection = ConnectionTrace::new();
    {
        let handled = connection.request(1, "POST");
        handled.finished_request(CompletionKind::Handled, None);
        assert_eq!(handled.snapshot().legacy_failed, None);
    }
    connection.state.lock().unwrap().compact_soak_history();
    assert_eq!(connection.state.lock().unwrap().requests.len(), 0);
    let active = connection.request(3, "GET");
    {
        let failed = connection.request(5, "POST");
        failed.finished_request(
            CompletionKind::RouteFailure,
            Some("original typed route failure"),
        );
    }
    {
        let control = connection.request(7, "GET");
        control.finished_request(
            CompletionKind::PeerCancelledControl,
            Some("original confirmed control cancel"),
        );
    }
    let mut state = connection.state.lock().unwrap();
    state.compact_soak_history();
    assert_eq!(state.requests.len(), 2);
    assert_eq!(state.soak_pruned_successes, 1);
    assert_eq!(state.soak_compacted_control_cancellations, 1);
    assert!(state.requests.iter().any(|r| Arc::ptr_eq(r, &active)));
    assert!(
        state
            .requests
            .iter()
            .any(|r| r.snapshot().request_completion == Some(CompletionKind::RouteFailure))
    );
    assert!(!CompletionKind::PeerCancelledControl.successful());
    assert!(!CompletionKind::LegacyFailure.successful());
}
