// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared raw async server observation: bounded counters, gauges and the
//! instrumented socket adapter. The observer owns only numbers; it never
//! retains a socket, task, runtime or bridge ownership.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::encryption_server_async_buffer::{
    EncryptionServerBufferSnapshot, EncryptionServerBufferState,
};
use crate::raw_server_async_bridge::RawServerEstablishState;
use crate::reality_server_async_observe::{RealityServerAsyncObserver, RealityServerAsyncSnapshot};

const MAX_RECORDED_FAILURE_BYTES: usize = 4_096;

#[cfg(all(any(test, feature = "test-support"), feature = "transport-ws"))]
#[test]
fn ws_failed_protocol_snapshot_and_retirement_stay_separate_and_bounded() {
    use crate::ws_transport::{
        WsClosureFailure, WsClosureSnapshot, WsFailureOperation, WsRetirementError,
        WsRetirementErrorSource, WsRetirementJoin, WsRetirementOutcome,
    };
    let observer = RawServerAsyncObserver::new(4, 4);
    let at = std::time::Instant::now();
    let pre = WsClosureSnapshot {
        first_failure: Some(WsClosureFailure {
            at,
            operation: WsFailureOperation::CarrierShutdown,
            error: WsRetirementError {
                kind: io::ErrorKind::ConnectionReset,
                raw_os_error: Some(10054),
                source: WsRetirementErrorSource::Io,
                message: "first source".into(),
            },
        }),
        ..WsClosureSnapshot::default()
    };
    observer.record_ws_retirement(WsRetirementJoin {
        snapshot: pre.clone(),
        error: None,
        origin: crate::ws_transport::WsRetirementOrigin::Established,
    });
    let failed = observer.snapshot();
    assert_eq!(failed.ws_protocol_closes, 0);
    assert_eq!(failed.ws_protocol_close_failures, 1);
    assert_eq!(failed.first_ws_closure_failure, Some(pre.clone()));
    assert!(failed.first_ws_retirement_failure.is_none());
    let post = WsClosureSnapshot {
        local_shutdown_at: Some(at),
        protocol_closed_at: Some(at),
        retired_at: Some(at),
        outcome: Some(WsRetirementOutcome::Deadline),
        retirement_error: Some(WsRetirementError {
            kind: io::ErrorKind::TimedOut,
            raw_os_error: None,
            source: WsRetirementErrorSource::Io,
            message: "retirement only".into(),
        }),
        ..WsClosureSnapshot::default()
    };
    observer.record_ws_retirement(WsRetirementJoin {
        snapshot: post.clone(),
        error: None,
        origin: crate::ws_transport::WsRetirementOrigin::Established,
    });
    let normal = WsClosureSnapshot {
        local_shutdown_at: Some(at),
        protocol_closed_at: Some(at),
        retired_at: Some(at),
        peer_eof_at: Some(at),
        outcome: Some(WsRetirementOutcome::PeerEof),
        ..WsClosureSnapshot::default()
    };
    observer.record_ws_retirement(WsRetirementJoin {
        snapshot: normal.clone(),
        error: None,
        origin: crate::ws_transport::WsRetirementOrigin::Established,
    });
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.ws_protocol_closes, 2);
    assert_eq!(snapshot.ws_protocol_close_failures, 1);
    assert_eq!(snapshot.first_ws_closure_failure, Some(pre.clone()));
    assert_eq!(snapshot.first_ws_retirement_failure, Some(post));
    assert_eq!(snapshot.last_ws_closure, Some(normal));
    assert_eq!(snapshot.ws_retirements_deadline, 1);
    assert_eq!(snapshot.ws_retirements_peer_eof, 1);
    for _ in 0..1000 {
        observer.record_ws_retirement(WsRetirementJoin {
            snapshot: pre.clone(),
            error: None,
            origin: crate::ws_transport::WsRetirementOrigin::Established,
        });
    }
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.first_ws_closure_failure, Some(pre));
    assert_eq!(snapshot.ws_retirement_test_observations.len(), 16);
    assert!(snapshot.ws_closure_observation_heap_bytes <= 3 * 2 * 4096);
}

#[derive(Default)]
struct GaugePair {
    current: AtomicUsize,
    peak: AtomicUsize,
}

impl GaugePair {
    fn increment(&self) {
        let current = self.current.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak.fetch_max(current, Ordering::AcqRel);
    }

    fn decrement(&self) {
        self.current.fetch_sub(1, Ordering::AcqRel);
    }

    fn set(&self, value: usize) {
        self.current.store(value, Ordering::Release);
        self.peak.fetch_max(value, Ordering::AcqRel);
    }

    fn get(&self) -> usize {
        self.current.load(Ordering::Acquire)
    }

    fn get_peak(&self) -> usize {
        self.peak.load(Ordering::Acquire)
    }
}

#[derive(Default)]
struct RawFirstFailures {
    handshake: Option<Box<str>>,
    dispatch: Option<Box<str>>,
    relay: Option<Box<str>>,
}

#[derive(Default)]
struct AlpnObservation {
    observed: bool,
    first: Option<Box<[u8]>>,
    different: usize,
}

#[cfg(feature = "transport-ws")]
#[derive(Clone, Default)]
struct WsRetirementObservation {
    protocol_closes: usize,
    peer_eof: usize,
    errors: usize,
    forced: usize,
    deadline: usize,
    cancelled: usize,
    post_close_data: usize,
    first_failure: Option<crate::ws_transport::WsClosureSnapshot>,
    protocol_failures: usize,
    first_close_failure: Option<crate::ws_transport::WsClosureSnapshot>,
    last_closure: Option<crate::ws_transport::WsClosureSnapshot>,
    #[cfg(any(test, feature = "test-support"))]
    test_observations: Vec<crate::ws_transport::WsClosureSnapshot>,
}

/// Numeric state shared by every task of one raw async server generation.
pub struct RawServerAsyncState {
    pub listener_alive: AtomicBool,
    pub owner_alive: AtomicBool,
    pub runtime_alive: AtomicBool,
    pub frontend_drain_timed_out: AtomicBool,
    pub active_capacity: usize,
    pub handshake_capacity: usize,
    reserved_active: GaugePair,
    reserved_handshakes: GaugePair,
    active: GaugePair,
    handshakes: GaugePair,
    native_dispatch: GaugePair,
    native_submitted: AtomicUsize,
    native_finished: AtomicUsize,
    session_tasks: GaugePair,
    accepted: AtomicUsize,
    tasks_started: AtomicUsize,
    tasks_finished: AtomicUsize,
    tasks_joined: AtomicUsize,
    task_panics: AtomicUsize,
    tasks_aborted: AtomicUsize,
    owner_panics: AtomicUsize,
    accept_failures: AtomicUsize,
    raw_io_pending: GaugePair,
    raw_reads_pending: GaugePair,
    raw_writes_pending: GaugePair,
    raw_shutdowns_pending: GaugePair,
    target_reads_pending: GaugePair,
    target_writes_pending: GaugePair,
    handshake_failures: AtomicUsize,
    handshakes_cancelled: AtomicUsize,
    dispatch_failures: AtomicUsize,
    sessions_started: AtomicUsize,
    sessions_completed: AtomicUsize,
    sessions_blocked: AtomicUsize,
    sessions_cancelled: AtomicUsize,
    relay_failures: AtomicUsize,
    tls_handshakes_completed: AtomicUsize,
    tls13_handshakes: AtomicUsize,
    tls_handshake_failures: AtomicUsize,
    tls_handshakes_cancelled: AtomicUsize,
    alpn: Mutex<AlpnObservation>,
    vless_responses_flushed: AtomicUsize,
    close_notify_received: AtomicUsize,
    close_notify_sent: AtomicUsize,
    tcp_write_shutdowns: AtomicUsize,
    read_poll_waits: AtomicUsize,
    write_poll_waits: AtomicUsize,
    application_bytes_read: AtomicU64,
    application_bytes_accepted: AtomicU64,
    first_failures: Mutex<RawFirstFailures>,
    #[cfg(feature = "transport-ws")]
    ws_retirement: Mutex<WsRetirementObservation>,
    encryption_one_rtt_handshakes: AtomicUsize,
    encryption_zero_rtt_handshakes: AtomicUsize,
    encryption_direct_read_committed: AtomicUsize,
    encryption_direct_write_committed: AtomicUsize,
    encryption_direct_raw_read_bytes: AtomicU64,
    encryption_direct_raw_write_accepted_bytes: AtomicU64,
    encryption_buffers: Arc<EncryptionServerBufferState>,
    bridge: Mutex<Option<Arc<RawServerEstablishState>>>,
    reality: Mutex<Option<RealityServerAsyncObserver>>,
    accept_stop: crate::policy_types::AcceptStopSignal,
}

/// Cloneable bounded observation handle for one raw async server generation.
#[derive(Clone)]
pub struct RawServerAsyncObserver(Arc<RawServerAsyncState>);

/// Terminal numeric snapshot of the raw async server engine. `None`-free by
/// construction: the snapshot exists only when an async engine was installed.
#[allow(
    clippy::struct_excessive_bools,
    reason = "The alive/drain flags are independent observed lifecycle facts, one per fixture SNAPSHOT field, not a state machine"
)]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RawServerAsyncSnapshot {
    pub listener_alive: bool,
    pub owner_alive: bool,
    pub runtime_alive: bool,
    pub worker_threads: usize,
    pub frontend_drain_timed_out: bool,
    pub active_capacity: usize,
    pub handshake_capacity: usize,
    pub reserved_active: usize,
    pub reserved_handshakes: usize,
    pub active: usize,
    pub active_peak: usize,
    pub handshakes: usize,
    pub handshake_peak: usize,
    pub accepted: usize,
    pub tasks_started: usize,
    pub tasks_finished: usize,
    pub tasks_joined: usize,
    pub session_tasks: usize,
    pub session_task_peak: usize,
    pub raw_io: usize,
    pub raw_io_peak: usize,
    pub raw_reads_pending: usize,
    pub raw_reads_pending_peak: usize,
    pub raw_writes_pending: usize,
    pub raw_writes_pending_peak: usize,
    pub raw_shutdowns_pending: usize,
    pub raw_shutdowns_pending_peak: usize,
    pub target_reads_pending: usize,
    pub target_reads_pending_peak: usize,
    pub target_writes_pending: usize,
    pub target_writes_pending_peak: usize,
    pub task_panics: usize,
    pub tasks_aborted: usize,
    pub owner_panics: usize,
    pub accept_failures: usize,
    pub bridge_queued: usize,
    pub bridge_inflight_capacity: usize,
    pub bridge_inflight: usize,
    pub bridge_inflight_peak: usize,
    pub bridge_queue_peak: usize,
    pub bridge_active: usize,
    pub bridge_active_peak: usize,
    pub bridge_submitted: usize,
    pub bridge_finished: usize,
    pub bridge_skipped: usize,
    pub bridge_dropped_replies: usize,
    pub bridge_panics: usize,
    pub bridge_worker_alive: usize,
    pub handshake_failures: usize,
    pub handshakes_cancelled: usize,
    pub dispatch_failures: usize,
    pub sessions_started: usize,
    pub sessions_completed: usize,
    pub sessions_blocked: usize,
    pub sessions_cancelled: usize,
    pub relay_failures: usize,
    pub worker_panics: usize,
    pub tls_handshakes_completed: usize,
    pub tls13_handshakes: usize,
    pub tls_handshake_failures: usize,
    pub tls_handshakes_cancelled: usize,
    pub first_negotiated_alpn: Option<Box<[u8]>>,
    pub different_alpn_selections: usize,
    pub vless_responses_flushed: usize,
    pub close_notify_received: usize,
    pub close_notify_sent: usize,
    pub tcp_write_shutdowns: usize,
    pub read_poll_waits: usize,
    pub write_poll_waits: usize,
    pub application_bytes_read: u64,
    pub application_bytes_accepted: u64,
    pub first_handshake_failure: Option<Box<str>>,
    pub first_dispatch_failure: Option<Box<str>>,
    pub first_relay_failure: Option<Box<str>>,
    #[cfg(feature = "transport-ws")]
    pub ws_protocol_closes: usize,
    #[cfg(feature = "transport-ws")]
    pub ws_retirements_peer_eof: usize,
    #[cfg(feature = "transport-ws")]
    pub ws_retirement_errors: usize,
    #[cfg(feature = "transport-ws")]
    pub ws_retirements_forced: usize,
    #[cfg(feature = "transport-ws")]
    pub ws_retirements_deadline: usize,
    #[cfg(feature = "transport-ws")]
    pub ws_retirements_cancelled: usize,
    #[cfg(feature = "transport-ws")]
    pub ws_retirements_post_close_data: usize,
    #[cfg(feature = "transport-ws")]
    pub first_ws_retirement_failure: Option<crate::ws_transport::WsClosureSnapshot>,
    /// Protocol-close failures before the independent retirement stage.
    #[cfg(feature = "transport-ws")]
    pub ws_protocol_close_failures: usize,
    #[cfg(feature = "transport-ws")]
    pub first_ws_closure_failure: Option<crate::ws_transport::WsClosureSnapshot>,
    /// One bounded latest snapshot, including normal, failed and cancelled IO.
    #[cfg(feature = "transport-ws")]
    pub last_ws_closure: Option<crate::ws_transport::WsClosureSnapshot>,
    /// Heap capacity owned by the three bounded retained closure snapshots.
    #[cfg(feature = "transport-ws")]
    pub ws_closure_observation_heap_bytes: usize,
    /// Unit-test evidence only; at most sixteen joined metadata snapshots.
    /// Tests compare the length with the total counter to detect truncation.
    #[cfg(all(any(test, feature = "test-support"), feature = "transport-ws"))]
    pub ws_retirement_test_observations: Vec<crate::ws_transport::WsClosureSnapshot>,
    /// Completed VLESS Encryption handshakes, distinct from TLS early data.
    pub encryption_one_rtt_handshakes: usize,
    pub encryption_zero_rtt_handshakes: usize,
    pub encryption_direct_read_committed: usize,
    pub encryption_direct_write_committed: usize,
    pub encryption_direct_raw_read_bytes: u64,
    pub encryption_direct_raw_write_accepted_bytes: u64,
    pub encryption_buffers: EncryptionServerBufferSnapshot,
    pub reality: Option<RealityServerAsyncSnapshot>,
}

pub(crate) struct NativeDispatchGuard<'a>(&'a RawServerAsyncState);

impl Drop for NativeDispatchGuard<'_> {
    fn drop(&mut self) {
        self.0.native_dispatch.decrement();
        self.0.native_finished.fetch_add(1, Ordering::AcqRel);
    }
}

impl RawServerAsyncObserver {
    pub(crate) fn dispatch_started(&self) -> NativeDispatchGuard<'_> {
        self.0.native_submitted.fetch_add(1, Ordering::AcqRel);
        self.0.native_dispatch.increment();
        NativeDispatchGuard(&self.0)
    }

    pub fn record_encryption_handshake(
        &self,
        mode: crate::vless_encryption_server_async::ServerEncryptionHandshakeMode,
    ) {
        use crate::vless_encryption_server_async::ServerEncryptionHandshakeMode;
        let counter = match mode {
            ServerEncryptionHandshakeMode::OneRtt => &self.0.encryption_one_rtt_handshakes,
            ServerEncryptionHandshakeMode::ZeroRtt => &self.0.encryption_zero_rtt_handshakes,
        };
        counter.fetch_add(1, Ordering::AcqRel);
    }
    #[cfg(feature = "transport-ws")]
    pub fn record_ws_retirement(&self, retirement: crate::ws_transport::WsRetirementJoin) {
        self.record_ws_closure(retirement.into_snapshot());
    }

    #[cfg(feature = "transport-ws")]
    pub(crate) fn record_ws_closure(&self, snapshot: crate::ws_transport::WsClosureSnapshot) {
        use crate::ws_transport::WsRetirementOutcome;
        let mut state = self
            .0
            .ws_retirement
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.protocol_closes += usize::from(snapshot.protocol_closed_at.is_some());
        if snapshot.protocol_closed_at.is_none() && snapshot.first_failure.is_some() {
            state.protocol_failures += 1;
            if state.first_close_failure.is_none() {
                state.first_close_failure = Some(snapshot.clone());
            }
        }
        state.last_closure = Some(snapshot.clone());
        #[cfg(any(test, feature = "test-support"))]
        if state.test_observations.len() < 16 {
            state.test_observations.push(snapshot.clone());
        }
        match snapshot.outcome {
            Some(WsRetirementOutcome::PeerEof) => state.peer_eof += 1,
            Some(WsRetirementOutcome::IoError) => state.errors += 1,
            Some(WsRetirementOutcome::PostCloseData) => {
                state.errors += 1;
                state.post_close_data += 1;
            }
            Some(WsRetirementOutcome::Deadline) => {
                state.forced += 1;
                state.deadline += 1;
            }
            Some(WsRetirementOutcome::Cancelled) => {
                state.forced += 1;
                state.cancelled += 1;
            }
            None => {}
        }
        if snapshot.retired_at.is_some()
            && snapshot.outcome != Some(WsRetirementOutcome::PeerEof)
            && state.first_failure.is_none()
        {
            state.first_failure = Some(snapshot);
        }
    }

    /// Accumulates one finished inner-Encryption Direct outcome.
    /// These counts are the Encryption record AEAD transitions only; the
    /// Reality outer-TLS Direct counters stay separate and are never
    /// populated by this path.
    pub fn record_encryption_direct(
        &self,
        direct: weneed_stream_transport::encryption_direct::EncryptionDirectSnapshot,
    ) {
        self.0
            .encryption_direct_read_committed
            .fetch_add(usize::from(direct.read_committed), Ordering::AcqRel);
        self.0
            .encryption_direct_write_committed
            .fetch_add(usize::from(direct.write_committed), Ordering::AcqRel);
        self.0
            .encryption_direct_raw_read_bytes
            .fetch_add(direct.raw_read_bytes, Ordering::Relaxed);
        self.0
            .encryption_direct_raw_write_accepted_bytes
            .fetch_add(direct.raw_write_accepted_bytes, Ordering::Relaxed);
    }

    pub fn record_reality_direct(
        &self,
        direct: weneed_stream_transport::reality_direct::RealityDirectSnapshot,
    ) {
        let reality = self
            .0
            .reality
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(reality) = reality {
            reality.direct_finished(direct);
        }
    }

    #[must_use]
    pub fn new(active_capacity: usize, handshake_capacity: usize) -> Self {
        Self(Arc::new(RawServerAsyncState {
            listener_alive: AtomicBool::new(false),
            owner_alive: AtomicBool::new(false),
            runtime_alive: AtomicBool::new(false),
            frontend_drain_timed_out: AtomicBool::new(false),
            active_capacity,
            handshake_capacity,
            reserved_active: GaugePair::default(),
            reserved_handshakes: GaugePair::default(),
            active: GaugePair::default(),
            handshakes: GaugePair::default(),
            native_dispatch: GaugePair::default(),
            native_submitted: AtomicUsize::new(0),
            native_finished: AtomicUsize::new(0),
            session_tasks: GaugePair::default(),
            accepted: AtomicUsize::new(0),
            tasks_started: AtomicUsize::new(0),
            tasks_finished: AtomicUsize::new(0),
            tasks_joined: AtomicUsize::new(0),
            task_panics: AtomicUsize::new(0),
            tasks_aborted: AtomicUsize::new(0),
            owner_panics: AtomicUsize::new(0),
            accept_failures: AtomicUsize::new(0),
            raw_io_pending: GaugePair::default(),
            raw_reads_pending: GaugePair::default(),
            raw_writes_pending: GaugePair::default(),
            raw_shutdowns_pending: GaugePair::default(),
            target_reads_pending: GaugePair::default(),
            target_writes_pending: GaugePair::default(),
            handshake_failures: AtomicUsize::new(0),
            handshakes_cancelled: AtomicUsize::new(0),
            dispatch_failures: AtomicUsize::new(0),
            sessions_started: AtomicUsize::new(0),
            sessions_completed: AtomicUsize::new(0),
            sessions_blocked: AtomicUsize::new(0),
            sessions_cancelled: AtomicUsize::new(0),
            relay_failures: AtomicUsize::new(0),
            tls_handshakes_completed: AtomicUsize::new(0),
            tls13_handshakes: AtomicUsize::new(0),
            tls_handshake_failures: AtomicUsize::new(0),
            tls_handshakes_cancelled: AtomicUsize::new(0),
            alpn: Mutex::new(AlpnObservation::default()),
            vless_responses_flushed: AtomicUsize::new(0),
            close_notify_received: AtomicUsize::new(0),
            close_notify_sent: AtomicUsize::new(0),
            tcp_write_shutdowns: AtomicUsize::new(0),
            read_poll_waits: AtomicUsize::new(0),
            write_poll_waits: AtomicUsize::new(0),
            application_bytes_read: AtomicU64::new(0),
            application_bytes_accepted: AtomicU64::new(0),
            first_failures: Mutex::new(RawFirstFailures::default()),
            #[cfg(feature = "transport-ws")]
            ws_retirement: Mutex::new(WsRetirementObservation::default()),
            encryption_one_rtt_handshakes: AtomicUsize::new(0),
            encryption_zero_rtt_handshakes: AtomicUsize::new(0),
            encryption_direct_read_committed: AtomicUsize::new(0),
            encryption_direct_write_committed: AtomicUsize::new(0),
            encryption_direct_raw_read_bytes: AtomicU64::new(0),
            encryption_direct_raw_write_accepted_bytes: AtomicU64::new(0),
            encryption_buffers: EncryptionServerBufferState::new(),
            bridge: Mutex::new(None),
            reality: Mutex::new(None),
            accept_stop: crate::policy_types::AcceptStopSignal::new(),
        }))
    }

    #[must_use]
    pub fn accept_stop(&self) -> &crate::policy_types::AcceptStopSignal {
        &self.0.accept_stop
    }

    #[must_use]
    pub fn state(&self) -> &Arc<RawServerAsyncState> {
        &self.0
    }

    /// Registration handle for the encrypted-session buffer leases.
    #[must_use]
    pub fn encryption_buffers(&self) -> &Arc<EncryptionServerBufferState> {
        &self.0.encryption_buffers
    }

    pub fn install_bridge(&self, state: Arc<RawServerEstablishState>) {
        let mut slot = self
            .0
            .bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        debug_assert!(slot.is_none());
        *slot = Some(state);
    }

    pub fn install_reality(&self, observer: RealityServerAsyncObserver) {
        let mut slot = self
            .0
            .reality
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        debug_assert!(slot.is_none());
        *slot = Some(observer);
    }

    #[must_use]
    pub fn reality_observer(&self) -> Option<RealityServerAsyncObserver> {
        self.0
            .reality
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn listener_alive(&self, alive: bool) {
        self.0.listener_alive.store(alive, Ordering::Release);
    }

    pub fn owner_alive(&self, alive: bool) {
        self.0.owner_alive.store(alive, Ordering::Release);
    }

    pub fn runtime_alive(&self, alive: bool) {
        self.0.runtime_alive.store(alive, Ordering::Release);
    }

    pub fn frontend_drain_timed_out(&self) {
        self.0
            .frontend_drain_timed_out
            .store(true, Ordering::Release);
    }

    pub fn permit_reserved(&self, handshake: bool) {
        if handshake {
            self.0.reserved_handshakes.increment();
        } else {
            self.0.reserved_active.increment();
        }
    }

    pub fn permit_reservation_released(&self, handshake: bool) {
        if handshake {
            self.0.reserved_handshakes.decrement();
        } else {
            self.0.reserved_active.decrement();
        }
    }

    pub fn permit_admitted(&self, handshake: bool) {
        self.permit_reservation_released(handshake);
        if handshake {
            self.0.handshakes.increment();
        } else {
            self.0.active.increment();
        }
    }

    pub fn handshake_permit_released(&self) {
        self.0.handshakes.decrement();
    }

    pub fn active_permit_released(&self) {
        self.0.active.decrement();
    }

    #[allow(
        clippy::must_use_candidate,
        reason = "Increments the accepted-connection counter; callers may invoke it purely for its side effect"
    )]
    pub fn connection_accepted(&self) -> usize {
        self.0.accepted.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub(crate) fn frontend_admitted(&self) {
        // Publish admission in reverse of snapshot sampling order so a live
        // snapshot never observes active > 0 before its matching handshake or
        // task-started counter is visible.
        self.task_started();
        self.0.session_tasks.increment();
        self.0.handshakes.increment();
        self.0.active.increment();
        self.connection_accepted();
    }

    pub(crate) fn frontend_joined(&self, error: Option<&tokio::task::JoinError>) {
        self.0.session_tasks.decrement();
        self.observe_join(error);
    }

    pub fn task_started(&self) {
        self.0.tasks_started.fetch_add(1, Ordering::AcqRel);
    }

    pub fn task_finished(&self) {
        self.0.tasks_finished.fetch_add(1, Ordering::AcqRel);
    }

    pub fn session_task_count(&self, len: usize) {
        self.0.session_tasks.set(len);
    }

    pub fn task_joined(&self, result: Result<(), tokio::task::JoinError>) {
        self.observe_join(result.err().as_ref());
    }

    pub(crate) fn observe_join(&self, error: Option<&tokio::task::JoinError>) {
        self.0.tasks_joined.fetch_add(1, Ordering::AcqRel);
        if let Some(error) = error {
            if error.is_panic() {
                self.0.task_panics.fetch_add(1, Ordering::AcqRel);
            } else if error.is_cancelled() {
                self.0.tasks_aborted.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    #[must_use]
    pub fn accept_failed_since_start(&self) -> bool {
        self.0.accept_failures.load(Ordering::Acquire) != 0
    }

    pub fn accept_failed(&self) {
        self.0.accept_failures.fetch_add(1, Ordering::AcqRel);
    }

    pub fn handshake_failure(&self, failure: String) {
        self.record_handshake_cause(failure);
        self.0.handshake_failures.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn record_handshake_cause(&self, failure: String) {
        Self::record_first(
            &mut self
                .0
                .first_failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .handshake,
            failure,
        );
    }

    pub fn handshakes_cancelled(&self) {
        self.0.handshakes_cancelled.fetch_add(1, Ordering::AcqRel);
    }

    pub fn dispatch_failure(&self, failure: String) {
        Self::record_first(
            &mut self
                .0
                .first_failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .dispatch,
            failure,
        );
        self.0.dispatch_failures.fetch_add(1, Ordering::AcqRel);
    }

    pub fn relay_failure(&self, failure: String) {
        Self::record_first(
            &mut self
                .0
                .first_failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .relay,
            failure,
        );
        self.0.relay_failures.fetch_add(1, Ordering::AcqRel);
    }

    fn record_first(slot: &mut Option<Box<str>>, failure: String) {
        if slot.is_none() {
            let mut failure = failure;
            let limit = failure.floor_char_boundary(MAX_RECORDED_FAILURE_BYTES);
            failure.truncate(limit);
            *slot = Some(failure.into_boxed_str());
        }
    }

    pub fn sessions_started(&self) {
        self.0.sessions_started.fetch_add(1, Ordering::AcqRel);
    }

    pub fn sessions_completed(&self) {
        self.0.sessions_completed.fetch_add(1, Ordering::AcqRel);
    }

    pub fn sessions_blocked(&self) {
        self.0.sessions_blocked.fetch_add(1, Ordering::AcqRel);
    }

    pub fn sessions_cancelled(&self) {
        self.0.sessions_cancelled.fetch_add(1, Ordering::AcqRel);
    }

    pub fn tls_handshake_completed(&self) {
        self.tls_handshake_completed_with_version(true);
    }

    pub fn tls_handshake_completed_with_version(&self, tls13: bool) {
        self.0
            .tls_handshakes_completed
            .fetch_add(1, Ordering::AcqRel);
        if tls13 {
            self.0.tls13_handshakes.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn tls_handshake_failure(&self) {
        self.0.tls_handshake_failures.fetch_add(1, Ordering::AcqRel);
    }

    pub fn tls_handshakes_cancelled(&self) {
        self.0
            .tls_handshakes_cancelled
            .fetch_add(1, Ordering::AcqRel);
    }

    pub fn record_alpn(&self, alpn: Option<&[u8]>) {
        let mut observation = self
            .0
            .alpn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !observation.observed {
            observation.observed = true;
            observation.first = alpn.map(Into::into);
        } else if observation.first.as_deref() != alpn {
            observation.different += 1;
        }
    }

    pub fn vless_response_flushed(&self) {
        self.0
            .vless_responses_flushed
            .fetch_add(1, Ordering::AcqRel);
    }

    pub fn close_notify_received(&self) {
        self.0.close_notify_received.fetch_add(1, Ordering::AcqRel);
    }

    pub fn close_notify_sent(&self) {
        self.0.close_notify_sent.fetch_add(1, Ordering::AcqRel);
    }

    pub fn tcp_write_shutdown(&self) {
        self.0.tcp_write_shutdowns.fetch_add(1, Ordering::AcqRel);
    }

    pub fn application_bytes_read_add(&self, count: u64) {
        self.0
            .application_bytes_read
            .fetch_add(count, Ordering::AcqRel);
    }

    pub fn application_bytes_accepted_add(&self, count: u64) {
        self.0
            .application_bytes_accepted
            .fetch_add(count, Ordering::AcqRel);
    }

    fn bridge_snapshot_values(&self) -> BridgeSnapshotValues {
        let bridge = self
            .0
            .bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        bridge
            .as_ref()
            .map_or_else(|| {
                let state = &self.0;
                // Compatibility counters describe actual pending/finished dispatches.
                // Native admission has neither a worker queue nor reply channels.
                (0, 0, state.native_dispatch.get(), state.native_dispatch.get_peak(),
                 state.native_submitted.load(Ordering::Acquire),
                 state.native_finished.load(Ordering::Acquire), 0, 0, 0, 0)
            }, |state| state.snapshot_values())
    }

    fn snapshot_locked_diagnostics(&self) -> SnapshotLockedDiagnostics {
        let state = &self.0;
        let (first_negotiated_alpn, different_alpn_selections) = {
            let alpn = state
                .alpn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (alpn.first.clone(), alpn.different)
        };
        let first_failures = {
            let failures = state
                .first_failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                failures.handshake.clone(),
                failures.dispatch.clone(),
                failures.relay.clone(),
            )
        };
        let reality = state
            .reality
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(RealityServerAsyncObserver::snapshot);
        (
            first_negotiated_alpn,
            different_alpn_selections,
            first_failures,
            reality,
        )
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keeps the complete atomic snapshot field mapping together for stable-point conservation audits"
    )]
    #[must_use]
    pub fn snapshot(&self) -> RawServerAsyncSnapshot {
        let state = &self.0;
        // Sample lifecycle gauges and atomic counters BEFORE locked diagnostic
        // and sub-observer snapshots so Acquire-Release transitivity preserves
        // happens-before invariants (e.g., handshakes == 0 => reality started,
        // failure counter > 0 => first failure recorded, !owner_alive => joined).
        let listener_alive = state.listener_alive.load(Ordering::Acquire);
        let owner_alive = state.owner_alive.load(Ordering::Acquire);
        let runtime_alive = state.runtime_alive.load(Ordering::Acquire);
        let worker_threads = usize::from(runtime_alive)
            * crate::raw_server_async::RAW_SERVER_DRIVER_WORKERS;
        let frontend_drain_timed_out = state.frontend_drain_timed_out.load(Ordering::Acquire);
        let reserved_active = state.reserved_active.get();
        let reserved_handshakes = state.reserved_handshakes.get();
        let tasks_joined = state.tasks_joined.load(Ordering::Acquire);
        let tasks_finished = state.tasks_finished.load(Ordering::Acquire);
        let accepted = state.accepted.load(Ordering::Acquire);
        let active = state.active.get();
        let active_peak = state.active.get_peak();
        let handshakes = state.handshakes.get();
        let handshake_peak = state.handshakes.get_peak();
        let session_tasks = state.session_tasks.get();
        let session_task_peak = state.session_tasks.get_peak();
        let tasks_started = state.tasks_started.load(Ordering::Acquire);
        let (
            bridge_queued,
            bridge_queue_peak,
            bridge_active,
            bridge_active_peak,
            bridge_submitted,
            bridge_finished,
            bridge_skipped,
            bridge_dropped_replies,
            bridge_panics,
            bridge_worker_alive,
        ) = self.bridge_snapshot_values();
        let raw_reads = state.raw_reads_pending.get();
        let raw_writes = state.raw_writes_pending.get();
        let raw_shutdowns = state.raw_shutdowns_pending.get();
        let raw_io = state.raw_io_pending.get();
        // A snapshot can see current before increment publishes its peak.
        // Publish that genuinely observed high water too, so a later snapshot
        // after current falls cannot report a lower historical peak.
        let raw_io_peak = state
            .raw_io_pending
            .peak
            .fetch_max(raw_io, Ordering::AcqRel)
            .max(raw_io);
        let task_panics = state.task_panics.load(Ordering::Acquire);
        let (bridge_inflight_capacity, bridge_inflight, bridge_inflight_peak) = state
            .bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or_else(
                || (state.active_capacity, bridge_active, bridge_active_peak),
                |bridge| bridge.inflight_snapshot(),
            );
        let handshake_failures = state.handshake_failures.load(Ordering::Acquire);
        let handshakes_cancelled = state.handshakes_cancelled.load(Ordering::Acquire);
        let dispatch_failures = state.dispatch_failures.load(Ordering::Acquire);
        let sessions_started = state.sessions_started.load(Ordering::Acquire);
        let sessions_completed = state.sessions_completed.load(Ordering::Acquire);
        let sessions_blocked = state.sessions_blocked.load(Ordering::Acquire);
        let sessions_cancelled = state.sessions_cancelled.load(Ordering::Acquire);
        let relay_failures = state.relay_failures.load(Ordering::Acquire);
        let tls_handshakes_completed = state.tls_handshakes_completed.load(Ordering::Acquire);
        let tls13_handshakes = state.tls13_handshakes.load(Ordering::Acquire);
        let tls_handshake_failures = state.tls_handshake_failures.load(Ordering::Acquire);
        let tls_handshakes_cancelled = state.tls_handshakes_cancelled.load(Ordering::Acquire);
        let (first_negotiated_alpn, different_alpn_selections, first_failures, reality) =
            self.snapshot_locked_diagnostics();
        #[cfg(feature = "transport-ws")]
        let ws_retirement = state
            .ws_retirement
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        #[cfg(feature = "transport-ws")]
        let ws_closure_observation_heap_bytes = [
            ws_retirement.first_failure.as_ref(),
            ws_retirement.first_close_failure.as_ref(),
            ws_retirement.last_closure.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|closure| closure.heap_bytes().1)
        .sum();
        RawServerAsyncSnapshot {
            listener_alive,
            owner_alive,
            runtime_alive,
            worker_threads,
            frontend_drain_timed_out,
            active_capacity: state.active_capacity,
            handshake_capacity: state.handshake_capacity,
            reserved_active,
            reserved_handshakes,
            active,
            active_peak,
            handshakes,
            handshake_peak,
            accepted,
            tasks_started,
            tasks_finished,
            tasks_joined,
            session_tasks,
            session_task_peak,
            raw_io,
            raw_io_peak,
            raw_reads_pending: raw_reads,
            raw_reads_pending_peak: state.raw_reads_pending.get_peak(),
            raw_writes_pending: raw_writes,
            raw_writes_pending_peak: state.raw_writes_pending.get_peak(),
            raw_shutdowns_pending: raw_shutdowns,
            raw_shutdowns_pending_peak: state.raw_shutdowns_pending.get_peak(),
            target_reads_pending: state.target_reads_pending.get(),
            target_reads_pending_peak: state.target_reads_pending.get_peak(),
            target_writes_pending: state.target_writes_pending.get(),
            target_writes_pending_peak: state.target_writes_pending.get_peak(),
            task_panics,
            tasks_aborted: state.tasks_aborted.load(Ordering::Acquire),
            owner_panics: state.owner_panics.load(Ordering::Acquire),
            accept_failures: state.accept_failures.load(Ordering::Acquire),
            bridge_queued,
            bridge_inflight_capacity,
            bridge_inflight,
            bridge_inflight_peak,
            bridge_queue_peak,
            bridge_active,
            bridge_active_peak,
            bridge_submitted,
            bridge_finished,
            bridge_skipped,
            bridge_dropped_replies,
            bridge_panics,
            bridge_worker_alive,
            handshake_failures,
            handshakes_cancelled,
            dispatch_failures,
            sessions_started,
            sessions_completed,
            sessions_blocked,
            sessions_cancelled,
            relay_failures,
            worker_panics: task_panics + bridge_panics,
            tls_handshakes_completed,
            tls13_handshakes,
            tls_handshake_failures,
            tls_handshakes_cancelled,
            first_negotiated_alpn,
            different_alpn_selections,
            vless_responses_flushed: state.vless_responses_flushed.load(Ordering::Acquire),
            close_notify_received: state.close_notify_received.load(Ordering::Acquire),
            close_notify_sent: state.close_notify_sent.load(Ordering::Acquire),
            tcp_write_shutdowns: state.tcp_write_shutdowns.load(Ordering::Acquire),
            read_poll_waits: state.read_poll_waits.load(Ordering::Acquire),
            write_poll_waits: state.write_poll_waits.load(Ordering::Acquire),
            application_bytes_read: state.application_bytes_read.load(Ordering::Acquire),
            application_bytes_accepted: state.application_bytes_accepted.load(Ordering::Acquire),
            first_handshake_failure: first_failures.0,
            first_dispatch_failure: first_failures.1,
            first_relay_failure: first_failures.2,
            #[cfg(feature = "transport-ws")]
            ws_protocol_closes: ws_retirement.protocol_closes,
            #[cfg(feature = "transport-ws")]
            ws_retirements_peer_eof: ws_retirement.peer_eof,
            #[cfg(feature = "transport-ws")]
            ws_retirement_errors: ws_retirement.errors,
            #[cfg(feature = "transport-ws")]
            ws_retirements_forced: ws_retirement.forced,
            #[cfg(feature = "transport-ws")]
            ws_retirements_deadline: ws_retirement.deadline,
            #[cfg(feature = "transport-ws")]
            ws_retirements_cancelled: ws_retirement.cancelled,
            #[cfg(feature = "transport-ws")]
            ws_retirements_post_close_data: ws_retirement.post_close_data,
            #[cfg(feature = "transport-ws")]
            first_ws_retirement_failure: ws_retirement.first_failure,
            #[cfg(feature = "transport-ws")]
            ws_protocol_close_failures: ws_retirement.protocol_failures,
            #[cfg(feature = "transport-ws")]
            first_ws_closure_failure: ws_retirement.first_close_failure,
            #[cfg(feature = "transport-ws")]
            last_ws_closure: ws_retirement.last_closure,
            #[cfg(feature = "transport-ws")]
            ws_closure_observation_heap_bytes,
            #[cfg(all(any(test, feature = "test-support"), feature = "transport-ws"))]
            ws_retirement_test_observations: ws_retirement.test_observations,
            encryption_one_rtt_handshakes: state
                .encryption_one_rtt_handshakes
                .load(Ordering::Acquire),
            encryption_zero_rtt_handshakes: state
                .encryption_zero_rtt_handshakes
                .load(Ordering::Acquire),
            encryption_direct_read_committed: state
                .encryption_direct_read_committed
                .load(Ordering::Acquire),
            encryption_direct_write_committed: state
                .encryption_direct_write_committed
                .load(Ordering::Acquire),
            encryption_direct_raw_read_bytes: state
                .encryption_direct_raw_read_bytes
                .load(Ordering::Relaxed),
            encryption_direct_raw_write_accepted_bytes: state
                .encryption_direct_raw_write_accepted_bytes
                .load(Ordering::Relaxed),
            encryption_buffers: state.encryption_buffers.snapshot(),
            reality,
        }
    }
}

impl RawServerAsyncState {
    fn io_ready(&self, client_side: bool, operation: IoOperation, pending_flag: &mut bool) {
        if *pending_flag {
            *pending_flag = false;
            self.gauge(client_side, operation).decrement();
            if client_side {
                self.raw_io_pending.decrement();
            }
        }
    }

    fn io_pending(&self, client_side: bool, operation: IoOperation, pending_flag: &mut bool) {
        if client_side {
            match operation {
                IoOperation::Read => {
                    self.read_poll_waits.fetch_add(1, Ordering::AcqRel);
                }
                IoOperation::Write => {
                    self.write_poll_waits.fetch_add(1, Ordering::AcqRel);
                }
                IoOperation::Shutdown => {}
            }
        }
        if !*pending_flag {
            *pending_flag = true;
            self.gauge(client_side, operation).increment();
            if client_side {
                // Count overlapping live episodes directly: neither the
                // maximum nor the sum of directional historical peaks is
                // the peak of their simultaneous total.
                self.raw_io_pending.increment();
            }
        }
    }

    fn gauge(&self, client_side: bool, operation: IoOperation) -> &GaugePair {
        match (client_side, operation) {
            (true, IoOperation::Read) => &self.raw_reads_pending,
            (true, IoOperation::Write) => &self.raw_writes_pending,
            (true, IoOperation::Shutdown) => &self.raw_shutdowns_pending,
            (false, IoOperation::Read) => &self.target_reads_pending,
            (false, IoOperation::Write | IoOperation::Shutdown) => &self.target_writes_pending,
        }
    }
}

/// The establish bridge counter tuple (queued/peak, active/peak, submitted,
/// finished, skipped, dropped replies, panics, workers alive).
type BridgeSnapshotValues = (
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
);

/// Locked ALPN, first-failure, and Reality snapshots sampled after atomics.
type SnapshotLockedDiagnostics = (
    Option<Box<[u8]>>,
    usize,
    (Option<Box<str>>, Option<Box<str>>, Option<Box<str>>),
    Option<RealityServerAsyncSnapshot>,
);

#[derive(Clone, Copy)]
enum IoOperation {
    Read,
    Write,
    Shutdown,
}

/// TLS record-boundary tracking fed by the same ciphertext reads that rustls
/// consumes, so an EOF-time boundary answer is identical to the sync owner's
/// `TlsRecordBoundary` by construction. The async
/// split hides the adapter's private boundary state, so the raw-read layer
/// mirrors the 5-byte header/payload length framing (no protocol decisions).
#[derive(Default)]
struct TlsRecordTracker {
    header: [u8; 5],
    header_read: usize,
    payload_remaining: usize,
}

impl TlsRecordTracker {
    fn is_at_record_boundary(&self) -> bool {
        self.header_read == 0 && self.payload_remaining == 0
    }

    fn feed(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.header_read < self.header.len() {
                let take = (self.header.len() - self.header_read).min(input.len());
                let Some((head, rest)) = input.split_at_checked(take) else {
                    break;
                };
                if let Some(dst) = self
                    .header
                    .get_mut(self.header_read..self.header_read + take)
                {
                    dst.copy_from_slice(head);
                }
                self.header_read += take;
                input = rest;
                if self.header_read == self.header.len() {
                    self.payload_remaining =
                        usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                }
            } else {
                let take = self.payload_remaining.min(input.len());
                let Some((_, rest)) = input.split_at_checked(take) else {
                    break;
                };
                self.payload_remaining -= take;
                input = rest;
                if self.payload_remaining == 0 {
                    self.header_read = 0;
                }
            }
        }
    }
}

/// Shared handle answering the EOF-time TLS record-boundary question.
#[derive(Clone)]
pub struct TlsBoundaryObserver(Arc<Mutex<TlsRecordTracker>>);

impl TlsBoundaryObserver {
    pub fn is_at_record_boundary(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_at_record_boundary()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ObservedIoSide {
    Client,
    Target,
}

impl ObservedIoSide {
    const fn is_client(self) -> bool {
        matches!(self, Self::Client)
    }
}

/// One instrumented async socket. Pending episodes per direction feed the
/// raw/target gauges; client-side Pending returns additionally feed the
/// read/write wait counters (sync `wait_ready` call equivalence).
pub struct ObservedAsyncIo<IO = TcpStream> {
    inner: IO,
    state: Arc<RawServerAsyncState>,
    side: ObservedIoSide,
    read_pending: bool,
    write_pending: bool,
    shutdown_pending: bool,
    tls_tracker: Option<Arc<Mutex<TlsRecordTracker>>>,
}

impl<IO> ObservedAsyncIo<IO> {
    pub fn client_tls(
        inner: IO,
        observer: &RawServerAsyncObserver,
    ) -> (Self, TlsBoundaryObserver) {
        let tracker = Arc::new(Mutex::new(TlsRecordTracker::default()));
        let boundary = TlsBoundaryObserver(Arc::clone(&tracker));
        let mut io = Self::wrap(inner, observer, true);
        io.tls_tracker = Some(tracker);
        (io, boundary)
    }

    pub const fn inner_ref(&self) -> &IO {
        &self.inner
    }

    pub fn client(inner: IO, observer: &RawServerAsyncObserver) -> Self {
        Self::wrap(inner, observer, true)
    }

    pub fn target(inner: IO, observer: &RawServerAsyncObserver) -> Self {
        Self::wrap(inner, observer, false)
    }

    fn wrap(inner: IO, observer: &RawServerAsyncObserver, client_side: bool) -> Self {
        Self {
            inner,
            state: Arc::clone(observer.state()),
            side: if client_side {
                ObservedIoSide::Client
            } else {
                ObservedIoSide::Target
            },
            read_pending: false,
            write_pending: false,
            shutdown_pending: false,
            tls_tracker: None,
        }
    }
}

impl<IO> Drop for ObservedAsyncIo<IO> {
    fn drop(&mut self) {
        // A session task aborted by server stop (or unwound by panic) drops
        // this IO while a poll can still be parked: the pending flag is set
        // and the raw/target gauge is held, but no poll will ever complete
        // that episode. End the episode here so the pending gauges are
        // zero-convergent after drain (logical-resource zero-convergence
        // contract); io_ready no-ops on flags that are already clear.
        let state = Arc::clone(&self.state);
        let client_side = self.side.is_client();
        state.io_ready(client_side, IoOperation::Read, &mut self.read_pending);
        state.io_ready(client_side, IoOperation::Write, &mut self.write_pending);
        state.io_ready(
            client_side,
            IoOperation::Shutdown,
            &mut self.shutdown_pending,
        );
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ObservedAsyncIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &result {
            Poll::Ready(Ok(())) => {
                let read = buf.filled().get(before..).unwrap_or(&[]);
                if !read.is_empty()
                    && let Some(tracker) = &self.tls_tracker
                {
                    tracker
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .feed(read);
                }
                let this = self.get_mut();
                this.state
                    .io_ready(this.side.is_client(), IoOperation::Read, &mut this.read_pending);
            }
            Poll::Ready(Err(_)) => {
                let this = self.get_mut();
                this.state
                    .io_ready(this.side.is_client(), IoOperation::Read, &mut this.read_pending);
            }
            Poll::Pending => {
                let this = self.get_mut();
                this.state
                    .io_pending(this.side.is_client(), IoOperation::Read, &mut this.read_pending);
            }
        }
        result
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ObservedAsyncIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.after_write_poll(result, IoOperation::Write)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.after_write_poll(result, IoOperation::Write)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        match result {
            Poll::Ready(_) => {
                let this = self.get_mut();
                this.state.io_ready(
                    this.side.is_client(),
                    IoOperation::Write,
                    &mut this.write_pending,
                );
            }
            Poll::Pending => {
                let this = self.get_mut();
                this.state.io_pending(
                    this.side.is_client(),
                    IoOperation::Write,
                    &mut this.write_pending,
                );
            }
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        match result {
            Poll::Ready(_) => {
                let this = self.get_mut();
                this.state.io_ready(
                    this.side.is_client(),
                    IoOperation::Shutdown,
                    &mut this.shutdown_pending,
                );
            }
            Poll::Pending => {
                let this = self.get_mut();
                this.state.io_pending(
                    this.side.is_client(),
                    IoOperation::Shutdown,
                    &mut this.shutdown_pending,
                );
            }
        }
        result
    }
}

impl<IO: Unpin> ObservedAsyncIo<IO> {
    fn after_write_poll(
        self: Pin<&mut Self>,
        result: Poll<io::Result<usize>>,
        operation: IoOperation,
    ) -> Poll<io::Result<usize>> {
        match result {
            Poll::Ready(_) => {
                let this = self.get_mut();
                this.state
                    .io_ready(this.side.is_client(), operation, &mut this.write_pending);
            }
            Poll::Pending => {
                let this = self.get_mut();
                this.state
                    .io_pending(this.side.is_client(), operation, &mut this.write_pending);
            }
        }
        result
    }
}

impl<IO: weneed_platform_net::RecordPlaintextBudget> weneed_platform_net::RecordPlaintextBudget
    for ObservedAsyncIo<IO>
{
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.inner.effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.inner.preferred_write_chunk()
    }
}

#[cfg(test)]
#[path = "unit_tests/raw_server_async_observe_aggregate_tests.rs"]
mod aggregate_tests;
