// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Core-owned raw byte-stream frontend. The observation handle owns metadata,
//! while one external owner joins the shared runtime and every frontend task.
use std::io;
use std::net::SocketAddr;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

use crate::native_socks_frontend::NativeFrontendAccounting;
use crate::native_socks_results::{CoreNativeSocksMemorySnapshot, RecordHeap, SessionRecords};
use crate::socks_async_auth::{
    SocksAsyncAuthObserver, SocksAsyncAuthReport, SocksAsyncAuthSnapshot,
};
use crate::socks_async_session::AsyncSocksSessionEvent;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination};
use crate::tcp_outbound::raw::RawDispatchBundle;
use crate::vless_raw_state::{RawCounters, RawRegistry};
use crate::{CoreHostPolicy, TcpDispatcherReport};
use statistics::SessionSample;

pub(crate) mod statistics;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoreNativeRawSocksSnapshot {
    #[cfg(feature = "transport-grpc")]
    pub grpc: Option<crate::grpc_client::GrpcClientSnapshot>,
    #[cfg(feature = "transport-mkcp")]
    pub mkcp: Option<crate::MkcpClientSnapshot>,
    #[cfg(feature = "quic")]
    pub quic: Option<crate::QuicTransportSnapshot>,
    pub listener_alive: bool,
    pub owner_alive: bool,
    pub worker_threads: usize,
    pub active_capacity: usize,
    pub handshake_capacity: usize,
    pub reserved_active: usize,
    pub reserved_handshakes: usize,
    pub active_permits_peak: usize,
    pub handshake_permits_peak: usize,
    pub accepted: usize,
    pub active: usize,
    pub active_peak: usize,
    pub handshakes: usize,
    pub handshake_peak: usize,
    pub sockets: usize,
    pub tasks_started: usize,
    pub tasks_finished: usize,
    pub tasks_joined: usize,
    pub frontend_tasks: usize,
    pub frontend_task_peak: usize,
    pub session_future_bytes: usize,
    pub session_future_bytes_peak: usize,
    pub relay_socket_reads_pending: usize,
    pub relay_socket_reads_pending_peak: usize,
    pub relay_socket_writes_pending: usize,
    pub relay_socket_writes_pending_peak: usize,
    pub task_panics: usize,
    pub tasks_aborted: usize,
    pub owner_panics: usize,
    pub accept_failures: usize,
    pub reports_completed: usize,
    /// Sessions rejected by a full, enabled detail queue. Disabled recording
    /// does not count as overflow.
    pub records_dropped: usize,
    pub session_errors: usize,
    pub close_errors: usize,
    pub cancelled: usize,
    pub blocked: usize,
    pub address_rejected: usize,
    pub directions_closed: usize,
    pub downlink_eofs: usize,
    pub registry_entries: usize,
    pub establishment_attempts: usize,
    pub establishment_peak: usize,
    pub raw_io: usize,
    pub raw_io_peak: usize,
    pub raw_reads_pending: usize,
    pub raw_reads_pending_peak: usize,
    pub raw_writes_pending: usize,
    pub raw_writes_pending_peak: usize,
    pub raw_shutdowns_pending: usize,
    pub raw_shutdowns_pending_peak: usize,
    /// Physical TCP connected, Reality authentication has not yet returned.
    pub reality_handshakes: usize,
    pub reality_handshakes_peak: usize,
    /// Physical TCP connected, ordinary TLS authentication has not yet returned.
    pub tls_handshakes: usize,
    pub tls_handshakes_peak: usize,
    /// Vec capacities owned by raw request/response adapters, not allocator commit.
    pub request_buffer_bytes: usize,
    pub request_buffer_bytes_peak: usize,
    pub response_buffer_bytes: usize,
    pub response_buffer_bytes_peak: usize,
    pub auth: SocksAsyncAuthSnapshot,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreNativeRawSocksSessionRecord {
    pub id: usize,
    pub admitted_at: Instant,
    pub peer_addr: SocketAddr,
    pub report: AsyncRawSocksSessionReport,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreNativeRawSocksReport {
    /// Present when this Core owned and drained native XHTTP TCP background tasks.
    #[cfg(feature = "transport-xhttp")]
    pub xhttp_tcp_tasks: Option<weneed_protocols::xhttp_tcp_tasks::XhttpTcpTaskSnapshot>,
    pub snapshot: CoreNativeRawSocksSnapshot,
    pub dispatcher: TcpDispatcherReport,
    pub exit_error: Option<io::ErrorKind>,
    pub auth: Option<SocksAsyncAuthReport>,
    pub shutdown_duration: Duration,
    pub frontend_drain: crate::DrainOutcome,
    pub listener_tasks: ListenerTaskReport,
    pub shutdown_bound_exceeded: bool,
    pub resource_cleanup_clean: bool,
    pub clean: bool,
}
impl CoreNativeRawSocksReport {
    pub(crate) fn cleanup_failed(&self) -> bool {
        !self.resource_cleanup_clean
            || self.frontend_drain.timed_out()
            || self.shutdown_bound_exceeded
            || self.snapshot.task_panics != 0
            || self.snapshot.tasks_aborted != 0
            || self.snapshot.owner_panics != 0
            || self
                .auth
                .is_some_and(|a| a.join_panicked || a.snapshot.panics != 0)
    }
}
impl CoreNativeRawSocksSessionRecord {
    fn heap(&self) -> RecordHeap {
        let (string_len, string_capacity) = self
            .report
            .io
            .negotiated_alpn_escaped
            .as_ref()
            .map_or((0, 0), |s| (s.len(), s.capacity()));
        let (string_len, string_capacity) = self
            .report
            .protocol_session_id
            .as_ref()
            .map_or((string_len, string_capacity), |s| {
                (string_len + s.len(), string_capacity + s.capacity())
            });
        let (string_len, string_capacity) = self
            .report
            .io
            .matched_asn
            .as_ref()
            .map_or((string_len, string_capacity), |s| {
                (string_len + s.len(), string_capacity + s.capacity())
            });
        #[cfg(feature = "transport-ws")]
        let (string_len, string_capacity) =
            self.report
                .io
                .ws_closure
                .as_ref()
                .map_or((string_len, string_capacity), |closure| {
                    let (closure_len, closure_capacity) = closure.heap_bytes();
                    (string_len + closure_len, string_capacity + closure_capacity)
                });
        RecordHeap {
            string_len,
            string_capacity,
        }
    }
}

struct ObservationState {
    snapshot: CoreNativeRawSocksSnapshot,
    totals: statistics::CoreSessionTotals,
    records: SessionRecords<CoreNativeRawSocksSessionRecord>,
}
pub(crate) struct CoreNativeRawSocksObserver {
    #[cfg(test)]
    test_fault: Option<RawCoreTestFault>,
    record_capacity: usize,
    state: Mutex<ObservationState>,
    stop_at: OnceLock<Instant>,
    admission: OnceLock<crate::native_socks_frontend::AdmissionHandle>,
    auth: OnceLock<SocksAsyncAuthObserver>,
    registry: Arc<RawRegistry>,
    counters: Arc<RawCounters>,
    workers: Arc<AtomicUsize>,
    #[cfg(feature = "transport-grpc")]
    grpc: Option<crate::grpc_client::GrpcClientMonitor>,
    #[cfg(feature = "transport-mkcp")]
    mkcp: Option<crate::mkcp::client::ClientDriverMonitor>,
    #[cfg(feature = "quic")]
    quic: Option<weneed_quic_transport::runtime::Monitor>,
    #[cfg(feature = "quic")]
    transport_exit: transport_exit::TransportExit,
}
impl ObservationState {
    fn new(active_capacity: usize, handshake_capacity: usize) -> Self {
        Self {
            snapshot: CoreNativeRawSocksSnapshot {
                active_capacity,
                handshake_capacity,
                ..Default::default()
            },
            totals: statistics::CoreSessionTotals::default(),
            records: SessionRecords::new(CoreNativeSocksMemorySnapshot {
                record_bytes: std::mem::size_of::<CoreNativeRawSocksSessionRecord>(),
                report_bytes: std::mem::size_of::<AsyncRawSocksSessionReport>(),
                observer_bytes: std::mem::size_of::<CoreNativeRawSocksObserver>(),
                observation_state_bytes: std::mem::size_of::<Self>(),
                ..Default::default()
            }),
        }
    }
}

impl CoreNativeRawSocksObserver {
    fn new(
        policy: CoreHostPolicy,
        bundle: &RawDispatchBundle,
        #[cfg(test)] test_fault: Option<RawCoreTestFault>,
    ) -> Self {
        Self {
            #[cfg(test)]
            test_fault,
            record_capacity: policy.session_record_capacity(),
            state: Mutex::new(ObservationState::new(
                policy.listener().max_active_sessions(),
                policy.listener().max_pending_handshakes(),
            )),
            stop_at: OnceLock::new(),
            admission: OnceLock::new(),
            auth: OnceLock::new(),
            registry: Arc::clone(&bundle.registry),
            counters: Arc::clone(&bundle.io_counters),
            workers: Arc::new(AtomicUsize::new(0)),
            #[cfg(feature = "transport-grpc")]
            grpc: bundle
                .transports()
                .and_then(crate::tcp_outbound::raw::TransportOwner::grpc_monitor),
            #[cfg(feature = "transport-mkcp")]
            mkcp: bundle
                .transports()
                .and_then(crate::tcp_outbound::raw::TransportOwner::mkcp_monitor),
            #[cfg(feature = "quic")]
            quic: bundle
                .transports()
                .map(crate::tcp_outbound::raw::TransportOwner::quic_monitor),
            #[cfg(feature = "quic")]
            transport_exit: transport_exit::TransportExit::default(),
        }
    }
    fn update(&self, f: impl FnOnce(&mut CoreNativeRawSocksSnapshot)) {
        f(&mut self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot);
    }

    pub(crate) fn admission(&self) -> Option<crate::native_socks_frontend::AdmissionHandle> {
        self.admission.get().cloned()
    }

    pub(crate) fn has_active_ingress(&self) -> bool {
        let snapshot = self.snapshot();
        snapshot.active > 0
            || snapshot.registry_entries > 0
            || snapshot.raw_io > 0
            || self.registry.draining_ingress() > 0
    }

    pub(crate) fn snapshot(&self) -> CoreNativeRawSocksSnapshot {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot;
        s.worker_threads = self.workers.load(Ordering::Acquire);
        #[cfg(feature = "transport-grpc")]
        {
            s.grpc = self
                .grpc
                .as_ref()
                .map(crate::grpc_client::GrpcClientMonitor::snapshot);
        }
        #[cfg(feature = "transport-mkcp")]
        {
            s.mkcp = self
                .mkcp
                .as_ref()
                .map(crate::mkcp::client::ClientDriverMonitor::snapshot);
        }
        #[cfg(feature = "quic")]
        if let Some(transport) = &self.quic {
            s.quic = transport.snapshot();
        }
        s.registry_entries = self.registry.len();
        (s.establishment_attempts, s.establishment_peak) = self.counters.attempts.values();
        (s.raw_io, s.raw_io_peak) = self.counters.io.values();
        (s.raw_reads_pending, s.raw_reads_pending_peak) = self.counters.reads.values();
        (s.raw_writes_pending, s.raw_writes_pending_peak) = self.counters.writes.values();
        (s.raw_shutdowns_pending, s.raw_shutdowns_pending_peak) = self.counters.shutdowns.values();
        (s.reality_handshakes, s.reality_handshakes_peak) = self.counters.handshakes.values();
        (s.tls_handshakes, s.tls_handshakes_peak) = self.counters.tls_handshakes.values();
        (s.request_buffer_bytes, s.request_buffer_bytes_peak) =
            self.counters.request_buffers.values();
        (s.response_buffer_bytes, s.response_buffer_bytes_peak) =
            self.counters.response_buffers.values();
        if let Some(auth) = self.auth.get().and_then(SocksAsyncAuthObserver::snapshot) {
            s.auth = auth;
        }
        s
    }
    fn state(&self) -> std::sync::MutexGuard<'_, ObservationState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn memory_snapshot(&self) -> CoreNativeSocksMemorySnapshot {
        self.state().records.snapshot(self.record_capacity)
    }

    pub(crate) fn session_totals(&self) -> statistics::CoreSessionTotals {
        self.state().totals.clone()
    }

    pub(crate) fn take_session(&self) -> Option<CoreNativeRawSocksSessionRecord> {
        self.state()
            .records
            .pop(CoreNativeRawSocksSessionRecord::heap)
    }

    pub(crate) fn drain_sessions(&self) -> Vec<CoreNativeRawSocksSessionRecord> {
        self.state().records.take_batch()
    }

    pub(crate) fn cancel_session(&self, id: usize) -> bool {
        self.registry.cancel(id)
    }
    #[cfg(feature = "transport-grpc")]
    pub(crate) fn grpc_session_deadlines(&self, id: usize) -> Option<crate::GrpcDeadlineHandle> {
        self.registry.get(id)?.grpc_deadlines.get().cloned()
    }
    #[cfg(feature = "transport-grpc")]
    pub(crate) fn grpc_session_ids(&self) -> Box<[usize]> {
        self.registry.grpc_session_ids()
    }
    #[cfg(feature = "experimental-vision-observation")]
    pub(crate) fn enable_vision_observation(&self) -> bool {
        if self.registry.vision_observation_enabled() {
            return true;
        }
        // Hold the same admission counter lock while enabling. A new Core
        // session cannot be accepted between this check and registration.
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.snapshot.accepted != 0 {
            return false;
        }
        self.registry.enable_vision_observation()
    }
    #[cfg(feature = "experimental-vision-observation")]
    pub(crate) fn vision_observation_snapshot(
        &self,
    ) -> Option<weneed_vision_core::VisionObservationSnapshot> {
        self.registry.vision_observation_snapshot()
    }
    fn stopping(&self) -> Instant {
        *self.stop_at.get_or_init(Instant::now)
    }
}
impl NativeFrontendAccounting for CoreNativeRawSocksObserver {
    #[cfg(test)]
    fn before_session(&self, id: usize) {
        assert_ne!(
            self.test_fault,
            Some(RawCoreTestFault::SessionPanic(id)),
            "controlled raw frontend panic"
        );
    }
    type Report = AsyncRawSocksSessionReport;
    fn permit_reserved(&self, handshake: bool) {
        self.update(|s| {
            if handshake {
                s.reserved_handshakes += 1;
                s.handshake_permits_peak = s
                    .handshake_permits_peak
                    .max(s.reserved_handshakes + s.handshakes);
            } else {
                s.reserved_active += 1;
                s.active_permits_peak = s.active_permits_peak.max(s.reserved_active + s.active);
            }
        });
    }
    fn permit_reservation_released(&self, handshake: bool) {
        self.update(|s| {
            if handshake {
                s.reserved_handshakes -= 1;
            } else {
                s.reserved_active -= 1;
            }
        });
    }
    fn session_admitted(&self) -> crate::vless_raw_state::SessionRegistration {
        let registration = self
            .registry
            .register_with_report_details(self.record_capacity != 0);
        self.update(|s| {
            s.accepted += 1;
            s.active += 1;
            s.active_peak = s.active_peak.max(s.active);
            s.handshakes += 1;
            s.handshake_peak = s.handshake_peak.max(s.handshakes);
            s.sockets += 1;
            s.tasks_started += 1;
        });
        registration
    }
    fn handshake_released(&self) {
        self.update(|s| s.handshakes -= 1);
    }
    fn session_finished(&self) {
        self.update(|s| {
            s.active -= 1;
            s.sockets -= 1;
            s.tasks_finished += 1;
        });
    }
    fn session_future_started(&self, bytes: usize) {
        self.update(|s| {
            s.session_future_bytes += bytes;
            s.session_future_bytes_peak = s.session_future_bytes_peak.max(s.session_future_bytes);
        });
    }
    fn session_future_finished(&self, bytes: usize) {
        self.update(|s| s.session_future_bytes -= bytes);
    }
    #[cfg(feature = "transport-ws")]
    fn observe_inbound_ws(&self, snapshot: &crate::WsClosureSnapshot) {
        self.state().totals.inbound_ws.observe(snapshot);
    }
    #[cfg(feature = "transport-anytls")]
    fn observe_anytls_retirement(&self, event: crate::anytls_inbound::WireRetirement) {
        self.state().totals.record_anytls_retirement(event);
    }
    fn observe_session(&self, event: AsyncSocksSessionEvent, _at: Instant) {
        self.update(|s| match event {
            AsyncSocksSessionEvent::DownlinkEofObserved => s.downlink_eofs += 1,
            AsyncSocksSessionEvent::RelaySocketReadPendingStarted => {
                s.relay_socket_reads_pending += 1;
                s.relay_socket_reads_pending_peak = s
                    .relay_socket_reads_pending_peak
                    .max(s.relay_socket_reads_pending);
            }
            AsyncSocksSessionEvent::RelaySocketReadPendingFinished => {
                s.relay_socket_reads_pending -= 1;
            }
            AsyncSocksSessionEvent::RelaySocketWritePendingStarted => {
                s.relay_socket_writes_pending += 1;
                s.relay_socket_writes_pending_peak = s
                    .relay_socket_writes_pending_peak
                    .max(s.relay_socket_writes_pending);
            }
            AsyncSocksSessionEvent::RelaySocketWritePendingFinished => {
                s.relay_socket_writes_pending -= 1;
            }
            _ => {}
        });
    }
    fn frontend_joined(&self, result: Result<(), tokio::task::JoinError>) {
        self.update(|s| {
            s.tasks_joined += 1;
            s.frontend_tasks -= 1;
            if let Err(e) = result {
                s.task_panics += usize::from(e.is_panic());
                s.tasks_aborted += usize::from(e.is_cancelled());
            }
        });
    }
    fn frontend_population(&self, len: usize) {
        self.update(|s| {
            s.frontend_tasks = len;
            s.frontend_task_peak = s.frontend_task_peak.max(len);
        });
    }
    fn accept_failed(&self) {
        self.update(|s| s.accept_failures += 1);
    }
    fn record_session(
        &self,
        id: usize,
        admitted_at: Instant,
        peer_addr: SocketAddr,
        mut report: Self::Report,
    ) {
        let sample = if let Some(facts) = self.registry.get(id) {
            if self.record_capacity == 0 {
                let sample = facts.inspect_io(SessionSample::capture);
                report.apply_first_failure(sample.first_failure);
                sample
            } else {
                report.finalize_io(facts.snapshot());
                SessionSample::capture(&report.io)
            }
        } else {
            SessionSample::capture(&report.io)
        };
        let mut state = self.state();
        state.totals.record(sample);
        let s = &mut state.snapshot;
        s.reports_completed = s.reports_completed.saturating_add(1);
        s.close_errors = s
            .close_errors
            .saturating_add(usize::from(report.close_error.is_some()));
        match report.result {
            Ok(AsyncRawSocksSessionTermination::Blocked) => s.blocked += 1,
            Ok(AsyncRawSocksSessionTermination::AddressRejected) => s.address_rejected += 1,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed) => s.directions_closed += 1,
            Ok(AsyncRawSocksSessionTermination::Cancelled) => s.cancelled += 1,
            Err(_) => s.session_errors += 1,
        }
        if self.record_capacity == 0 {
            return;
        }
        let result = state.records.try_push_with(self.record_capacity, || {
            let record = CoreNativeRawSocksSessionRecord {
                id,
                admitted_at,
                peer_addr,
                report,
            };
            let heap = record.heap();
            (record, heap)
        });
        if result.is_err() {
            state.snapshot.records_dropped = state.snapshot.records_dropped.saturating_add(1);
        }
        drop(state);
        drop(result);
    }
}

mod admission;
mod listener_tasks;
pub use listener_tasks::ListenerTaskReport;
mod bindings;
mod completion;
mod datagram_listeners;
mod inbound_setup;
mod listeners;
mod owner;
mod prepared;
mod session_tasks;
mod startup_io;
#[cfg(feature = "quic")]
mod transport_exit;
#[cfg(feature = "transport-xhttp")]
mod xhttp_listeners;
pub(crate) use startup_io::StartupIo;
#[cfg(unix)]
mod unix;

pub(crate) use listeners::NativeRawCoreService;
pub(crate) use prepared::PreparedNativeRawCore;
#[cfg(test)]
pub(crate) use prepared::RawCoreTestFault;

#[cfg(all(test, feature = "transport-xhttp"))]
#[path = "../unit_tests/core_host_raw_memory_tests.rs"]
mod memory_tests;

#[cfg(all(test, feature = "tun-tcp"))]
#[path = "../unit_tests/inbound_budgets.rs"]
mod inbound_budgets;
