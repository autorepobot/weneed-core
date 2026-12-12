// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mio::net::TcpListener as MioTcpListener;
use mio::{Events, Interest, Poll, Token, Waker};
use weneed_config_adapter::{CoreConfigPlan, InboundListenPlan};
use weneed_reality_server_flight::CancellationToken;

use crate::socks_session::{
    SocksSessionObservedResult, serve_socks_session_observed_with_timings,
};
use crate::{
    SocksSessionDispatcher, SocksSessionError, SocksSessionPolicy, SocksSessionTermination,
};

const LISTENER_TOKEN: Token = Token(0);
const WAKER_TOKEN: Token = Token(1);
const MAX_LISTENER_CAPACITY: usize = 4_096;

/// Pure configuration/preparation failure for one SOCKS inbound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksListenerBuildError {
    /// The selected inbound index does not exist.
    InboundIndexOutOfRange {
        inbound_index: usize,
        inbound_count: usize,
    },
    /// The selected inbound is not SOCKS.
    UnsupportedInboundProtocol { inbound_index: usize },
    /// A wildcard listen address escaped the strict adapter boundary.
    UnsupportedListen { inbound_index: usize },
    /// The typed plan did not contain exactly one nonzero singleton port.
    InvalidPortShape { inbound_index: usize },
}

impl SocksListenerBuildError {
    /// Return the public configuration index associated with the failure.
    #[must_use]
    pub const fn inbound_index(self) -> Option<usize> {
        Some(match self {
            Self::InboundIndexOutOfRange { inbound_index, .. }
            | Self::UnsupportedInboundProtocol { inbound_index }
            | Self::UnsupportedListen { inbound_index }
            | Self::InvalidPortShape { inbound_index } => inbound_index,
        })
    }
}

impl fmt::Display for SocksListenerBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InboundIndexOutOfRange {
                inbound_index,
                inbound_count,
            } => write!(
                formatter,
                "SOCKS inbound index {inbound_index} is outside {inbound_count} handlers"
            ),
            Self::UnsupportedInboundProtocol { inbound_index } => {
                write!(formatter, "inbound {inbound_index} is not SOCKS")
            }
            Self::UnsupportedListen { inbound_index } => {
                write!(
                    formatter,
                    "SOCKS inbound {inbound_index} has no explicit listener"
                )
            }
            Self::InvalidPortShape { inbound_index } => write!(
                formatter,
                "SOCKS inbound {inbound_index} requires one nonzero port"
            ),
        }
    }
}

impl Error for SocksListenerBuildError {}

/// Side-effect-free prepared ownership of one validated SOCKS inbound.
pub struct PreparedSocksListener {
    config: Arc<CoreConfigPlan>,
    inbound_index: usize,
    bind_addr: SocketAddr,
}

impl PreparedSocksListener {
    /// Return the exact literal address to bind.
    #[must_use]
    pub const fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    /// Bind the prepared listener without starting a thread.
    ///
    /// # Errors
    ///
    /// Returns a stable bind, address-inspection, or nonblocking category.
    pub fn bind(self) -> Result<BoundSocksListener, SocksListenerBindError> {
        let listener = TcpListener::bind(self.bind_addr)
            .map_err(|error| SocksListenerBindError::Bind { kind: error.kind() })?;
        self.adopt(listener)
    }

    /// Adopt one already-bound listener after verifying exact address identity.
    /// This supports transactional callers that bind all sockets before any
    /// supervisor starts.
    ///
    /// # Errors
    ///
    /// Returns a stable address-inspection, mismatch, or nonblocking category.
    pub fn adopt(
        self,
        listener: TcpListener,
    ) -> Result<BoundSocksListener, SocksListenerBindError> {
        let actual = listener
            .local_addr()
            .map_err(|error| SocksListenerBindError::LocalAddress { kind: error.kind() })?;
        if actual != self.bind_addr {
            return Err(SocksListenerBindError::AddressMismatch {
                expected: self.bind_addr,
                actual,
            });
        }
        listener
            .set_nonblocking(true)
            .map_err(|error| SocksListenerBindError::SetNonblocking { kind: error.kind() })?;
        Ok(BoundSocksListener {
            prepared: self,
            listener,
        })
    }
}

impl fmt::Debug for PreparedSocksListener {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedSocksListener")
            .field("inbound_index", &self.inbound_index)
            .field("bind_addr", &self.bind_addr)
            .finish_non_exhaustive()
    }
}

/// Bind/adoption failures before a listener supervisor exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksListenerBindError {
    /// Binding the exact configured address failed.
    Bind { kind: io::ErrorKind },
    /// The adopted socket could not report its local address.
    LocalAddress { kind: io::ErrorKind },
    /// The adopted socket is not the exact prepared listener.
    AddressMismatch {
        expected: SocketAddr,
        actual: SocketAddr,
    },
    /// The readiness-owned listener could not become nonblocking.
    SetNonblocking { kind: io::ErrorKind },
}

impl fmt::Display for SocksListenerBindError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind { kind } => write!(formatter, "SOCKS listener bind failed: {kind:?}"),
            Self::LocalAddress { kind } => {
                write!(formatter, "SOCKS listener address lookup failed: {kind:?}")
            }
            Self::AddressMismatch { .. } => {
                formatter.write_str("adopted SOCKS listener address does not match preparation")
            }
            Self::SetNonblocking { kind } => write!(
                formatter,
                "SOCKS listener nonblocking setup failed: {kind:?}"
            ),
        }
    }
}

impl Error for SocksListenerBindError {}

/// Prepare one strict SOCKS listener without binding or starting a thread.
///
/// `localhost` is normalized to IPv4 loopback without invoking a process or
/// operating-system resolver.
///
/// # Errors
///
/// Rejects an invalid index, non-SOCKS protocol, wildcard listen address, or
/// non-singleton/zero port shape.
pub fn prepare_socks_listener(
    config: Arc<CoreConfigPlan>,
    inbound_index: usize,
) -> Result<PreparedSocksListener, SocksListenerBuildError> {
    let inbound = config.inbounds().get(inbound_index).ok_or(
        SocksListenerBuildError::InboundIndexOutOfRange {
            inbound_index,
            inbound_count: config.inbounds().len(),
        },
    )?;
    if inbound.socks().is_none() {
        return Err(SocksListenerBuildError::UnsupportedInboundProtocol { inbound_index });
    }
    let ip = match inbound.listen() {
        InboundListenPlan::Ip(ip) => *ip,
        InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundListenPlan::Any => {
            return Err(SocksListenerBuildError::UnsupportedListen { inbound_index });
        }
    };
    let [port] = inbound.ports() else {
        return Err(SocksListenerBuildError::InvalidPortShape { inbound_index });
    };
    if port.from() == 0 || port.from() != port.to() {
        return Err(SocksListenerBuildError::InvalidPortShape { inbound_index });
    }
    let port = port.from();
    Ok(PreparedSocksListener {
        config,
        inbound_index,
        bind_addr: SocketAddr::new(ip, port),
    })
}

/// Validated listener admission, polling, session, and shutdown bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocksListenerPolicy {
    max_pending_handshakes: usize,
    max_active_sessions: usize,
    accept_poll_interval: Duration,
    shutdown_timeout: Duration,
    session: SocksSessionPolicy,
}

impl SocksListenerPolicy {
    /// Validate all local listener resource and lifecycle bounds.
    ///
    /// # Errors
    ///
    /// Rejects zero/excess capacity, zero polling/shutdown, or a shutdown bound
    /// shorter than a local cancellation poll.
    pub fn new(
        max_pending_handshakes: usize,
        max_active_sessions: usize,
        accept_poll_interval: Duration,
        shutdown_timeout: Duration,
        session: SocksSessionPolicy,
    ) -> Result<Self, SocksListenerPolicyError> {
        if max_pending_handshakes == 0 {
            return Err(SocksListenerPolicyError::ZeroPendingHandshakes);
        }
        if max_active_sessions == 0 {
            return Err(SocksListenerPolicyError::ZeroActiveSessions);
        }
        if max_pending_handshakes > MAX_LISTENER_CAPACITY {
            return Err(SocksListenerPolicyError::PendingHandshakesTooLarge);
        }
        if max_active_sessions > MAX_LISTENER_CAPACITY {
            return Err(SocksListenerPolicyError::ActiveSessionsTooLarge);
        }
        if accept_poll_interval.is_zero() {
            return Err(SocksListenerPolicyError::ZeroAcceptPollInterval);
        }
        if shutdown_timeout.is_zero() {
            return Err(SocksListenerPolicyError::ZeroShutdownTimeout);
        }
        let local_bound = accept_poll_interval
            .max(session.handshake().poll_interval())
            .max(session.relay_poll_interval());
        if shutdown_timeout < local_bound {
            return Err(SocksListenerPolicyError::ShutdownShorterThanLocalPoll);
        }
        Ok(Self {
            max_pending_handshakes,
            max_active_sessions,
            accept_poll_interval,
            shutdown_timeout,
            session,
        })
    }

    /// Return the per-connection session policy.
    #[must_use]
    pub const fn session(self) -> SocksSessionPolicy {
        self.session
    }

    /// Return the maximum number of connections still in SOCKS handshake.
    #[must_use]
    pub const fn max_pending_handshakes(self) -> usize {
        self.max_pending_handshakes
    }

    /// Return the maximum number of admitted sessions, including handshakes.
    #[must_use]
    pub const fn max_active_sessions(self) -> usize {
        self.max_active_sessions
    }

    /// Return the accept-loop cancellation polling interval.
    #[must_use]
    pub const fn accept_poll_interval(self) -> Duration {
        self.accept_poll_interval
    }

    /// Return the listener's complete cooperative shutdown bound.
    #[must_use]
    pub const fn shutdown_timeout(self) -> Duration {
        self.shutdown_timeout
    }
}

/// Invalid bounded-listener policy categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksListenerPolicyError {
    ZeroPendingHandshakes,
    ZeroActiveSessions,
    PendingHandshakesTooLarge,
    ActiveSessionsTooLarge,
    ZeroAcceptPollInterval,
    ZeroShutdownTimeout,
    ShutdownShorterThanLocalPoll,
}

impl fmt::Display for SocksListenerPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ZeroPendingHandshakes => "SOCKS pending-handshake capacity must be nonzero",
            Self::ZeroActiveSessions => "SOCKS active-session capacity must be nonzero",
            Self::PendingHandshakesTooLarge => "SOCKS pending-handshake capacity is too large",
            Self::ActiveSessionsTooLarge => "SOCKS active-session capacity is too large",
            Self::ZeroAcceptPollInterval => "SOCKS accept poll interval must be nonzero",
            Self::ZeroShutdownTimeout => "SOCKS shutdown timeout must be nonzero",
            Self::ShutdownShorterThanLocalPoll => {
                "SOCKS shutdown timeout is shorter than a local cancellation poll"
            }
        })
    }
}

impl Error for SocksListenerPolicyError {}

/// One exact bound listener not yet visible through a supervisor.
pub struct BoundSocksListener {
    prepared: PreparedSocksListener,
    listener: TcpListener,
}

impl BoundSocksListener {
    /// Return the exact bound address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.prepared.bind_addr
    }

    /// Start the sole accept-loop owner.
    ///
    /// # Errors
    ///
    /// Rejects an unbounded/over-budget dispatcher or a poll/registration/
    /// supervisor-thread construction failure before publication.
    pub fn start(
        self,
        dispatcher: Arc<dyn SocksSessionDispatcher>,
        policy: SocksListenerPolicy,
    ) -> Result<SocksListenerService, SocksListenerStartError> {
        let Some(dispatcher_bound) = dispatcher.cancellation_bound() else {
            return Err(SocksListenerStartError::UnboundedDispatcher);
        };
        if dispatcher_bound.is_zero() {
            return Err(SocksListenerStartError::UnboundedDispatcher);
        }
        if dispatcher_bound > policy.shutdown_timeout {
            return Err(SocksListenerStartError::DispatcherExceedsShutdown {
                dispatcher: dispatcher_bound,
                shutdown: policy.shutdown_timeout,
            });
        }

        let mut listener = MioTcpListener::from_std(self.listener);
        let poll = Poll::new()
            .map_err(|error| SocksListenerStartError::PollCreate { kind: error.kind() })?;
        poll.registry()
            .register(&mut listener, LISTENER_TOKEN, Interest::READABLE)
            .map_err(|error| SocksListenerStartError::PollRegister { kind: error.kind() })?;
        let waker = Arc::new(
            Waker::new(poll.registry(), WAKER_TOKEN)
                .map_err(|error| SocksListenerStartError::PollRegister { kind: error.kind() })?,
        );

        let resources = Arc::new(ListenerResources::new(
            policy.max_pending_handshakes,
            policy.max_active_sessions,
        ));
        let counters = Arc::new(ListenerCounters::default());
        let cancellation = CancellationToken::new();
        let accept_stop = crate::core_host::AcceptStopSignal::new();
        let finished = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(ListenerShared {
            config: self.prepared.config,
            inbound_index: self.prepared.inbound_index,
            dispatcher,
            policy,
            cancellation,
            accept_stop,
            waker,
            finished,
            resources,
            counters: Arc::clone(&counters),
        });
        let local_addr = self.prepared.bind_addr;
        let thread_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name(format!("weneed-socks-listener-{}", shared.inbound_index))
            .spawn(move || {
                struct ExitGuard(Arc<ListenerShared>);
                impl Drop for ExitGuard {
                    fn drop(&mut self) {
                        self.0.finished.store(true, Ordering::Release);
                        self.0.accept_stop.mark_stopped();
                    }
                }
                let _exit_guard = ExitGuard(Arc::clone(&thread_shared));
                let supervisor_shared = Arc::clone(&thread_shared);
                let result = catch_unwind(AssertUnwindSafe(|| {
                    ListenerSupervisor::new(listener, poll, supervisor_shared).run()
                }));
                match result {
                    Ok(termination) => termination,
                    Err(_panic_payload) => {
                        thread_shared.cancellation.cancel();
                        SocksListenerTermination::SupervisorPanicked
                    }
                }
            })
            .map_err(|error| SocksListenerStartError::ThreadSpawn { kind: error.kind() })?;

        Ok(SocksListenerService {
            local_addr,
            shutdown_timeout: policy.shutdown_timeout,
            shared,
            counters,
            handle: Some(handle),
        })
    }
}

impl fmt::Debug for BoundSocksListener {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundSocksListener")
            .field("local_addr", &self.prepared.bind_addr)
            .finish_non_exhaustive()
    }
}

/// Listener startup failures before a service handle is published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksListenerStartError {
    UnboundedDispatcher,
    DispatcherExceedsShutdown {
        dispatcher: Duration,
        shutdown: Duration,
    },
    PollCreate {
        kind: io::ErrorKind,
    },
    PollRegister {
        kind: io::ErrorKind,
    },
    ThreadSpawn {
        kind: io::ErrorKind,
    },
}

impl fmt::Display for SocksListenerStartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnboundedDispatcher => {
                formatter.write_str("SOCKS dispatcher has no finite cancellation bound")
            }
            Self::DispatcherExceedsShutdown { .. } => {
                formatter.write_str("SOCKS dispatcher cancellation exceeds the shutdown timeout")
            }
            Self::PollCreate { kind } => {
                write!(formatter, "SOCKS listener poll creation failed: {kind:?}")
            }
            Self::PollRegister { kind } => {
                write!(
                    formatter,
                    "SOCKS listener poll registration failed: {kind:?}"
                )
            }
            Self::ThreadSpawn { kind } => {
                write!(formatter, "SOCKS listener thread creation failed: {kind:?}")
            }
        }
    }
}

impl Error for SocksListenerStartError {}

/// Stable first per-connection failure family retained by listener reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksListenerFailureCategory {
    Handshake,
    Dispatch,
    Reply,
    InitialPayload,
    Relay,
    Internal,
}

/// Atomic snapshot for one listener instance.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SocksListenerReport {
    workers_started: usize,
    workers_joined: usize,
    accepted: usize,
    handshakes_started: usize,
    backpressure_events: usize,
    accept_closed_races: usize,
    completed: usize,
    blocked: usize,
    cancelled: usize,
    failed: usize,
    panicked: usize,
    pending: usize,
    active: usize,
    peak_pending: usize,
    peak_active: usize,
    first_failure: Option<SocksListenerFailureCategory>,
    first_failure_session_error: Option<SocksSessionError>,
    first_failure_relay_io: Option<crate::SocksRelayIoFact>,
}

macro_rules! listener_report_getter {
    ($name:ident) => {
        #[must_use]
        pub const fn $name(self) -> usize {
            self.$name
        }
    };
}

impl SocksListenerReport {
    listener_report_getter!(workers_started);
    listener_report_getter!(workers_joined);
    listener_report_getter!(accepted);
    listener_report_getter!(handshakes_started);
    listener_report_getter!(backpressure_events);
    listener_report_getter!(accept_closed_races);
    listener_report_getter!(completed);
    listener_report_getter!(blocked);
    listener_report_getter!(cancelled);
    listener_report_getter!(failed);
    listener_report_getter!(panicked);
    listener_report_getter!(pending);
    listener_report_getter!(active);
    listener_report_getter!(peak_pending);
    listener_report_getter!(peak_active);

    /// Return the first stable failure family without lower error text.
    #[must_use]
    pub const fn first_failure(self) -> Option<SocksListenerFailureCategory> {
        self.first_failure
    }

    /// Retain the original redacted session error when the first failure came
    /// from a session. Non-session internal failures have no session detail.
    #[must_use]
    pub const fn first_failure_session_error(self) -> Option<SocksSessionError> {
        self.first_failure_session_error
    }

    /// First hard relay I/O observation from the same selected failed session.
    /// A missing fact is never filled from a later session.
    #[must_use]
    pub const fn first_failure_relay_io(self) -> Option<crate::SocksRelayIoFact> {
        self.first_failure_relay_io
    }
}

/// Terminal accept-loop category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksListenerTermination {
    ShutdownRequested,
    PollFailed { kind: io::ErrorKind },
    AcceptFailed { kind: io::ErrorKind },
    WorkerSpawnFailed { kind: io::ErrorKind },
    SupervisorPanicked,
}

/// Joined terminal listener report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocksListenerRunReport {
    local_addr: SocketAddr,
    termination: SocksListenerTermination,
    report: SocksListenerReport,
    shutdown_bound_exceeded: bool,
}

impl SocksListenerRunReport {
    #[must_use]
    pub const fn local_addr(self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub const fn termination(self) -> SocksListenerTermination {
        self.termination
    }

    #[must_use]
    pub const fn report(self) -> SocksListenerReport {
        self.report
    }

    #[must_use]
    pub const fn shutdown_bound_exceeded(self) -> bool {
        self.shutdown_bound_exceeded
    }
}

/// Published owner of one listener supervisor and all of its session workers.
pub struct SocksListenerService {
    local_addr: SocketAddr,
    shutdown_timeout: Duration,
    shared: Arc<ListenerShared>,
    counters: Arc<ListenerCounters>,
    handle: Option<JoinHandle<SocksListenerTermination>>,
}

#[derive(Clone)]
pub struct SocksListenerNumericObserver {
    counters: std::sync::Weak<ListenerCounters>,
    resources: std::sync::Weak<ListenerResources>,
}
impl SocksListenerNumericObserver {

    #[must_use]
    pub fn snapshot(&self) -> Option<SocksListenerReport> {
        let resources = self.resources.upgrade()?;
        Some(self.counters.upgrade()?.snapshot(resources.as_ref()))
    }
}
impl SocksListenerService {
    #[must_use]
    pub fn numeric_observer(&self) -> SocksListenerNumericObserver {
        SocksListenerNumericObserver {
            counters: Arc::downgrade(&self.counters),
            resources: Arc::downgrade(&self.shared.resources),
        }
    }

    /// Return the exact bound address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Snapshot current counters and reservations.
    #[must_use]
    pub fn report(&self) -> SocksListenerReport {
        self.counters.snapshot(&self.shared.resources)
    }

    /// Return whether the accept-loop owner has already terminated.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Sticky, concurrent-idempotent shutdown request.
    pub fn request_shutdown(&self) {
        self.shared.cancellation.cancel();
        let _ = self.shared.waker.wake();
    }

    pub fn stop_accepting_handle(&self) -> impl Fn() + Send + Sync + 'static {
        let shared = Arc::clone(&self.shared);
        move || {
            shared.accept_stop.cancel.cancel();
            let _ = shared.waker.wake();
            shared
                .accept_stop
                .trigger_and_wait(|| shared.finished.load(Ordering::Acquire));
        }
    }

    /// Cancel admission/connections and join the accept loop plus every worker.
    #[must_use]
    pub fn shutdown(mut self) -> SocksListenerRunReport {
        self.finish()
    }

    fn finish(&mut self) -> SocksListenerRunReport {
        let started = Instant::now();
        self.shared.cancellation.cancel();
        let termination =
            self.handle
                .take()
                .map_or(SocksListenerTermination::ShutdownRequested, |handle| {
                    handle
                        .join()
                        .unwrap_or(SocksListenerTermination::SupervisorPanicked)
                });
        SocksListenerRunReport {
            local_addr: self.local_addr,
            termination,
            report: self.counters.snapshot(&self.shared.resources),
            shutdown_bound_exceeded: started.elapsed() > self.shutdown_timeout,
        }
    }
}

impl fmt::Debug for SocksListenerService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SocksListenerService")
            .field("local_addr", &self.local_addr)
            .field("report", &self.report())
            .finish_non_exhaustive()
    }
}

impl Drop for SocksListenerService {
    fn drop(&mut self) {
        if self.handle.is_some() {
            let _report = self.finish();
        }
    }
}

struct ListenerShared {
    config: Arc<CoreConfigPlan>,
    inbound_index: usize,
    dispatcher: Arc<dyn SocksSessionDispatcher>,
    policy: SocksListenerPolicy,
    cancellation: CancellationToken,
    accept_stop: crate::core_host::AcceptStopSignal,
    waker: Arc<Waker>,
    finished: Arc<AtomicBool>,
    resources: Arc<ListenerResources>,
    counters: Arc<ListenerCounters>,
}

struct ListenerSupervisor {
    listener: Option<MioTcpListener>,
    poll: Poll,
    events: Events,
    shared: Arc<ListenerShared>,
    workers: Vec<JoinHandle<()>>,
    listener_registered: bool,
}

impl ListenerSupervisor {
    fn new(listener: MioTcpListener, poll: Poll, shared: Arc<ListenerShared>) -> Self {
        Self {
            listener: Some(listener),
            poll,
            events: Events::with_capacity(8),
            shared,
            workers: Vec::new(),
            listener_registered: true,
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Synchronous mio accept supervisor loop owns poll registration, backpressure, ACL check, and worker lifecycle"
    )]
    fn run(mut self) -> SocksListenerTermination {
        let termination = loop {
            self.reap_workers();
            if self.shared.cancellation.is_cancelled() {
                break SocksListenerTermination::ShutdownRequested;
            }
            if self.shared.accept_stop.cancel.is_cancelled() {
                self.close_listener();
                self.shared.accept_stop.mark_stopped();
                while !self.shared.cancellation.is_cancelled() {
                    self.reap_workers();
                    thread::sleep(self.shared.policy.accept_poll_interval);
                }
                break SocksListenerTermination::ShutdownRequested;
            }
            if !self.shared.resources.has_capacity() {
                if let Err(error) = self.set_listener_registration(false) {
                    break SocksListenerTermination::PollFailed { kind: error.kind() };
                }
                self.record_listener_backpressure();
                thread::sleep(self.shared.policy.accept_poll_interval);
                continue;
            }
            if let Err(error) = self.set_listener_registration(true) {
                break SocksListenerTermination::PollFailed { kind: error.kind() };
            }

            self.events.clear();
            match self.poll.poll(
                &mut self.events,
                Some(self.shared.policy.accept_poll_interval),
            ) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    break SocksListenerTermination::PollFailed { kind: error.kind() };
                }
            }
            if self.shared.cancellation.is_cancelled() {
                break SocksListenerTermination::ShutdownRequested;
            }
            if !self.listener_is_readable() {
                continue;
            }
            let Some(listener) = self.listener.as_mut() else {
                break SocksListenerTermination::ShutdownRequested;
            };
            let (socket, peer_addr) = match listener.accept() {
                Ok(accepted) => accepted,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    break SocksListenerTermination::AcceptFailed { kind: error.kind() };
                }
            };
            let accepted_sequence = self.shared.counters.accepted.fetch_add(1, Ordering::AcqRel);
            if self.shared.cancellation.is_cancelled() {
                self.shared
                    .counters
                    .accept_closed_races
                    .fetch_add(1, Ordering::AcqRel);
                drop(socket);
                break SocksListenerTermination::ShutdownRequested;
            }
            if self
                .shared
                .config
                .inbounds()
                .get(self.shared.inbound_index)
                .and_then(|inbound| inbound.access_control())
                .is_some_and(|control| !control.allows(peer_addr.ip()))
            {
                drop(socket);
                if let Err(error) = self.rearm_listener() {
                    break SocksListenerTermination::PollFailed { kind: error.kind() };
                }
                continue;
            }
            let Some(permit) = self.shared.resources.try_acquire() else {
                self.record_listener_backpressure();
                continue;
            };
            let admitted_at = Instant::now();
            let socket: TcpStream = socket.into();
            if socket.set_nonblocking(false).is_err() {
                self.shared
                    .counters
                    .record_failure(SocksListenerFailureCategory::Internal);
                drop(socket);
                drop(permit);
                continue;
            }
            match self.spawn_worker(socket, admitted_at, permit, accepted_sequence, peer_addr) {
                Ok(worker) => {
                    self.shared
                        .counters
                        .workers_started
                        .fetch_add(1, Ordering::AcqRel);
                    self.workers.push(worker);
                    if let Err(error) = self.rearm_listener() {
                        break SocksListenerTermination::PollFailed { kind: error.kind() };
                    }
                }
                Err(kind) => {
                    self.shared
                        .counters
                        .record_failure(SocksListenerFailureCategory::Internal);
                    break SocksListenerTermination::WorkerSpawnFailed { kind };
                }
            }
        };
        self.close_listener();
        self.finish_workers();
        termination
    }

    fn record_listener_backpressure(&self) {
        self.shared
            .counters
            .backpressure_events
            .fetch_add(1, Ordering::AcqRel);
    }

    fn listener_is_readable(&self) -> bool {
        self.events
            .iter()
            .any(|event| event.token() == LISTENER_TOKEN && event.is_readable())
    }

    fn set_listener_registration(&mut self, enabled: bool) -> io::Result<()> {
        match (self.listener_registered, enabled) {
            (true, false) => {
                let Some(listener) = self.listener.as_mut() else {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "listener owner missing before shutdown",
                    ));
                };
                self.poll.registry().deregister(listener)?;
                self.listener_registered = false;
            }
            (false, true) => {
                let Some(listener) = self.listener.as_mut() else {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "listener owner missing before shutdown",
                    ));
                };
                self.poll
                    .registry()
                    .register(listener, LISTENER_TOKEN, Interest::READABLE)?;
                self.listener_registered = true;
            }
            (true, true) | (false, false) => {}
        }
        Ok(())
    }

    fn rearm_listener(&mut self) -> io::Result<()> {
        if self.shared.resources.has_capacity() {
            let Some(listener) = self.listener.as_mut() else {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "listener owner missing before shutdown",
                ));
            };
            self.poll
                .registry()
                .reregister(listener, LISTENER_TOKEN, Interest::READABLE)?;
            self.listener_registered = true;
        } else {
            self.set_listener_registration(false)?;
        }
        Ok(())
    }

    fn spawn_worker(
        &self,
        socket: TcpStream,
        admitted_at: Instant,
        permit: ListenerPermit,
        accepted_sequence: usize,
        peer_addr: SocketAddr,
    ) -> Result<JoinHandle<()>, io::ErrorKind> {
        let shared = Arc::clone(&self.shared);
        let closure = move || {
            run_session_worker(
                socket,
                admitted_at,
                permit,
                &shared,
                accepted_sequence,
                peer_addr,
            );
        };
        match thread::Builder::new()
            .name("weneed-socks-session".to_owned())
            .spawn(closure)
        {
            Ok(worker) => Ok(worker),
            // `spawn` drops the closure, accepted socket, and both reservations.
            Err(error) => Err(error.kind()),
        }
    }

    fn reap_workers(&mut self) {
        let mut index = 0;
        while let Some(worker_ref) = self.workers.get(index) {
            if worker_ref.is_finished() {
                let worker = self.workers.swap_remove(index);
                self.join_worker(worker);
            } else {
                index += 1;
            }
        }
    }

    fn finish_workers(&mut self) {
        self.shared.cancellation.cancel();
        while let Some(worker) = self.workers.pop() {
            self.join_worker(worker);
        }
    }

    fn close_listener(&mut self) {
        if let Some(mut listener) = self.listener.take() {
            if self.listener_registered {
                let _ignored = self.poll.registry().deregister(&mut listener);
            }
            self.listener_registered = false;
            drop(listener);
        }
    }

    fn join_worker(&self, worker: JoinHandle<()>) {
        if worker.join().is_err() {
            self.shared.counters.panicked.fetch_add(1, Ordering::AcqRel);
        }
        self.shared
            .counters
            .workers_joined
            .fetch_add(1, Ordering::AcqRel);
    }
}

impl Drop for ListenerSupervisor {
    fn drop(&mut self) {
        self.close_listener();
        self.finish_workers();
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Per-connection blocking worker coordinates handshake, policy admission, connect dispatch, and relay teardown"
)]
fn run_session_worker(
    socket: TcpStream,
    admitted_at: Instant,
    mut permit: ListenerPermit,
    shared: &ListenerShared,
    accepted_sequence: usize,
    peer_addr: SocketAddr,
) {
    let _ = (accepted_sequence, peer_addr);
    shared
        .counters
        .handshakes_started
        .fetch_add(1, Ordering::AcqRel);
    let Some(plan) = shared
        .config
        .inbounds()
        .get(shared.inbound_index)
        .and_then(|inbound| inbound.socks())
    else {
        shared
            .counters
            .record_failure(SocksListenerFailureCategory::Internal);
        drop(socket);
        permit.handshake_finished();
        return;
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        serve_socks_session_observed_with_timings(
            socket,
            plan,
            shared.dispatcher.as_ref(),
            admitted_at,
            shared.policy.session,
            &shared.cancellation,
            || permit.handshake_finished(),
        )
    }));
    match result {
        Ok(SocksSessionObservedResult {
            result: Ok(SocksSessionTermination::EndOfStream),
            ..
        }) => {
            shared.counters.completed.fetch_add(1, Ordering::AcqRel);
        }
        Ok(SocksSessionObservedResult {
            result: Ok(SocksSessionTermination::Blocked),
            ..
        }) => {
            shared.counters.blocked.fetch_add(1, Ordering::AcqRel);
        }
        Ok(SocksSessionObservedResult {
            result: Ok(SocksSessionTermination::Cancelled),
            ..
        }) => {
            shared.counters.cancelled.fetch_add(1, Ordering::AcqRel);
        }
        Ok(SocksSessionObservedResult {
            result: Err(error),
            first_relay_io,
            ..
        }) => {
            shared
                .counters
                .record_session_failure(error, first_relay_io);
        }
        Err(_panic_payload) => {
            shared.counters.panicked.fetch_add(1, Ordering::AcqRel);
        }
    }
}

fn classify_session_error(error: SocksSessionError) -> SocksListenerFailureCategory {
    match error {
        SocksSessionError::Handshake(_) => SocksListenerFailureCategory::Handshake,
        SocksSessionError::Dispatch(_) => SocksListenerFailureCategory::Dispatch,
        SocksSessionError::ReplyTimeoutControl { .. }
        | SocksSessionError::ReplyWrite { .. }
        | SocksSessionError::ReplyWriteZero { .. }
        | SocksSessionError::ReplyDeadlineExceeded { .. }
        | SocksSessionError::ReplySocketControl { .. }
        | SocksSessionError::ReplySocketRestoreFailed { .. }
        | SocksSessionError::LocalAddress { .. } => SocksListenerFailureCategory::Reply,
        SocksSessionError::InitialPayloadTimeoutControl { .. }
        | SocksSessionError::InitialPayloadWrite { .. }
        | SocksSessionError::InitialPayloadWriteZero { .. } => {
            SocksListenerFailureCategory::InitialPayload
        }
        SocksSessionError::RelayIo { .. }
        | SocksSessionError::RelaySocketControl { .. }
        | SocksSessionError::RelayWriteZero { .. }
        | SocksSessionError::RelayWorkerPanicked { .. } => SocksListenerFailureCategory::Relay,
        SocksSessionError::EstablishmentDeadlineOverflow | SocksSessionError::RelayAborted => {
            SocksListenerFailureCategory::Internal
        }
    }
}

#[derive(Default)]
struct ListenerCounters {
    workers_started: AtomicUsize,
    workers_joined: AtomicUsize,
    accepted: AtomicUsize,
    handshakes_started: AtomicUsize,
    backpressure_events: AtomicUsize,
    accept_closed_races: AtomicUsize,
    completed: AtomicUsize,
    blocked: AtomicUsize,
    cancelled: AtomicUsize,
    failed: AtomicUsize,
    panicked: AtomicUsize,
    first_failure: Mutex<Option<ListenerFirstFailure>>,
}

#[derive(Clone, Copy)]
struct ListenerFirstFailure {
    category: SocksListenerFailureCategory,
    error: Option<SocksSessionError>,
    relay_io: Option<crate::SocksRelayIoFact>,
}

#[cfg(test)]
#[path = "unit_tests/inline/socks_listener_first_relay_source_controls.rs"]
mod first_relay_source_controls;

impl ListenerCounters {
    fn record_failure(&self, category: SocksListenerFailureCategory) {
        self.record_failure_detail(category, None, None);
    }

    fn record_session_failure(
        &self,
        error: SocksSessionError,
        relay_io: Option<crate::SocksRelayIoFact>,
    ) {
        self.record_failure_detail(classify_session_error(error), Some(error), relay_io);
    }

    fn record_failure_detail(
        &self,
        category: SocksListenerFailureCategory,
        error: Option<SocksSessionError>,
        relay_io: Option<crate::SocksRelayIoFact>,
    ) {
        self.failed.fetch_add(1, Ordering::AcqRel);
        let mut first = self
            .first_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if first.is_none() {
            *first = Some(ListenerFirstFailure {
                category,
                error,
                relay_io,
            });
        }
    }

    fn snapshot(&self, resources: &ListenerResources) -> SocksListenerReport {
        let first_failure = *self
            .first_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        SocksListenerReport {
            workers_started: self.workers_started.load(Ordering::Acquire),
            workers_joined: self.workers_joined.load(Ordering::Acquire),
            accepted: self.accepted.load(Ordering::Acquire),
            handshakes_started: self.handshakes_started.load(Ordering::Acquire),
            backpressure_events: self.backpressure_events.load(Ordering::Acquire),
            accept_closed_races: self.accept_closed_races.load(Ordering::Acquire),
            completed: self.completed.load(Ordering::Acquire),
            blocked: self.blocked.load(Ordering::Acquire),
            cancelled: self.cancelled.load(Ordering::Acquire),
            failed: self.failed.load(Ordering::Acquire),
            panicked: self.panicked.load(Ordering::Acquire),
            pending: resources.pending.load(Ordering::Acquire),
            active: resources.active.load(Ordering::Acquire),
            peak_pending: resources.peak_pending.load(Ordering::Acquire),
            peak_active: resources.peak_active.load(Ordering::Acquire),
            first_failure: first_failure.map(|first| first.category),
            first_failure_session_error: first_failure.and_then(|first| first.error),
            first_failure_relay_io: first_failure.and_then(|first| first.relay_io),
        }
    }
}

struct ListenerResources {
    max_pending: usize,
    max_active: usize,
    pending: AtomicUsize,
    active: AtomicUsize,
    peak_pending: AtomicUsize,
    peak_active: AtomicUsize,
}

impl ListenerResources {
    fn new(max_pending: usize, max_active: usize) -> Self {
        Self {
            max_pending,
            max_active,
            pending: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            peak_pending: AtomicUsize::new(0),
            peak_active: AtomicUsize::new(0),
        }
    }

    fn has_capacity(&self) -> bool {
        self.pending.load(Ordering::Acquire) < self.max_pending
            && self.active.load(Ordering::Acquire) < self.max_active
    }

    fn try_acquire(self: &Arc<Self>) -> Option<ListenerPermit> {
        if !self.has_capacity() {
            return None;
        }
        let active = self.active.fetch_add(1, Ordering::AcqRel) + 1;
        let pending = self.pending.fetch_add(1, Ordering::AcqRel) + 1;
        if active > self.max_active || pending > self.max_pending {
            self.active.fetch_sub(1, Ordering::AcqRel);
            self.pending.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        update_peak(&self.peak_active, active);
        update_peak(&self.peak_pending, pending);
        Some(ListenerPermit {
            resources: Some(Arc::clone(self)),
            pending: true,
            active: true,
        })
    }
}

fn update_peak(peak: &AtomicUsize, value: usize) {
    let mut current = peak.load(Ordering::Acquire);
    while value > current {
        match peak.compare_exchange_weak(current, value, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
}

struct ListenerPermit {
    resources: Option<Arc<ListenerResources>>,
    pending: bool,
    active: bool,
}

impl ListenerPermit {
    fn handshake_finished(&mut self) {
        if self.pending {
            if let Some(resources) = &self.resources {
                resources.pending.fetch_sub(1, Ordering::AcqRel);
            }
            self.pending = false;
        }
    }
}

impl Drop for ListenerPermit {
    fn drop(&mut self) {
        let Some(resources) = &self.resources else {
            return;
        };
        if self.pending {
            resources.pending.fetch_sub(1, Ordering::AcqRel);
            self.pending = false;
        }
        if self.active {
            resources.active.fetch_sub(1, Ordering::AcqRel);
            self.active = false;
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/socks_listener_numeric_observer_controls.rs"]
mod numeric_observer_controls;
