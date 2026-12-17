// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{
    AcceptedConnection, CancellationAwareAuthenticatedSession, DeadlineError,
    FallbackRelayTermination, RealityListenerError, RuntimeError,
};

use crate::RealityServer;

const MAX_RECORDED_FAILURE_BYTES: usize = 4_096;

/// Programmatic resource limits for the blocking Reality server adapter.
///
/// These limits are deliberately not public JSON fields. The executable owner
/// must choose them from its local resource policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RealityServerExecutionLimits {
    max_active_connections: usize,
    max_concurrent_handshakes: usize,
    cancellation_poll: Duration,
}

impl RealityServerExecutionLimits {
    /// Validates the server's bounded connection and handshake budgets.
    ///
    /// # Errors
    ///
    /// Returns a typed policy error for zero limits, a handshake budget larger
    /// than the total connection budget, or a zero cancellation poll interval.
    pub fn new(
        max_active_connections: usize,
        max_concurrent_handshakes: usize,
        cancellation_poll: Duration,
    ) -> Result<Self, RealityServerExecutionPolicyError> {
        if max_active_connections == 0 {
            return Err(RealityServerExecutionPolicyError::ZeroActiveConnections);
        }
        if max_concurrent_handshakes == 0 {
            return Err(RealityServerExecutionPolicyError::ZeroConcurrentHandshakes);
        }
        if max_concurrent_handshakes > max_active_connections {
            return Err(
                RealityServerExecutionPolicyError::HandshakeLimitExceedsConnectionLimit {
                    handshakes: max_concurrent_handshakes,
                    connections: max_active_connections,
                },
            );
        }
        if cancellation_poll.is_zero() {
            return Err(RealityServerExecutionPolicyError::ZeroCancellationPoll);
        }
        Ok(Self {
            max_active_connections,
            max_concurrent_handshakes,
            cancellation_poll,
        })
    }

    #[must_use]
    pub const fn max_active_connections(self) -> usize {
        self.max_active_connections
    }

    #[must_use]
    pub const fn max_concurrent_handshakes(self) -> usize {
        self.max_concurrent_handshakes
    }

    #[must_use]
    pub const fn cancellation_poll(self) -> Duration {
        self.cancellation_poll
    }
}

/// Invalid programmatic Reality server execution limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RealityServerExecutionPolicyError {
    ZeroActiveConnections,
    ZeroConcurrentHandshakes,
    HandshakeLimitExceedsConnectionLimit {
        handshakes: usize,
        connections: usize,
    },
    ZeroCancellationPoll,
}

impl fmt::Display for RealityServerExecutionPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroActiveConnections => {
                formatter.write_str("Reality server active-connection limit must be non-zero")
            }
            Self::ZeroConcurrentHandshakes => {
                formatter.write_str("Reality server handshake limit must be non-zero")
            }
            Self::HandshakeLimitExceedsConnectionLimit {
                handshakes,
                connections,
            } => write!(
                formatter,
                "Reality server handshake limit {handshakes} exceeds active-connection limit {connections}"
            ),
            Self::ZeroCancellationPoll => {
                formatter.write_str("Reality server cancellation poll interval must be non-zero")
            }
        }
    }
}

impl Error for RealityServerExecutionPolicyError {}

/// Bounded summary produced after the server has stopped and joined workers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RealityServerRunReport {
    accepted_connections: usize,
    handshake_failures: usize,
    handshakes_cancelled: usize,
    authenticated_started: usize,
    authenticated_completed: usize,
    authenticated_failed: usize,
    authenticated_cancelled: usize,
    fallback_started: usize,
    fallback_completed: usize,
    fallback_failed: usize,
    fallback_cancelled: usize,
    worker_panics: usize,
    peak_active_connections: usize,
    peak_concurrent_handshakes: usize,
    first_handshake_failure: Option<Box<str>>,
    first_authenticated_failure: Option<Box<str>>,
    first_fallback_failure: Option<Box<str>>,
}

macro_rules! report_getter {
    ($name:ident, $field:ident) => {
        #[must_use]
        pub const fn $name(&self) -> usize {
            self.$field
        }
    };
}

/// Input fields for constructing a [`RealityServerRunReport`] from an async observer.
#[cfg(feature = "experimental-vless-raw-async")]
#[derive(Clone, Debug, Default)]
pub struct RealityServerRunReportInit {
    pub accepted_connections: usize,
    pub handshake_failures: usize,
    pub handshakes_cancelled: usize,
    pub authenticated_started: usize,
    pub authenticated_completed: usize,
    pub authenticated_failed: usize,
    pub authenticated_cancelled: usize,
    pub fallback_started: usize,
    pub fallback_completed: usize,
    pub fallback_failed: usize,
    pub fallback_cancelled: usize,
    pub worker_panics: usize,
    pub peak_active_connections: usize,
    pub peak_concurrent_handshakes: usize,
    pub first_handshake_failure: Option<Box<str>>,
    pub first_authenticated_failure: Option<Box<str>>,
    pub first_fallback_failure: Option<Box<str>>,
}

impl RealityServerRunReport {
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn from_init(init: RealityServerRunReportInit) -> Self {
        Self {
            accepted_connections: init.accepted_connections,
            handshake_failures: init.handshake_failures,
            handshakes_cancelled: init.handshakes_cancelled,
            authenticated_started: init.authenticated_started,
            authenticated_completed: init.authenticated_completed,
            authenticated_failed: init.authenticated_failed,
            authenticated_cancelled: init.authenticated_cancelled,
            fallback_started: init.fallback_started,
            fallback_completed: init.fallback_completed,
            fallback_failed: init.fallback_failed,
            fallback_cancelled: init.fallback_cancelled,
            worker_panics: init.worker_panics,
            peak_active_connections: init.peak_active_connections,
            peak_concurrent_handshakes: init.peak_concurrent_handshakes,
            first_handshake_failure: init.first_handshake_failure,
            first_authenticated_failure: init.first_authenticated_failure,
            first_fallback_failure: init.first_fallback_failure,
        }
    }

    report_getter!(accepted_connections, accepted_connections);
    report_getter!(handshake_failures, handshake_failures);
    report_getter!(handshakes_cancelled, handshakes_cancelled);
    report_getter!(authenticated_started, authenticated_started);
    report_getter!(authenticated_completed, authenticated_completed);
    report_getter!(authenticated_failed, authenticated_failed);
    report_getter!(authenticated_cancelled, authenticated_cancelled);
    report_getter!(fallback_started, fallback_started);
    report_getter!(fallback_completed, fallback_completed);
    report_getter!(fallback_failed, fallback_failed);
    report_getter!(fallback_cancelled, fallback_cancelled);
    report_getter!(worker_panics, worker_panics);
    report_getter!(peak_active_connections, peak_active_connections);
    report_getter!(peak_concurrent_handshakes, peak_concurrent_handshakes);

    #[must_use]
    pub fn first_handshake_failure(&self) -> Option<&str> {
        self.first_handshake_failure.as_deref()
    }

    #[must_use]
    pub fn first_authenticated_failure(&self) -> Option<&str> {
        self.first_authenticated_failure.as_deref()
    }

    #[must_use]
    pub fn first_fallback_failure(&self) -> Option<&str> {
        self.first_fallback_failure.as_deref()
    }

    /// Removes free-form lower-layer diagnostics before this report crosses a
    /// configuration-driven public owner boundary. Numeric accounting is
    /// preserved exactly.
    #[must_use]
    pub fn redact_diagnostics(mut self) -> Self {
        self.first_handshake_failure = None;
        self.first_authenticated_failure = None;
        self.first_fallback_failure = None;
        self
    }
}

/// Fatal listener or worker-creation failure after all existing workers joined.
#[derive(Debug)]
pub enum RealityServerServeError {
    Listener {
        source: RealityListenerError,
        report: Box<RealityServerRunReport>,
    },
    WorkerSpawn {
        source: io::Error,
        report: Box<RealityServerRunReport>,
    },
}

impl RealityServerServeError {
    #[must_use]
    pub fn report(&self) -> &RealityServerRunReport {
        match self {
            Self::Listener { report, .. } | Self::WorkerSpawn { report, .. } => report.as_ref(),
        }
    }
}

impl fmt::Display for RealityServerServeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Listener { source, .. } => write!(formatter, "Reality listener failed: {source}"),
            Self::WorkerSpawn { source, .. } => {
                write!(formatter, "spawning Reality connection worker: {source}")
            }
        }
    }
}

impl Error for RealityServerServeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Listener { source, .. } => Some(source),
            Self::WorkerSpawn { source, .. } => Some(source),
        }
    }
}

impl RealityServer {
    /// Runs a bounded blocking Reality listener until `cancellation` is set.
    ///
    /// The kernel listen backlog is the only queue: when either local budget is
    /// full, this method stops accepting new sockets. Fallback connections run
    /// the existing transparent relay. Authenticated connections are handed to
    /// `handler`; the handler must treat the cancellation token as authoritative.
    /// Authenticated application I/O retries transient polling timeouts
    /// internally and returns `Interrupted` after whole-server cancellation.
    ///
    /// # Errors
    ///
    /// Returns only listener or OS worker-creation failures. Per-connection
    /// handshake, handler, relay, and panic outcomes are bounded in the report.
    pub fn serve<H, E>(
        self,
        limits: RealityServerExecutionLimits,
        cancellation: &CancellationToken,
        handler: H,
    ) -> Result<RealityServerRunReport, RealityServerServeError>
    where
        H: Fn(
                SocketAddr,
                CancellationAwareAuthenticatedSession,
                CancellationToken,
            ) -> Result<(), E>
            + Send
            + Sync
            + 'static,
        E: Error + Send + Sync + 'static,
    {
        let classifier_cancellation = cancellation.clone();
        self.serve_classified(limits, cancellation, handler, move |_error| {
            classifier_cancellation.is_cancelled()
        })
    }

    /// Runs the same bounded server with typed handler-error classification.
    ///
    /// `is_cancellation` is authoritative for handler errors. This avoids
    /// losing a real failure merely because the process token was set between
    /// the handler returning and the worker recording its outcome.
    ///
    /// # Errors
    ///
    /// Returns only listener or OS worker-creation failures after all existing
    /// workers have been cancelled and joined.
    pub fn serve_classified<H, E, C>(
        mut self,
        limits: RealityServerExecutionLimits,
        cancellation: &CancellationToken,
        handler: H,
        is_cancellation: C,
    ) -> Result<RealityServerRunReport, RealityServerServeError>
    where
        H: Fn(
                SocketAddr,
                CancellationAwareAuthenticatedSession,
                CancellationToken,
            ) -> Result<(), E>
            + Send
            + Sync
            + 'static,
        E: Error + Send + Sync + 'static,
        C: Fn(&E) -> bool + Send + Sync + 'static,
    {
        let handler = Arc::new(handler);
        let is_cancellation = Arc::new(is_cancellation);
        let gate = Arc::new(ConnectionGate::new(limits));
        let counters = Arc::new(RunCounters::default());
        let mut workers = WorkerSet::new(cancellation.clone(), Arc::clone(&counters));
        let mut fatal = None;

        while gate.wait_for_capacity(cancellation) {
            workers.reap_finished();
            let pending = match self.accept(cancellation.clone()) {
                Ok(pending) => pending,
                Err(RealityListenerError::Cancelled) if cancellation.is_cancelled() => break,
                Err(error) => {
                    fatal = Some(FatalServeError::Listener(error));
                    break;
                }
            };
            let peer = pending.peer_addr();
            let reservation = gate.admit();
            let worker_number = counters.accepted_connections.fetch_add(1, Ordering::AcqRel) + 1;
            let worker_handler = Arc::clone(&handler);
            let worker_is_cancellation = Arc::clone(&is_cancellation);
            let worker_counters = Arc::clone(&counters);
            let worker_cancellation = cancellation.clone();
            let spawn = thread::Builder::new()
                .name(format!("reality-connection-{worker_number}"))
                .spawn(move || {
                    let result = catch_unwind(AssertUnwindSafe(|| {
                        run_connection(
                            pending,
                            peer,
                            reservation,
                            &ConnectionWorkerContext {
                                cancellation: &worker_cancellation,
                                cancellation_poll: limits.cancellation_poll(),
                                handler: worker_handler.as_ref(),
                                is_cancellation: worker_is_cancellation.as_ref(),
                                counters: &worker_counters,
                            },
                        );
                    }));
                    if result.is_err() {
                        worker_counters.worker_panics.fetch_add(1, Ordering::AcqRel);
                    }
                });
            match spawn {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    fatal = Some(FatalServeError::WorkerSpawn(error));
                    break;
                }
            }
        }

        workers.cancel_and_join();
        let report = counters.snapshot(&gate);
        match fatal {
            None => Ok(report),
            Some(FatalServeError::Listener(source)) => Err(RealityServerServeError::Listener {
                source,
                report: Box::new(report),
            }),
            Some(FatalServeError::WorkerSpawn(source)) => {
                Err(RealityServerServeError::WorkerSpawn {
                    source,
                    report: Box::new(report),
                })
            }
        }
    }
}

struct ConnectionWorkerContext<'a, H, C> {
    cancellation: &'a CancellationToken,
    cancellation_poll: Duration,
    handler: &'a H,
    is_cancellation: &'a C,
    counters: &'a RunCounters,
}

fn run_connection<H, E, C>(
    pending: weneed_reality_server_runtime::PendingRealityConnection,
    peer: SocketAddr,
    mut reservation: ConnectionReservation,
    context: &ConnectionWorkerContext<'_, H, C>,
) where
    H: Fn(SocketAddr, CancellationAwareAuthenticatedSession, CancellationToken) -> Result<(), E>,
    E: Error,
    C: Fn(&E) -> bool,
{
    let cancellation = context.cancellation;
    let cancellation_poll = context.cancellation_poll;
    let handler = context.handler;
    let is_cancellation = context.is_cancellation;
    let counters = context.counters;
    let accepted = match pending.handshake() {
        Ok(accepted) => accepted,
        Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. })) => {
            counters.handshakes_cancelled.fetch_add(1, Ordering::AcqRel);
            return;
        }
        Err(error) => {
            counters.handshake_failures.fetch_add(1, Ordering::AcqRel);
            counters.record_handshake_failure(error.to_string());
            return;
        }
    };

    reservation.handshake_complete();
    match accepted {
        AcceptedConnection::Authenticated(session) => {
            counters
                .authenticated_started
                .fetch_add(1, Ordering::AcqRel);
            if cancellation.is_cancelled() {
                counters
                    .authenticated_cancelled
                    .fetch_add(1, Ordering::AcqRel);
                return;
            }
            let session =
                match (*session).with_cancellation_poll(cancellation.clone(), cancellation_poll) {
                    Ok(session) => session,
                    Err(error) => {
                        counters.authenticated_failed.fetch_add(1, Ordering::AcqRel);
                        counters.record_authenticated_failure(format!(
                            "configuring authenticated cancellation polling: {error}"
                        ));
                        return;
                    }
                };
            let result = handler(peer, session, cancellation.clone());
            match result {
                // A successful handler result is authoritative. Re-sampling
                // cancellation here would make completion accounting depend on
                // whether the supervisor happened to cancel one instruction
                // before or after this worker observed the result.
                Ok(()) => {
                    counters
                        .authenticated_completed
                        .fetch_add(1, Ordering::AcqRel);
                }
                Err(error) if is_cancellation(&error) => {
                    counters
                        .authenticated_cancelled
                        .fetch_add(1, Ordering::AcqRel);
                }
                Err(error) => {
                    counters.authenticated_failed.fetch_add(1, Ordering::AcqRel);
                    counters.record_authenticated_failure(error.to_string());
                }
            }
        }
        AcceptedConnection::Fallback(session) => {
            counters.fallback_started.fetch_add(1, Ordering::AcqRel);
            if cancellation.is_cancelled() {
                counters.fallback_cancelled.fetch_add(1, Ordering::AcqRel);
                return;
            }
            match session.relay() {
                Ok(FallbackRelayTermination::EndOfStream) => {
                    counters.fallback_completed.fetch_add(1, Ordering::AcqRel);
                }
                Ok(FallbackRelayTermination::Cancelled) => {
                    counters.fallback_cancelled.fetch_add(1, Ordering::AcqRel);
                }
                Err(error) => {
                    counters.fallback_failed.fetch_add(1, Ordering::AcqRel);
                    counters.record_fallback_failure(error.to_string());
                }
            }
        }
    }
}

enum FatalServeError {
    Listener(RealityListenerError),
    WorkerSpawn(io::Error),
}

/// Panic-safe owner for every connection worker started by one serve call.
///
/// Normal completion explicitly drains the set. Unwinding takes the same
/// cancel-and-join path, so dropping a `JoinHandle` can never detach a live
/// Reality worker.
struct WorkerSet {
    cancellation: CancellationToken,
    counters: Arc<RunCounters>,
    workers: Vec<JoinHandle<()>>,
}

impl WorkerSet {
    fn new(cancellation: CancellationToken, counters: Arc<RunCounters>) -> Self {
        Self {
            cancellation,
            counters,
            workers: Vec::new(),
        }
    }

    fn push(&mut self, worker: JoinHandle<()>) {
        self.workers.push(worker);
    }

    fn reap_finished(&mut self) {
        reap_finished_workers(&mut self.workers, &self.counters);
    }

    fn cancel_and_join(&mut self) {
        self.cancellation.cancel();
        join_workers(std::mem::take(&mut self.workers), &self.counters);
    }
}

impl Drop for WorkerSet {
    fn drop(&mut self) {
        self.cancel_and_join();
    }
}

struct ConnectionGate {
    limits: RealityServerExecutionLimits,
    state: Mutex<ConnectionGateState>,
    changed: Condvar,
}

#[derive(Default)]
struct ConnectionGateState {
    active: usize,
    handshakes: usize,
    peak_active: usize,
    peak_handshakes: usize,
}

impl ConnectionGate {
    fn new(limits: RealityServerExecutionLimits) -> Self {
        Self {
            limits,
            state: Mutex::new(ConnectionGateState::default()),
            changed: Condvar::new(),
        }
    }

    fn wait_for_capacity(&self, cancellation: &CancellationToken) -> bool {
        let mut state = lock_recover(&self.state);
        loop {
            if cancellation.is_cancelled() {
                return false;
            }
            if state.active < self.limits.max_active_connections
                && state.handshakes < self.limits.max_concurrent_handshakes
            {
                return true;
            }
            state = match self
                .changed
                .wait_timeout(state, self.limits.cancellation_poll)
            {
                Ok((state, _)) => state,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    fn admit(self: &Arc<Self>) -> ConnectionReservation {
        let mut state = lock_recover(&self.state);
        assert!(state.active < self.limits.max_active_connections);
        assert!(state.handshakes < self.limits.max_concurrent_handshakes);
        state.active += 1;
        state.handshakes += 1;
        state.peak_active = state.peak_active.max(state.active);
        state.peak_handshakes = state.peak_handshakes.max(state.handshakes);
        ConnectionReservation {
            gate: Arc::clone(self),
            handshaking: true,
        }
    }

    fn peaks(&self) -> (usize, usize) {
        let state = lock_recover(&self.state);
        (state.peak_active, state.peak_handshakes)
    }
}

struct ConnectionReservation {
    gate: Arc<ConnectionGate>,
    handshaking: bool,
}

impl ConnectionReservation {
    fn handshake_complete(&mut self) {
        if !self.handshaking {
            return;
        }
        let mut state = lock_recover(&self.gate.state);
        debug_assert!(state.handshakes > 0);
        state.handshakes -= 1;
        self.handshaking = false;
        self.gate.changed.notify_all();
    }
}

impl Drop for ConnectionReservation {
    fn drop(&mut self) {
        let mut state = lock_recover(&self.gate.state);
        debug_assert!(state.active > 0);
        state.active -= 1;
        if self.handshaking {
            debug_assert!(state.handshakes > 0);
            state.handshakes -= 1;
        }
        self.gate.changed.notify_all();
    }
}

#[derive(Default)]
struct FirstFailures {
    handshake: Option<Box<str>>,
    authenticated: Option<Box<str>>,
    fallback: Option<Box<str>>,
}

#[derive(Default)]
struct RunCounters {
    accepted_connections: AtomicUsize,
    handshake_failures: AtomicUsize,
    handshakes_cancelled: AtomicUsize,
    authenticated_started: AtomicUsize,
    authenticated_completed: AtomicUsize,
    authenticated_failed: AtomicUsize,
    authenticated_cancelled: AtomicUsize,
    fallback_started: AtomicUsize,
    fallback_completed: AtomicUsize,
    fallback_failed: AtomicUsize,
    fallback_cancelled: AtomicUsize,
    worker_panics: AtomicUsize,
    first_failures: Mutex<FirstFailures>,
}

impl RunCounters {
    fn record_handshake_failure(&self, failure: String) {
        let mut failures = lock_recover(&self.first_failures);
        failures
            .handshake
            .get_or_insert_with(|| bounded_failure(failure));
    }

    fn record_authenticated_failure(&self, failure: String) {
        let mut failures = lock_recover(&self.first_failures);
        failures
            .authenticated
            .get_or_insert_with(|| bounded_failure(failure));
    }

    fn record_fallback_failure(&self, failure: String) {
        let mut failures = lock_recover(&self.first_failures);
        failures
            .fallback
            .get_or_insert_with(|| bounded_failure(failure));
    }

    fn snapshot(&self, gate: &ConnectionGate) -> RealityServerRunReport {
        let failures = lock_recover(&self.first_failures);
        let (peak_active_connections, peak_concurrent_handshakes) = gate.peaks();
        RealityServerRunReport {
            accepted_connections: self.accepted_connections.load(Ordering::Acquire),
            handshake_failures: self.handshake_failures.load(Ordering::Acquire),
            handshakes_cancelled: self.handshakes_cancelled.load(Ordering::Acquire),
            authenticated_started: self.authenticated_started.load(Ordering::Acquire),
            authenticated_completed: self.authenticated_completed.load(Ordering::Acquire),
            authenticated_failed: self.authenticated_failed.load(Ordering::Acquire),
            authenticated_cancelled: self.authenticated_cancelled.load(Ordering::Acquire),
            fallback_started: self.fallback_started.load(Ordering::Acquire),
            fallback_completed: self.fallback_completed.load(Ordering::Acquire),
            fallback_failed: self.fallback_failed.load(Ordering::Acquire),
            fallback_cancelled: self.fallback_cancelled.load(Ordering::Acquire),
            worker_panics: self.worker_panics.load(Ordering::Acquire),
            peak_active_connections,
            peak_concurrent_handshakes,
            first_handshake_failure: failures.handshake.clone(),
            first_authenticated_failure: failures.authenticated.clone(),
            first_fallback_failure: failures.fallback.clone(),
        }
    }
}

fn bounded_failure(mut failure: String) -> Box<str> {
    if failure.len() > MAX_RECORDED_FAILURE_BYTES {
        let mut boundary = MAX_RECORDED_FAILURE_BYTES;
        while !failure.is_char_boundary(boundary) {
            boundary -= 1;
        }
        failure.truncate(boundary);
    }
    failure.into_boxed_str()
}

fn reap_finished_workers(workers: &mut Vec<JoinHandle<()>>, counters: &RunCounters) {
    let mut index = 0;
    while let Some(worker) = workers.get(index) {
        if worker.is_finished() {
            let worker = workers.swap_remove(index);
            if worker.join().is_err() {
                counters.worker_panics.fetch_add(1, Ordering::AcqRel);
            }
        } else {
            index += 1;
        }
    }
}

fn join_workers(workers: Vec<JoinHandle<()>>, counters: &RunCounters) {
    for worker in workers {
        if worker.join().is_err() {
            counters.worker_panics.fetch_add(1, Ordering::AcqRel);
        }
    }
}

fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Instant;

    fn limits(active: usize, handshakes: usize) -> RealityServerExecutionLimits {
        RealityServerExecutionLimits::new(active, handshakes, Duration::from_millis(10)).unwrap()
    }

    #[test]
    fn execution_limits_reject_invalid_budgets() {
        assert_eq!(
            RealityServerExecutionLimits::new(0, 1, Duration::from_millis(1)),
            Err(RealityServerExecutionPolicyError::ZeroActiveConnections)
        );
        assert_eq!(
            RealityServerExecutionLimits::new(1, 0, Duration::from_millis(1)),
            Err(RealityServerExecutionPolicyError::ZeroConcurrentHandshakes)
        );
        assert!(matches!(
            RealityServerExecutionLimits::new(1, 2, Duration::from_millis(1)),
            Err(RealityServerExecutionPolicyError::HandshakeLimitExceedsConnectionLimit { .. })
        ));
        assert_eq!(
            RealityServerExecutionLimits::new(1, 1, Duration::ZERO),
            Err(RealityServerExecutionPolicyError::ZeroCancellationPoll)
        );
    }

    #[test]
    fn handshake_capacity_is_released_before_connection_capacity() {
        let gate = Arc::new(ConnectionGate::new(limits(2, 1)));
        let cancellation = CancellationToken::new();
        let mut first = gate.admit();
        let waiting_gate = Arc::clone(&gate);
        let waiting_cancellation = cancellation.clone();
        let (sender, receiver) = mpsc::channel();
        let waiter = thread::spawn(move || {
            sender
                .send(waiting_gate.wait_for_capacity(&waiting_cancellation))
                .unwrap();
        });

        assert!(receiver.recv_timeout(Duration::from_millis(40)).is_err());
        first.handshake_complete();
        assert!(receiver.recv_timeout(Duration::from_secs(1)).unwrap());
        waiter.join().unwrap();
        let second = gate.admit();
        assert_eq!(gate.peaks(), (2, 1));
        drop(first);
        drop(second);
    }

    #[test]
    fn capacity_wait_observes_cancellation_without_a_gate_transition() {
        let gate = Arc::new(ConnectionGate::new(limits(1, 1)));
        let reservation = gate.admit();
        let cancellation = CancellationToken::new();
        let waiting_gate = Arc::clone(&gate);
        let waiting_cancellation = cancellation.clone();
        let started = Instant::now();
        let waiter = thread::spawn(move || waiting_gate.wait_for_capacity(&waiting_cancellation));
        thread::sleep(Duration::from_millis(30));
        cancellation.cancel();
        assert!(!waiter.join().unwrap());
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(reservation);
    }

    #[test]
    fn first_failure_messages_are_bounded_without_splitting_utf8() {
        const THREE_BYTES: &str = "\u{754c}";
        const FOUR_BYTES: &str = "\u{1f980}";
        let counters = RunCounters::default();
        counters.handshake_failures.store(2, Ordering::Release);
        counters.authenticated_failed.store(3, Ordering::Release);
        counters.fallback_failed.store(4, Ordering::Release);

        counters.record_handshake_failure(format!(
            "{}secret-handshake-suffix",
            "a".repeat(MAX_RECORDED_FAILURE_BYTES)
        ));
        counters.record_authenticated_failure(format!(
            "{}secret-authenticated-suffix",
            THREE_BYTES.repeat(MAX_RECORDED_FAILURE_BYTES / THREE_BYTES.len() + 1)
        ));
        counters.record_fallback_failure(format!(
            "{}secret-fallback-suffix",
            FOUR_BYTES.repeat(MAX_RECORDED_FAILURE_BYTES / FOUR_BYTES.len())
        ));

        let report = counters.snapshot(&ConnectionGate::new(limits(4, 2)));
        assert_eq!(report.handshake_failures(), 2);
        assert_eq!(report.authenticated_failed(), 3);
        assert_eq!(report.fallback_failed(), 4);

        let handshake = report.first_handshake_failure().expect("first handshake failure");
        assert_eq!(handshake.len(), MAX_RECORDED_FAILURE_BYTES);
        assert!(handshake.bytes().all(|byte| byte == b'a'));

        let authenticated = report.first_authenticated_failure().expect("first authenticated failure");
        assert!(authenticated.len() <= MAX_RECORDED_FAILURE_BYTES);
        assert_eq!(
            authenticated,
            THREE_BYTES.repeat(MAX_RECORDED_FAILURE_BYTES / THREE_BYTES.len())
        );

        let fallback = report.first_fallback_failure().expect("first fallback failure");
        assert_eq!(fallback.len(), MAX_RECORDED_FAILURE_BYTES);
        assert_eq!(
            fallback,
            FOUR_BYTES.repeat(MAX_RECORDED_FAILURE_BYTES / FOUR_BYTES.len())
        );

        assert!(!handshake.contains("secret"));
        assert!(!authenticated.contains("secret"));
        assert!(!fallback.contains("secret"));
    }

    #[test]
    fn short_first_failure_messages_and_first_wins_semantics_are_unchanged() {
        let counters = RunCounters::default();
        counters.record_handshake_failure("short handshake failure".to_owned());
        counters.record_authenticated_failure("short authenticated failure".to_owned());
        counters.record_fallback_failure("short fallback failure".to_owned());

        counters.record_handshake_failure("later handshake failure".to_owned());
        counters.record_authenticated_failure("later authenticated failure".to_owned());
        counters.record_fallback_failure("later fallback failure".to_owned());

        let report = counters.snapshot(&ConnectionGate::new(limits(1, 1)));
        assert_eq!(
            report.first_handshake_failure(),
            Some("short handshake failure")
        );
        assert_eq!(
            report.first_authenticated_failure(),
            Some("short authenticated failure")
        );
        assert_eq!(
            report.first_fallback_failure(),
            Some("short fallback failure")
        );
        assert_eq!(report.handshake_failures(), 0);
        assert_eq!(report.authenticated_failed(), 0);
        assert_eq!(report.fallback_failed(), 0);
    }

    #[test]
    fn configuration_owner_redaction_preserves_counts_and_removes_diagnostics() {
        let counters = RunCounters::default();
        counters.handshake_failures.store(1, Ordering::Release);
        counters.authenticated_failed.store(2, Ordering::Release);
        counters.fallback_failed.store(3, Ordering::Release);
        counters.record_handshake_failure("secret handshake".to_owned());
        counters.record_authenticated_failure("secret authenticated".to_owned());
        counters.record_fallback_failure("secret fallback".to_owned());

        let report = counters
            .snapshot(&ConnectionGate::new(limits(4, 2)))
            .redact_diagnostics();
        assert_eq!(report.handshake_failures(), 1);
        assert_eq!(report.authenticated_failed(), 2);
        assert_eq!(report.fallback_failed(), 3);
        assert!(report.first_handshake_failure().is_none());
        assert!(report.first_authenticated_failure().is_none());
        assert!(report.first_fallback_failure().is_none());
    }

    #[test]
    fn worker_set_drop_cancels_and_joins_instead_of_detaching() {
        let cancellation = CancellationToken::new();
        let counters = Arc::new(RunCounters::default());
        let worker_cancellation = cancellation.clone();
        let (completed, completion) = mpsc::channel();
        let worker = thread::spawn(move || {
            while !worker_cancellation.is_cancelled() {
                thread::yield_now();
            }
            completed.send(()).unwrap();
        });

        let mut workers = WorkerSet::new(cancellation.clone(), counters);
        workers.push(worker);
        drop(workers);

        assert!(cancellation.is_cancelled());
        completion.recv_timeout(Duration::from_secs(1)).unwrap();
    }
}
