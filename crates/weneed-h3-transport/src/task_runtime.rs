// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit-ownership runtime for Quinn driver tasks (core of the Tokio island).
//!
//! Quinn's default `TokioRuntime` spawns endpoint/connection driver tasks via bare
//! `tokio::spawn` and drops the `JoinHandle`: even after all user handles drop,
//! driver tasks can still hold the UDP socket and cause immediate rebind after
//! `wait_idle` to fail with Windows error 10048 (bakeoff runtime-v2 evidence).
//! This module implements `quinn::Runtime` by retaining every driver task handle
//! in an owned registry, draining batches within budget after endpoint drop, and
//! refusing to clear for rebind until handles and live task counts reach zero —
//! explicit resource ownership rather than timing workarounds.

use std::{
    error::Error,
    fmt,
    future::Future,
    io,
    net::UdpSocket,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use tokio::{
    task::{JoinError, JoinHandle},
    time::timeout_at,
};

#[path = "runtime_diagnostics.rs"]
mod diagnostics;
pub use diagnostics::RuntimeDiagnosticsSnapshot;

/// Absolute budget for a single `drain` / cleanup join pass, aligned with the 10-second bakeoff bound.
pub const TASK_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Five categories of live resource counts: endpoints, connections, requests, tasks, listeners.
///
/// Each category is maintained by paired [`LiveGuard`] construction/drop; the terminal
/// snapshot must equal [`Snapshot::ZERO`], serving as the mechanical zero-residue gate.
#[derive(Default)]
pub struct LiveCounts {
    /// Live Quinn endpoints.
    pub endpoints: Arc<AtomicUsize>,
    /// Live QUIC connections.
    pub connections: Arc<AtomicUsize>,
    /// Live H3 request streams.
    pub requests: Arc<AtomicUsize>,
    /// Live tasks (both Quinn driver tasks and owned driver tasks).
    pub tasks: Arc<AtomicUsize>,
    /// Live listener accept paths.
    pub listeners: Arc<AtomicUsize>,
}

impl LiveCounts {
    /// Creates an RAII guard for a counter, incrementing it while the guard is alive.
    #[must_use]
    pub fn guard(counter: &Arc<AtomicUsize>) -> LiveGuard {
        LiveGuard::new(Arc::clone(counter))
    }

    /// Reads a consistent snapshot of all five counters.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            endpoints: self.endpoints.load(Ordering::Acquire),
            connections: self.connections.load(Ordering::Acquire),
            requests: self.requests.load(Ordering::Acquire),
            tasks: self.tasks.load(Ordering::Acquire),
            listeners: self.listeners.load(Ordering::Acquire),
        }
    }
}

/// RAII counter guard: increments on creation and decrements on drop to prevent leaks.
pub struct LiveGuard {
    counter: Arc<AtomicUsize>,
}

impl LiveGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        let previous = self.counter.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "live counter underflow");
    }
}

/// Read-only snapshot of all five live resource counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Live endpoints.
    pub endpoints: usize,
    /// Live connections.
    pub connections: usize,
    /// Live requests.
    pub requests: usize,
    /// Live tasks.
    pub tasks: usize,
    /// Live listener paths.
    pub listeners: usize,
}

impl Snapshot {
    /// All-zero snapshot: expected terminal state for the zero-residue lifecycle gate.
    pub const ZERO: Self = Self {
        endpoints: 0,
        connections: 0,
        requests: 0,
        tasks: 0,
        listeners: 0,
    };
}

/// Ownership-tracking `quinn::Runtime`: delegates timers/UDP to `TokioRuntime` while
/// retaining `spawn` handles and draining them on demand.
///
/// Counting is two-tiered: each instance tracks its own `own_tasks` as the zero-residue
/// predicate for `drain` (every task spawned on this instance carries its own guard),
/// while the shared counter passed at construction (typically [`LiveCounts::tasks`]) is
/// also incremented on each spawn for cross-endpoint five-zero terminal assertions.
/// Multiple endpoints can therefore share one [`LiveCounts`] while draining independently.
pub struct TrackedRuntime {
    registry: Mutex<TaskRegistry>,
    own_tasks: Arc<AtomicUsize>,
    shared_tasks: Arc<AtomicUsize>,
    drain_timeout: Duration,
    registry_poisoned: AtomicBool,
    diagnostics: Option<Arc<diagnostics::RuntimeDiagnostics>>,
    disable_gso: bool,
    strip_ecn: bool,
}

#[derive(Default)]
struct TaskRegistry {
    handles: Vec<JoinHandle<()>>,
    completed_failures: CompletedFailures,
}

/// Completed tasks must release their allocation without losing a failed join.
/// Keep counts and at most one unexpected-error string, never task owners or
/// panic payloads. Counts saturate only at the representable integer limit.
#[derive(Default)]
struct CompletedFailures {
    panicked: usize,
    cancelled: usize,
    unexpected: usize,
    first_unexpected: Option<String>,
}

impl CompletedFailures {
    fn record(&mut self, error: &JoinError) {
        if error.is_panic() {
            self.panicked = self.panicked.saturating_add(1);
        } else if error.is_cancelled() {
            self.cancelled = self.cancelled.saturating_add(1);
        } else {
            self.unexpected = self.unexpected.saturating_add(1);
            self.first_unexpected
                .get_or_insert_with(|| error.to_string());
        }
    }

    fn into_failure(self) -> Option<TaskFailure> {
        match (self.panicked, self.cancelled, self.unexpected) {
            (0, 0, 0) => None,
            (1, 0, 0) => Some(TaskFailure::TaskPanicked),
            (0, 1, 0) => Some(TaskFailure::TaskCancelled),
            (0, 0, 1) => Some(TaskFailure::UnexpectedJoin(
                self.first_unexpected
                    .unwrap_or_else(|| "unexpected task join failure".to_owned()),
            )),
            _ => Some(TaskFailure::ReapedTaskFailures {
                panicked: self.panicked,
                cancelled: self.cancelled,
                unexpected: self.unexpected,
                first_unexpected: self.first_unexpected,
            }),
        }
    }
}

impl TaskRegistry {
    fn reap_finished(&mut self) -> Vec<JoinError> {
        let mut errors = Vec::new();
        let mut context = Context::from_waker(Waker::noop());
        let mut index = 0;
        while let Some(handle) = self.handles.get_mut(index) {
            if !handle.is_finished() {
                index += 1;
                continue;
            }
            // Like JoinSet::try_join_next, a nonblocking completed-task check
            // must not inherit an exhausted caller cooperative budget. Otherwise
            // Tokio may report Pending without examining the completed task.
            let mut completed = tokio::task::coop::unconstrained(handle);
            match Pin::new(&mut completed).poll(&mut context) {
                Poll::Ready(result) => {
                    // Polling the JoinHandle consumes its result and releases
                    // the task allocation when this last handle is dropped.
                    drop(self.handles.swap_remove(index));
                    if let Err(error) = result {
                        self.completed_failures.record(&error);
                        // A panic payload can have a user-defined destructor.
                        // Its owner releases it only after unlocking the registry.
                        errors.push(error);
                    }
                }
                Poll::Pending => {
                    // Retain ownership even if a completion observation races
                    // with Tokio's final bookkeeping. Drain installs its own
                    // waker when it later polls this handle.
                    index += 1;
                }
            }
        }
        errors
    }
}

impl TrackedRuntime {
    /// Constructs a runtime; `tasks` is the cross-endpoint shared task counter (usually
    /// from [`LiveCounts::tasks`]), while `drain` checks this instance's own task count.
    #[must_use]
    pub fn new(tasks: Arc<AtomicUsize>) -> Self {
        Self::with_drain_timeout(tasks, TASK_DRAIN_TIMEOUT)
    }

    /// Sets the per-phase join timeout for both drain and abort cleanup.
    #[must_use]
    pub fn with_drain_timeout(tasks: Arc<AtomicUsize>, drain_timeout: Duration) -> Self {
        Self {
            registry: Mutex::new(TaskRegistry::default()),
            own_tasks: Arc::new(AtomicUsize::new(0)),
            shared_tasks: tasks,
            drain_timeout,
            registry_poisoned: AtomicBool::new(false),
            diagnostics: diagnostics::RuntimeDiagnostics::from_environment(),
            disable_gso: false,
            strip_ecn: false,
        }
    }

    /// Configures `general.quic` UDP flags (`gso`, `ecn`) for Quinn endpoints driven by this runtime.
    #[must_use]
    pub const fn with_quic_udp_flags(mut self, gso: bool, ecn: bool) -> Self {
        self.disable_gso = !gso;
        self.strip_ecn = !ecn;
        self
    }

    /// Captures opt-in task and UDP metadata without retaining transport owners.
    /// Returns `None` when `WENEED_H3_RUNTIME_DIAGNOSTICS` was not exactly `1`
    /// when this runtime was constructed. Live snapshots may include in-flight polls.
    #[must_use]
    pub fn diagnostics_snapshot(&self) -> Option<RuntimeDiagnosticsSnapshot> {
        self.diagnostics
            .as_ref()
            .map(|diagnostics| diagnostics.snapshot())
    }

    /// Writes bounded diagnostic metadata to stderr when the opt-in probe is enabled.
    /// Missing observations are printed as null with availability markers; output
    /// failures do not change transport results. This does nothing when disabled.
    pub fn print_diagnostics(&self, label: &str) {
        if let Some(snapshot) = self.diagnostics_snapshot() {
            diagnostics::print_snapshot(&snapshot, label);
        }
    }

    fn take_registry(&self) -> (TaskRegistry, bool) {
        match self.registry.lock() {
            Ok(mut registry) => (
                std::mem::take(&mut *registry),
                self.registry_poisoned.load(Ordering::Acquire),
            ),
            Err(poisoned) => {
                self.registry_poisoned.store(true, Ordering::Release);
                let mut registry = poisoned.into_inner();
                (std::mem::take(&mut *registry), true)
            }
        }
    }

    fn store_handles(&self, mut pending: Vec<JoinHandle<()>>) {
        if pending.is_empty() {
            return;
        }
        match self.registry.lock() {
            Ok(mut registry) => registry.handles.append(&mut pending),
            Err(poisoned) => {
                self.registry_poisoned.store(true, Ordering::Release);
                poisoned.into_inner().handles.append(&mut pending);
            }
        }
    }

    fn register_task(&self, task: JoinHandle<()>) {
        let mut registry = self.registry.lock().unwrap_or_else(|poisoned| {
            self.registry_poisoned.store(true, Ordering::Release);
            poisoned.into_inner()
        });
        // Reap during admission, without a detached maintenance task or await.
        // At idle, at most the last active batch remains until another spawn or
        // drain. Capacity follows peak concurrency, not historical task count.
        let errors = registry.reap_finished();
        registry.handles.push(task);
        drop(registry);
        drop(errors);
    }

    async fn abort_and_join(
        &self,
        mut pending: Vec<JoinHandle<()>>,
        completed_failure: Option<TaskFailure>,
    ) -> Vec<TaskFailure> {
        let deadline = tokio::time::Instant::now() + self.drain_timeout;
        let mut failures: Vec<_> = completed_failure.into_iter().collect();
        let mut poison_recorded = false;

        loop {
            let (mut registry, poisoned) = self.take_registry();
            if poisoned && !poison_recorded {
                failures.push(TaskFailure::RegistryPoisoned);
                poison_recorded = true;
            }
            if let Some(failure) = registry.completed_failures.into_failure() {
                failures.push(failure);
            }
            pending.append(&mut registry.handles);

            if pending.is_empty() {
                let live = self.own_tasks.load(Ordering::Acquire);
                if live != 0 {
                    failures.push(TaskFailure::LiveTasksWithoutHandles { live });
                }
                return failures;
            }

            for task in &pending {
                task.abort();
            }
            while let Some(mut task) = pending.pop() {
                match timeout_at(deadline, &mut task).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) if error.is_cancelled() => {
                        // Cancellation is the expected, explicitly verified outcome of abort.
                    }
                    Ok(Err(error)) => failures.push(TaskFailure::from_join(&error)),
                    Err(_) => {
                        task.abort();
                        pending.push(task);
                        self.store_handles(pending);
                        failures.push(TaskFailure::CleanupTimedOut);
                        return failures;
                    }
                }
            }
        }
    }

    async fn finish_failure(
        &self,
        primary: TaskFailure,
        pending: Vec<JoinHandle<()>>,
        completed_failure: Option<TaskFailure>,
    ) -> Result<(), TaskFailure> {
        let cleanup = self.abort_and_join(pending, completed_failure).await;
        if cleanup.is_empty() {
            Err(primary)
        } else {
            Err(TaskFailure::CleanupFailed {
                primary: Box::new(primary),
                cleanup,
            })
        }
    }

    /// Drains all retained Quinn driver tasks until the registry is empty and task count is zero.
    ///
    /// The loop exists only to consume subtasks spawned by still-running tasks; an empty
    /// registry after joining a batch proves no task remains that can spawn more work,
    /// after which the caller may execute immediate rebind.
    ///
    /// # Errors
    ///
    /// Returns the matching [`TaskFailure`] on task panic, external cancellation, registry
    /// poisoning, drain timeout, cleanup failure, or live tasks without handles.
    pub async fn drain(&self) -> Result<(), TaskFailure> {
        let deadline = tokio::time::Instant::now() + self.drain_timeout;

        loop {
            let (registry, poisoned) = self.take_registry();
            let mut pending = registry.handles;
            let completed_failure = registry.completed_failures.into_failure();
            if poisoned {
                return self
                    .finish_failure(TaskFailure::RegistryPoisoned, pending, completed_failure)
                    .await;
            }
            if let Some(failure) = completed_failure {
                return self.finish_failure(failure, pending, None).await;
            }
            if pending.is_empty() {
                let live = self.own_tasks.load(Ordering::Acquire);
                return if live == 0 {
                    Ok(())
                } else {
                    Err(TaskFailure::LiveTasksWithoutHandles { live })
                };
            }

            while let Some(mut task) = pending.pop() {
                match timeout_at(deadline, &mut task).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        return self
                            .finish_failure(TaskFailure::from_join(&error), pending, None)
                            .await;
                    }
                    Err(_) => {
                        task.abort();
                        pending.push(task);
                        return self
                            .finish_failure(TaskFailure::DrainTimedOut, pending, None)
                            .await;
                    }
                }
            }
        }
    }
}

impl fmt::Debug for TrackedRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrackedRuntime")
            .field("tasks_live", &self.own_tasks.load(Ordering::Acquire))
            .field(
                "registry_poisoned",
                &self.registry_poisoned.load(Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

impl quinn::Runtime for TrackedRuntime {
    fn new_timer(&self, instant: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::Runtime::new_timer(&quinn::TokioRuntime, instant)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        let own_guard = LiveGuard::new(Arc::clone(&self.own_tasks));
        let shared_guard = LiveGuard::new(Arc::clone(&self.shared_tasks));
        let future = match &self.diagnostics {
            Some(diagnostics) => diagnostics.observe_task(future),
            None => future,
        };
        let task = tokio::spawn(async move {
            let _own_guard = own_guard;
            let _shared_guard = shared_guard;
            future.await;
        });
        self.register_task(task);
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let mut socket = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket)?;
        if self.disable_gso || self.strip_ecn {
            socket = Arc::new(FilteredUdpSocket {
                inner: socket,
                disable_gso: self.disable_gso,
                strip_ecn: self.strip_ecn,
            });
        }
        Ok(match &self.diagnostics {
            Some(diagnostics) => diagnostics.observe_socket(socket),
            None => socket,
        })
    }

    fn now(&self) -> Instant {
        quinn::Runtime::now(&quinn::TokioRuntime)
    }
}

#[derive(Debug)]
struct FilteredUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    disable_gso: bool,
    strip_ecn: bool,
}

impl quinn::AsyncUdpSocket for FilteredUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        if !self.strip_ecn && !self.disable_gso {
            self.inner.try_send(transmit)
        } else {
            let filtered = quinn::udp::Transmit {
                destination: transmit.destination,
                ecn: if self.strip_ecn { None } else { transmit.ecn },
                contents: transmit.contents,
                segment_size: if self.disable_gso {
                    None
                } else {
                    transmit.segment_size
                },
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&filtered)
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        if self.strip_ecn {
            for item in meta.iter_mut().take(count) {
                item.ecn = None;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.disable_gso {
            1
        } else {
            self.inner.max_transmit_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Typed failures during Quinn driver task drain or cleanup.
#[derive(Debug)]
pub enum TaskFailure {
    /// Handle registry mutex was poisoned.
    RegistryPoisoned,
    /// A driver task panicked.
    TaskPanicked,
    /// A driver task was externally cancelled (not aborted by this runtime).
    TaskCancelled,
    /// Other join failure.
    UnexpectedJoin(String),
    /// Multiple failures observed while reaping completed tasks during admission.
    /// Counts saturate at `usize::MAX`; only one unexpected-error string is kept.
    ReapedTaskFailures {
        /// Number of panicked tasks.
        panicked: usize,
        /// Number of externally cancelled tasks.
        cancelled: usize,
        /// Number of other join failures.
        unexpected: usize,
        /// First unexpected join error, if present.
        first_unexpected: Option<String>,
    },
    /// Drain exceeded [`TASK_DRAIN_TIMEOUT`].
    DrainTimedOut,
    /// Post-failure cleanup exceeded [`TASK_DRAIN_TIMEOUT`].
    CleanupTimedOut,
    /// Registry is empty while the task counter is still non-zero (live tasks without handles).
    LiveTasksWithoutHandles {
        /// Number of still-live tasks.
        live: usize,
    },
    /// Additional failures occurred during cleanup after a primary failure.
    CleanupFailed {
        /// Original failure that triggered cleanup.
        primary: Box<TaskFailure>,
        /// All failures collected during cleanup.
        cleanup: Vec<TaskFailure>,
    },
}

impl TaskFailure {
    fn from_join(error: &JoinError) -> Self {
        if error.is_panic() {
            Self::TaskPanicked
        } else if error.is_cancelled() {
            Self::TaskCancelled
        } else {
            Self::UnexpectedJoin(error.to_string())
        }
    }
}

impl fmt::Display for TaskFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegistryPoisoned => formatter.write_str("tracked runtime registry is poisoned"),
            Self::TaskPanicked => formatter.write_str("tracked Quinn task panicked"),
            Self::TaskCancelled => formatter.write_str("tracked Quinn task was cancelled"),
            Self::UnexpectedJoin(error) => {
                write!(formatter, "tracked Quinn task join failed: {error}")
            }
            Self::ReapedTaskFailures {
                panicked,
                cancelled,
                unexpected,
                first_unexpected,
            } => {
                write!(
                    formatter,
                    "reaped Quinn tasks failed: panicked={panicked}, cancelled={cancelled}, unexpected={unexpected}"
                )?;
                if let Some(error) = first_unexpected {
                    write!(formatter, "; first unexpected join: {error}")?;
                }
                Ok(())
            }
            Self::DrainTimedOut => formatter.write_str("tracked Quinn task drain timed out"),
            Self::CleanupTimedOut => formatter.write_str("tracked Quinn task cleanup timed out"),
            Self::LiveTasksWithoutHandles { live } => {
                write!(
                    formatter,
                    "tracked runtime has {live} live task(s) without handles"
                )
            }
            Self::CleanupFailed { primary, cleanup } => {
                write!(formatter, "{primary}; cleanup failures:")?;
                for failure in cleanup {
                    write!(formatter, " [{failure}]")?;
                }
                Ok(())
            }
        }
    }
}

impl Error for TaskFailure {}

#[cfg(test)]
mod tests {
    use super::*;

    async fn wait_finished_except(runtime: &TrackedRuntime, live: Option<tokio::task::Id>) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let finished = runtime
                    .registry
                    .lock()
                    .expect("task registry")
                    .handles
                    .iter()
                    .all(|handle| Some(handle.id()) == live || handle.is_finished());
                if finished {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("short tasks must complete without draining their handles");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_reaps_successful_history_before_drain() {
        const BATCH: usize = 16;
        let tasks = Arc::new(AtomicUsize::new(0));
        let runtime = TrackedRuntime::new(Arc::clone(&tasks));

        for _ in 0..128 {
            for _ in 0..BATCH {
                quinn::Runtime::spawn(&runtime, Box::pin(async {}));
            }
            wait_finished_except(&runtime, None).await;
            let registry = runtime.registry.lock().expect("task registry");
            assert_eq!(registry.handles.len(), BATCH);
            assert!(registry.handles.capacity() <= 2 * BATCH);
            assert_eq!(tasks.load(Ordering::Acquire), 0);
        }

        runtime
            .drain()
            .await
            .expect("successful history must drain");
        assert!(
            runtime
                .registry
                .lock()
                .expect("task registry")
                .handles
                .is_empty()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_reaps_with_exhausted_caller_budget() {
        // Run inside a Tokio task so this control has a finite cooperative
        // budget independently of the outer block_on driver's behavior.
        tokio::spawn(async {
            let tasks = Arc::new(AtomicUsize::new(0));
            let runtime = TrackedRuntime::new(Arc::clone(&tasks));
            for _ in 0..32 {
                quinn::Runtime::spawn(&runtime, Box::pin(async {}));
            }
            wait_finished_except(&runtime, None).await;

            for _ in 0..256 {
                if !tokio::task::coop::has_budget_remaining() {
                    break;
                }
                tokio::task::consume_budget().await;
            }
            assert!(!tokio::task::coop::has_budget_remaining());
            {
                let mut registry = runtime.registry.lock().expect("task registry");
                assert_eq!(registry.handles.len(), 32);
                assert!(registry.handles[0].is_finished());
                let mut context = Context::from_waker(Waker::noop());
                // Counterexample for the first fix: a raw poll misses even a
                // known-completed handle solely because the budget is empty.
                assert!(
                    Pin::new(&mut registry.handles[0])
                        .poll(&mut context)
                        .is_pending()
                );
            }

            quinn::Runtime::spawn(&runtime, Box::pin(async {}));
            assert_eq!(
                runtime
                    .registry
                    .lock()
                    .expect("task registry")
                    .handles
                    .len(),
                1
            );
            // Unconstrained polling restores the caller's original budget.
            assert!(!tokio::task::coop::has_budget_remaining());
            runtime.drain().await.expect("all completed tasks drain");
            assert_eq!(tasks.load(Ordering::Acquire), 0);
        })
        .await
        .expect("cooperative-budget control completes");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_reaping_retains_pending_task_authority() {
        let tasks = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicBool::new(false));
        let completed_by_task = Arc::clone(&completed);
        let runtime = TrackedRuntime::new(Arc::clone(&tasks));
        let (release, released) = tokio::sync::oneshot::channel();
        quinn::Runtime::spawn(
            &runtime,
            Box::pin(async move {
                released.await.expect("release pending task");
                completed_by_task.store(true, Ordering::Release);
            }),
        );
        let pending_id = runtime.registry.lock().expect("task registry").handles[0].id();

        for _ in 0..128 {
            quinn::Runtime::spawn(&runtime, Box::pin(async {}));
            wait_finished_except(&runtime, Some(pending_id)).await;
            let registry = runtime.registry.lock().expect("task registry");
            assert_eq!(registry.handles.len(), 2);
            assert!(
                registry
                    .handles
                    .iter()
                    .any(|handle| handle.id() == pending_id)
            );
            assert_eq!(tasks.load(Ordering::Acquire), 1);
        }
        assert!(!completed.load(Ordering::Acquire));
        release.send(()).expect("pending task remains owned");
        runtime
            .drain()
            .await
            .expect("pending task completes normally");
        assert!(completed.load(Ordering::Acquire));
        assert_eq!(tasks.load(Ordering::Acquire), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_reaped_panic_fails_drain_and_cleans_pending_task() {
        let tasks = Arc::new(AtomicUsize::new(0));
        let runtime = TrackedRuntime::new(Arc::clone(&tasks));
        quinn::Runtime::spawn(&runtime, Box::pin(async { panic!("reaped panic fixture") }));
        wait_finished_except(&runtime, None).await;
        quinn::Runtime::spawn(&runtime, Box::pin(std::future::pending()));
        assert_eq!(
            runtime
                .registry
                .lock()
                .expect("task registry")
                .handles
                .len(),
            1
        );

        let error = runtime
            .drain()
            .await
            .expect_err("reaped panic remains a failure");
        assert!(matches!(error, TaskFailure::TaskPanicked));
        assert_eq!(tasks.load(Ordering::Acquire), 0);
        assert!(
            runtime
                .registry
                .lock()
                .expect("task registry")
                .handles
                .is_empty()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_reaped_cancel_fails_drain_and_cleans_pending_task() {
        let tasks = Arc::new(AtomicUsize::new(0));
        let runtime = TrackedRuntime::new(Arc::clone(&tasks));
        quinn::Runtime::spawn(&runtime, Box::pin(std::future::pending()));
        runtime.registry.lock().expect("task registry").handles[0].abort();
        wait_finished_except(&runtime, None).await;
        quinn::Runtime::spawn(&runtime, Box::pin(std::future::pending()));
        assert_eq!(
            runtime
                .registry
                .lock()
                .expect("task registry")
                .handles
                .len(),
            1
        );

        let error = runtime
            .drain()
            .await
            .expect_err("reaped cancellation remains a failure");
        assert!(matches!(error, TaskFailure::TaskCancelled));
        assert_eq!(tasks.load(Ordering::Acquire), 0);
        assert!(
            runtime
                .registry
                .lock()
                .expect("task registry")
                .handles
                .is_empty()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_reaped_failures_keep_bounded_typed_counts() {
        let tasks = Arc::new(AtomicUsize::new(0));
        let runtime = TrackedRuntime::new(Arc::clone(&tasks));
        for _ in 0..16 {
            quinn::Runtime::spawn(
                &runtime,
                Box::pin(async { panic!("counted panic fixture") }),
            );
            quinn::Runtime::spawn(&runtime, Box::pin(std::future::pending()));
            runtime.registry.lock().expect("task registry").handles[1].abort();
            wait_finished_except(&runtime, None).await;
            assert_eq!(
                runtime
                    .registry
                    .lock()
                    .expect("task registry")
                    .handles
                    .len(),
                2
            );
        }
        quinn::Runtime::spawn(&runtime, Box::pin(std::future::pending()));
        assert_eq!(
            runtime
                .registry
                .lock()
                .expect("task registry")
                .handles
                .len(),
            1
        );
        let error = runtime
            .drain()
            .await
            .expect_err("all reaped failures remain counted");
        assert!(matches!(
            error,
            TaskFailure::ReapedTaskFailures {
                panicked: 16,
                cancelled: 16,
                unexpected: 0,
                first_unexpected: None,
            }
        ));
        assert_eq!(tasks.load(Ordering::Acquire), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_reaped_panic_payload_drops_outside_registry_lock() {
        struct Payload {
            runtime: std::sync::Weak<TrackedRuntime>,
            dropped_unlocked: Arc<AtomicBool>,
        }

        impl Drop for Payload {
            fn drop(&mut self) {
                let runtime = self.runtime.upgrade().expect("runtime remains alive");
                let unlocked = runtime.registry.try_lock().is_ok();
                self.dropped_unlocked.store(unlocked, Ordering::Release);
            }
        }

        let tasks = Arc::new(AtomicUsize::new(0));
        let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&tasks)));
        let dropped_unlocked = Arc::new(AtomicBool::new(false));
        let payload = Payload {
            runtime: Arc::downgrade(&runtime),
            dropped_unlocked: Arc::clone(&dropped_unlocked),
        };
        quinn::Runtime::spawn(
            runtime.as_ref(),
            Box::pin(async move {
                std::panic::panic_any(payload);
            }),
        );
        wait_finished_except(&runtime, None).await;
        quinn::Runtime::spawn(runtime.as_ref(), Box::pin(async {}));
        assert!(dropped_unlocked.load(Ordering::Acquire));
        let error = runtime.drain().await.expect_err("panic remains recorded");
        assert!(matches!(error, TaskFailure::TaskPanicked));
        assert_eq!(tasks.load(Ordering::Acquire), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_empty_drain_is_zero() {
        let tasks = Arc::new(AtomicUsize::new(0));
        let runtime = TrackedRuntime::new(Arc::clone(&tasks));

        runtime.drain().await.expect("empty drain must pass");
        assert_eq!(tasks.load(Ordering::Acquire), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_drains_finite_task() {
        let tasks = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicBool::new(false));
        let runtime = TrackedRuntime::new(Arc::clone(&tasks));
        let completed_by_task = Arc::clone(&completed);

        quinn::Runtime::spawn(
            &runtime,
            Box::pin(async move {
                completed_by_task.store(true, Ordering::Release);
            }),
        );
        runtime.drain().await.expect("finite drain must pass");

        assert!(completed.load(Ordering::Acquire));
        assert_eq!(tasks.load(Ordering::Acquire), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_drains_nested_spawn() {
        let tasks = Arc::new(AtomicUsize::new(0));
        let child_completed = Arc::new(AtomicBool::new(false));
        let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&tasks)));
        let nested_runtime = Arc::clone(&runtime);
        let child_completed_by_task = Arc::clone(&child_completed);

        quinn::Runtime::spawn(
            runtime.as_ref(),
            Box::pin(async move {
                quinn::Runtime::spawn(
                    nested_runtime.as_ref(),
                    Box::pin(async move {
                        child_completed_by_task.store(true, Ordering::Release);
                    }),
                );
            }),
        );
        runtime.drain().await.expect("nested drain must pass");

        assert!(child_completed.load(Ordering::Acquire));
        assert_eq!(tasks.load(Ordering::Acquire), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_propagates_task_panic() {
        let tasks = Arc::new(AtomicUsize::new(0));
        let runtime = TrackedRuntime::new(Arc::clone(&tasks));

        quinn::Runtime::spawn(
            &runtime,
            Box::pin(async move {
                panic!("tracked task panic fixture");
            }),
        );
        let error = runtime
            .drain()
            .await
            .expect_err("panicked task must fail the drain");

        assert!(error.to_string().contains("panicked"));
        assert_eq!(tasks.load(Ordering::Acquire), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_propagates_task_cancellation() {
        let tasks = Arc::new(AtomicUsize::new(0));
        let runtime = TrackedRuntime::new(Arc::clone(&tasks));

        quinn::Runtime::spawn(
            &runtime,
            Box::pin(async move {
                std::future::pending::<()>().await;
            }),
        );
        let (registry, poisoned) = runtime.take_registry();
        let handles = registry.handles;
        assert!(!poisoned);
        assert_eq!(handles.len(), 1);
        handles[0].abort();
        runtime.store_handles(handles);

        let error = runtime
            .drain()
            .await
            .expect_err("cancelled task must fail the drain");
        assert!(error.to_string().contains("cancelled"));
        assert_eq!(tasks.load(Ordering::Acquire), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tracked_runtime_preserves_complete_live_zero() {
        let counts = LiveCounts::default();
        let runtime = TrackedRuntime::new(Arc::clone(&counts.tasks));

        quinn::Runtime::spawn(&runtime, Box::pin(async {}));
        runtime.drain().await.expect("terminal drain must pass");

        assert_eq!(counts.snapshot(), Snapshot::ZERO);
    }
}
