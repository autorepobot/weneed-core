// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Dedicated worker runtime and bounded synchronous close budget for reverse
//! Portal and responder supervisors whose lifetimes can span configuration reloads.

use std::future::Future;
use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::runtime::Runtime;

/// Layered drain timeout trigger applied during runtime worker rotation,
/// configuration hot-reload, or full Core shutdown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DrainTrigger {
    Runtime,
    Reload { reload_drain_secs: u64 },
    Shutdown { shutdown_drain_secs: u64 },
}

/// Computes the effective drain timeout for a pool's `drainTimeoutSecs`.
///
/// `drainTimeoutSecs == 0` represents unbounded runtime lifetime, so reload and
/// shutdown triggers honor `reload_drain_secs` / `shutdown_drain_secs` directly
/// rather than collapsing to `Duration::ZERO`.
#[must_use]
pub const fn effective_drain_timeout(drain_timeout_secs: u64, trigger: DrainTrigger) -> Duration {
    let secs = match trigger {
        DrainTrigger::Runtime => drain_timeout_secs,
        DrainTrigger::Reload { reload_drain_secs } => {
            if drain_timeout_secs == 0 || reload_drain_secs < drain_timeout_secs {
                reload_drain_secs
            } else {
                drain_timeout_secs
            }
        }
        DrainTrigger::Shutdown {
            shutdown_drain_secs,
        } => {
            if drain_timeout_secs == 0 || shutdown_drain_secs < drain_timeout_secs {
                shutdown_drain_secs
            } else {
                drain_timeout_secs
            }
        }
    };
    Duration::from_secs(secs)
}

/// Aggregated task and pool completion report produced when retiring reverse pools.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReverseShutdown {
    pub pools: usize,
    pub started: usize,
    pub finished: usize,
    pub failed: usize,
    pub timed_out: bool,
    pub deferred: bool,
}

impl ReverseShutdown {
    #[must_use]
    pub fn clean(&self) -> bool {
        !self.timed_out && self.failed == 0 && self.started == self.finished
    }

    pub fn record(&mut self, next: Self) {
        self.pools = self.pools.saturating_add(next.pools);
        self.started = self.started.saturating_add(next.started);
        self.finished = self.finished.saturating_add(next.finished);
        self.failed = self.failed.saturating_add(next.failed);
        self.timed_out |= next.timed_out;
        self.deferred |= next.deferred;
    }
}

/// Monotonic close deadline and drain trigger passed to [`ReversePoolHandle::finish_shutdown`](super::ReversePoolHandle::finish_shutdown).
#[derive(Clone, Copy, Debug)]
pub struct CloseBudget {
    pub start: Instant,
    pub limit: Duration,
    pub trigger: DrainTrigger,
}

impl CloseBudget {
    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.limit.saturating_sub(self.start.elapsed())
    }
}

#[derive(Default)]
struct Tracker {
    state: Mutex<ReverseShutdown>,
    idle: Condvar,
}

impl Tracker {
    fn reserve(self: &Arc<Self>) -> TrackedTask {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.started = state.started.saturating_add(1);
        TrackedTask {
            tracker: Arc::clone(self),
            complete: false,
        }
    }

    fn wait(&self, timeout: Duration) -> ReverseShutdown {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (state, _) = self
            .idle
            .wait_timeout_while(state, timeout, |s| s.started != s.finished)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ReverseShutdown {
            pools: 1,
            timed_out: state.started != state.finished,
            ..*state
        }
    }
}

struct TrackedTask {
    tracker: Arc<Tracker>,
    complete: bool,
}

impl Drop for TrackedTask {
    fn drop(&mut self) {
        let mut state = self
            .tracker
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.finished = state.finished.saturating_add(1);
        if !self.complete {
            state.failed = state.failed.saturating_add(1);
        }
        if state.finished == state.started {
            self.tracker.idle.notify_all();
        }
    }
}

struct Executor {
    runtime: Runtime,
    parents: Arc<Tracker>,
}

impl Executor {
    fn spawn(&self, tasks: &Arc<Tracker>, future: impl Future<Output = ()> + Send + 'static) {
        let guard = tasks.reserve();
        self.runtime.spawn(async move {
            let mut task = guard;
            Box::pin(future).await;
            task.complete = true;
        });
    }

    fn stop(self, timeout: Duration) -> ReverseShutdown {
        let started = Instant::now();
        let mut report = self.parents.wait(timeout);
        report.pools = 0;
        if tokio::runtime::Handle::try_current().is_ok() {
            self.runtime.shutdown_background();
        } else {
            self.runtime
                .shutdown_timeout(timeout.saturating_sub(started.elapsed()));
        }
        report
    }
}

/// Dedicated multi-thread Tokio executor isolating reverse carrier tasks across
/// generation reloads while tracking completion and panics synchronously on shutdown.
pub struct ReverseIoRuntime {
    runtime: Mutex<Option<Arc<Executor>>>,
    tasks: Arc<Tracker>,
}

impl ReverseIoRuntime {
    /// Builds a dedicated executor for reverse worker loops.
    ///
    /// # Errors
    /// Returns an [`io::Error`] when the worker threads cannot be started.
    pub fn new(label: &str) -> io::Result<Arc<Self>> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name(label)
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()?;
        Ok(Arc::new(Self {
            runtime: Mutex::new(Some(Arc::new(Executor {
                runtime,
                parents: Arc::default(),
            }))),
            tasks: Arc::default(),
        }))
    }

    /// Creates a sibling task-tracking handle sharing the same underlying Tokio reactor.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::Interrupted`] if the underlying executor is already shutting down.
    pub fn sibling(&self) -> io::Result<Arc<Self>> {
        let runtime = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or(io::ErrorKind::Interrupted)?;
        Ok(Arc::new(Self {
            runtime: Mutex::new(Some(runtime)),
            tasks: Arc::default(),
        }))
    }

    #[must_use]
    pub fn is_open(&self) -> bool {
        self.runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    #[must_use]
    pub fn handle(&self) -> Option<tokio::runtime::Handle> {
        self.runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|executor| executor.runtime.handle().clone())
    }

    pub fn spawn_tracked(&self, future: impl Future<Output = ()> + Send + 'static) {
        let owner = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(runtime) = owner.as_ref() else {
            return;
        };
        runtime.spawn(&self.tasks, future);
    }

    #[cfg(any(feature = "transport-grpc", feature = "transport-legacy-http"))]
    pub(crate) fn retain_parent(
        &self,
        driver: impl Future<Output = ()> + Send + 'static,
    ) -> io::Result<()> {
        let owner = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let executor = owner.as_ref().ok_or(io::ErrorKind::Interrupted)?;
        executor.spawn(&executor.parents, driver);
        Ok(())
    }

    #[cfg(all(test, feature = "experimental-vless-raw-async"))]
    pub(crate) fn wait_idle_sync(&self, timeout: Duration) -> bool {
        self.tasks.wait(timeout).clean()
    }

    pub fn shutdown(&self, budget: CloseBudget) -> ReverseShutdown {
        let runtime = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let mut report = self.tasks.wait(budget.remaining());
        if let Some(executor) = runtime.and_then(Arc::into_inner) {
            report.record(executor.stop(budget.remaining()));
        }
        report
    }
}

impl Drop for ReverseIoRuntime {
    fn drop(&mut self) {
        let slot = self
            .runtime
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(executor) = slot.take().and_then(Arc::into_inner) {
            let report = executor.stop(Duration::from_secs(2));
            if !report.clean() {
                weneed_platform_net::log_runtime::emit_global_runtime_warn(
                    "reverse",
                    "abandoned reverse executor did not retire all carriers",
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn closing(limit: Duration) -> CloseBudget {
        CloseBudget {
            start: Instant::now(),
            limit,
            trigger: DrainTrigger::Shutdown {
                shutdown_drain_secs: 0,
            },
        }
    }

    #[test]
    fn late_submission_cannot_deadlock_or_reopen_a_closing_owner() {
        let owner = ReverseIoRuntime::new("reverse-owner-test").expect("runtime");
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let worker = Arc::clone(&owner);
        let limit = Duration::from_secs(30);
        owner.spawn_tracked(async move {
            tx.send(()).expect("publish worker readiness");
            let deadline = Instant::now() + limit;
            while worker.runtime.lock().expect("runtime slot").is_some() {
                assert!(Instant::now() < deadline, "owner did not close admission");
                tokio::task::yield_now().await;
            }
            worker.spawn_tracked(async { panic!("a retired executor accepted work") });
        });
        rx.recv_timeout(limit).expect("worker ready");
        let report = owner.shutdown(closing(limit));
        assert!(report.clean(), "{report:?}");
        assert_eq!((report.started, report.finished), (1, 1));
    }

    #[test]
    fn task_panic_is_reported_and_unfinished_work_never_counts_as_clean() {
        let runtime = ReverseIoRuntime::new("reverse-owner-panic").expect("runtime");
        runtime.spawn_tracked(async { panic!("controlled worker failure") });
        let report = runtime.shutdown(closing(Duration::from_secs(30)));
        assert!(!report.clean() && !report.timed_out, "{report:?}");
        assert_eq!((report.started, report.finished, report.failed), (1, 1, 1));
        let runtime = ReverseIoRuntime::new("reverse-owner-timeout").expect("runtime");
        runtime.spawn_tracked(std::future::pending::<()>());
        let report = runtime.shutdown(closing(Duration::ZERO));
        assert!(!report.clean() && report.timed_out, "{report:?}");
        assert_eq!((report.started, report.finished), (1, 0));
    }
}
