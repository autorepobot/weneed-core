// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Lifetime of native XHTTP TCP drivers and finite response readers.

use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;

use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};

/// Lifetime counts for the TCP tasks actually launched by this native XHTTP owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XhttpTcpTaskSnapshot {
    pub started: usize,
    pub joined: usize,
    pub failed: bool,
    /// HTTP/2 driver or graceful peer-close failures, independent of task join errors.
    pub h2_driver_failures: usize,
}

impl XhttpTcpTaskSnapshot {
    /// Join status only. Peer stream failures are reported separately.
    #[must_use]
    pub const fn clean(self) -> bool {
        self.started == self.joined && !self.failed
    }
}

struct TcpTaskDrain {
    tasks: JoinSet<()>,
    deadline: Option<tokio::time::Instant>,
}

pub struct XhttpTcpTasks {
    stop: CancellationToken,
    h2_idle_drain: tokio::sync::watch::Sender<bool>,
    tasks: Mutex<Option<JoinSet<()>>>,
    shutdown: tokio::sync::Mutex<Option<TcpTaskDrain>>,
    started: AtomicUsize,
    joined: AtomicUsize,
    failed: AtomicBool,
    h2_driver_failures: std::sync::Arc<AtomicUsize>,
}

impl Default for XhttpTcpTasks {
    fn default() -> Self {
        Self::new()
    }
}

impl XhttpTcpTasks {
    #[must_use]
    pub fn new() -> Self {
        Self {
            stop: CancellationToken::new(),
            h2_idle_drain: tokio::sync::watch::Sender::new(false),
            tasks: Mutex::new(Some(JoinSet::new())),
            shutdown: tokio::sync::Mutex::new(None),
            started: AtomicUsize::new(0),
            joined: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            h2_driver_failures: std::sync::Arc::default(),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> XhttpTcpTaskSnapshot {
        let joined = self.joined.load(Ordering::Acquire);
        XhttpTcpTaskSnapshot {
            started: self.started.load(Ordering::Acquire),
            joined,
            failed: self.failed.load(Ordering::Acquire),
            h2_driver_failures: self.h2_driver_failures.load(Ordering::Acquire),
        }
    }

    fn record_join(&self, result: &Result<(), tokio::task::JoinError>) {
        if result.is_err() {
            self.failed.store(true, Ordering::Release);
        }
        self.joined.fetch_add(1, Ordering::Release);
    }

    pub const fn stop(&self) -> &CancellationToken {
        &self.stop
    }

    /// Request idle HTTP/2 retirement while the paths still admit final writes.
    /// This never cancels an active request or a retained packet writer.
    #[doc(hidden)]
    pub fn begin_idle_drain(&self) {
        self.h2_idle_drain.send_replace(true);
    }

    /// Each driver holds its own subscription through the final peer close.
    #[doc(hidden)]
    #[must_use]
    pub fn idle_drain_pending(&self) -> bool {
        self.h2_idle_drain.receiver_count() != 0
    }

    pub(crate) fn watch_idle_drain(&self) -> tokio::sync::watch::Receiver<bool> {
        self.h2_idle_drain.subscribe()
    }

    #[cfg(test)]
    pub(crate) async fn h2_drained_for_test(&self) {
        self.h2_idle_drain.closed().await;
    }

    /// Spawns a background task owned by this XHTTP TCP task set.
    ///
    /// # Errors
    ///
    /// Returns a cancelled failure if the task set has already shut down.
    pub fn launch(
        &self,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), VlessRawFailure> {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tasks = tasks.as_mut().ok_or_else(|| {
            VlessRawFailure::new(VlessRawPhase::Connect, VlessRawFailureKind::Cancelled)
        })?;
        while let Some(result) = tasks.try_join_next() {
            self.record_join(&result);
        }
        tasks.spawn(task);
        self.started.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub(crate) fn launch_h2_driver(
        &self,
        task: impl Future<Output = std::io::Result<()>> + Send + 'static,
    ) -> Result<(), VlessRawFailure> {
        let failures = std::sync::Arc::clone(&self.h2_driver_failures);
        self.launch(async move {
            if task.await.is_err() {
                failures.fetch_add(1, Ordering::Release);
            }
        })
    }

    pub async fn shutdown(&self, budget: Duration) -> bool {
        let mut state = self.shutdown.lock().await;
        let drain = state.get_or_insert_with(|| {
            let tasks = self
                .tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .unwrap_or_else(|| {
                    self.failed.store(true, Ordering::Release);
                    JoinSet::new()
                });
            self.stop.cancel();
            TcpTaskDrain {
                tasks,
                deadline: Some(tokio::time::Instant::now() + budget),
            }
        });
        if let Some(deadline) = drain.deadline {
            let joined = tokio::time::timeout_at(deadline, async {
                while let Some(result) = drain.tasks.join_next().await {
                    self.record_join(&result);
                }
            })
            .await;
            drain.deadline = None;
            if joined.is_err() {
                self.failed.store(true, Ordering::Release);
                drain.tasks.abort_all();
            }
        }
        while let Some(result) = drain.tasks.join_next().await {
            self.record_join(&result);
        }
        !self.failed.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    #[tokio::test]
    async fn a_repeated_tcp_shutdown_waits_for_the_original_tasks_after_a_waiter_drops() {
        let tasks = XhttpTcpTasks::new();
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        tasks
            .launch(async move {
                wait.await.unwrap();
            })
            .unwrap();
        let mut first = Box::pin(tasks.shutdown(Duration::from_secs(3)));
        poll_fn(|cx| {
            assert!(first.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(tasks.launch(async {}).is_err());
        let mut second = Box::pin(tasks.shutdown(Duration::from_secs(8)));
        poll_fn(|cx| {
            assert!(
                second.as_mut().poll(cx).is_pending(),
                "stop returned with a live TCP task"
            );
            Poll::Ready(())
        })
        .await;
        drop(first);
        release.send(()).unwrap();
        assert!(second.await);
        assert_eq!(
            tasks.snapshot(),
            XhttpTcpTaskSnapshot {
                started: 1,
                joined: 1,
                failed: false,
                h2_driver_failures: 0,
            }
        );
    }

    #[tokio::test]
    async fn expired_tcp_drain_joins_aborted_tasks_and_preserves_failure() {
        let tasks = XhttpTcpTasks::new();
        tasks.launch(std::future::pending()).unwrap();
        assert!(!tasks.shutdown(Duration::from_millis(10)).await);
        let result = tasks.snapshot();
        assert_eq!(
            result,
            XhttpTcpTaskSnapshot {
                started: 1,
                joined: 1,
                failed: true,
                h2_driver_failures: 0,
            }
        );
        assert!(!tasks.shutdown(Duration::from_secs(3)).await);
        assert_eq!(tasks.snapshot(), result);
    }
}
