// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-Core ownership of dialed UDP drivers across SOCKS and packet ingress.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use tokio::task::{JoinError, JoinSet};
use weneed_reality_server_flight::CancellationToken;

use super::session::{DriverEnd, MkcpDriverFailure};

/// Driver outcomes are counted when actual task handles are joined.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MkcpClientSnapshot {
    pub started: usize,
    pub joined: usize,
    pub peer_terminated: usize,
    /// The local Terminate retry budget ended without a peer Terminate.
    pub local_close_unconfirmed: usize,
    pub cancelled: usize,
    pub path_revoked: usize,
    pub failed: usize,
    pub aborted: usize,
    pub panicked: usize,
    pub first_failure: Option<MkcpDriverFailure>,
    pub shutdown_timed_out: bool,
}

impl MkcpClientSnapshot {
    #[must_use]
    pub const fn outstanding(self) -> usize {
        self.started - self.joined
    }

    #[must_use]
    pub const fn clean(self) -> bool {
        self.outstanding() == 0
            && self.aborted == 0
            && self.panicked == 0
            && !self.shutdown_timed_out
    }

    fn record_join(&mut self, result: Result<DriverEnd, JoinError>) {
        self.joined += 1;
        match result {
            Ok(DriverEnd::PeerTerminated) => self.peer_terminated += 1,
            Ok(DriverEnd::LocalUnconfirmed) => self.local_close_unconfirmed += 1,
            Ok(DriverEnd::Cancelled) => self.cancelled += 1,
            Ok(DriverEnd::PathRevoked) => self.path_revoked += 1,
            Ok(DriverEnd::Failed(failure)) => {
                self.failed += 1;
                self.first_failure.get_or_insert(failure);
            }
            Err(error) if error.is_cancelled() => self.aborted += 1,
            Err(_) => self.panicked += 1,
        }
    }
}

struct State {
    // None fences new admission while the sole owner awaits the moved JoinSet.
    tasks: Option<JoinSet<DriverEnd>>,
    snapshot: MkcpClientSnapshot,
}

impl State {
    fn reap_ready(&mut self) {
        if let Some(tasks) = &mut self.tasks {
            while let Some(result) = tasks.try_join_next() {
                self.snapshot.record_join(result);
            }
        }
    }
}

struct Inner {
    state: Mutex<State>,
    stop: CancellationToken,
    capacity: usize,
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Clone)]
pub struct ClientDrivers(Arc<Inner>);

#[derive(Clone)]
pub struct ClientDriverHandle(Weak<Inner>);

/// A retained monitor can inspect joined outcomes after the Core has stopped.
#[derive(Clone)]
pub struct ClientDriverMonitor(Arc<Inner>);

impl ClientDrivers {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self(Arc::new(Inner {
            state: Mutex::new(State {
                tasks: Some(JoinSet::new()),
                snapshot: MkcpClientSnapshot::default(),
            }),
            stop: CancellationToken::new(),
            capacity,
        }))
    }

    #[must_use]
    pub fn handle(&self) -> ClientDriverHandle {
        ClientDriverHandle(Arc::downgrade(&self.0))
    }

    #[must_use]
    pub fn monitor(&self) -> ClientDriverMonitor {
        ClientDriverMonitor(Arc::clone(&self.0))
    }

    pub async fn shutdown(&self, budget: Duration) {
        let tasks = self.0.state().tasks.take();
        self.0.stop.cancel();
        if let Some(mut tasks) = tasks {
            let drain = async {
                while let Some(result) = tasks.join_next().await {
                    self.0.state().snapshot.record_join(result);
                }
            };
            if tokio::time::timeout(budget, drain).await.is_err() {
                self.0.state().snapshot.shutdown_timed_out = true;
                tasks.abort_all();
                while let Some(result) = tasks.join_next().await {
                    self.0.state().snapshot.record_join(result);
                }
            }
        }
    }
}

impl Drop for ClientDrivers {
    fn drop(&mut self) {
        let tasks = self.0.state().tasks.take();
        self.0.stop.cancel();
        // RAII rollback for an owner that unwinds before the ordered join.
        // Dropping the set aborts any outstanding tasks even with a retained monitor.
        drop(tasks);
    }
}

impl ClientDriverHandle {
    /// Checks that this client registry is open and has capacity for a new driver,
    /// returning the registry's shutdown token so an in-flight handshake can observe
    /// shutdown before spawning the established driver.
    ///
    /// # Errors
    /// Returns an error if the driver registry has shut down or reached its active task capacity.
    pub fn check_admissible(&self) -> io::Result<CancellationToken> {
        let inner = self.0.upgrade().ok_or(io::ErrorKind::Interrupted)?;
        let mut state = inner.state();
        state.reap_ready();
        let tasks = state.tasks.as_ref().ok_or(io::ErrorKind::Interrupted)?;
        if tasks.len() >= inner.capacity {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "mKCP driver capacity exhausted",
            ));
        }
        Ok(inner.stop.clone())
    }

    /// Spawns a bounded mKCP driver task owned by this client registry.
    ///
    /// # Errors
    /// Returns an error if the driver registry has shut down or reached its active task capacity.
    pub fn spawn(
        &self,
        driver: impl Future<Output = DriverEnd> + Send + 'static,
    ) -> io::Result<()> {
        let inner = self.0.upgrade().ok_or(io::ErrorKind::Interrupted)?;
        let mut state = inner.state();
        state.reap_ready();
        let tasks = state.tasks.as_mut().ok_or(io::ErrorKind::Interrupted)?;
        if tasks.len() >= inner.capacity {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "mKCP driver capacity exhausted",
            ));
        }
        let stop = inner.stop.clone();
        tasks.spawn(async move {
            tokio::select! {
                biased;
                () = stop.cancelled() => DriverEnd::Cancelled,
                end = driver => {
                    if stop.is_cancelled()
                        && matches!(end, DriverEnd::Failed(_) | DriverEnd::PathRevoked)
                    {
                        DriverEnd::Cancelled
                    } else {
                        end
                    }
                }
            }
        });
        state.snapshot.started += 1;
        Ok(())
    }
}

impl ClientDriverMonitor {
    #[must_use]
    pub fn snapshot(&self) -> MkcpClientSnapshot {
        let mut state = self.0.state();
        state.reap_ready();
        state.snapshot
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use tokio::sync::oneshot;

    use super::*;

    #[tokio::test]
    async fn shutdown_classifies_racing_teardown_failure_as_cancelled() {
        let drivers = ClientDrivers::new(4);
        let handle = drivers.handle();
        let monitor = drivers.monitor();
        let (release_tx, release_rx) = oneshot::channel::<()>();

        handle
            .spawn(async move {
                let _ = release_rx.await;
                DriverEnd::Failed(MkcpDriverFailure {
                    kind: io::ErrorKind::ConnectionAborted,
                    raw_os_error: None,
                })
            })
            .expect("spawn driver");

        let _ = release_tx.send(());
        drivers.shutdown(Duration::from_secs(1)).await;

        let snap = monitor.snapshot();
        assert!(snap.clean(), "expected clean shutdown snapshot: {snap:?}");
        assert_eq!(snap.started, 1);
        assert_eq!(snap.joined, 1);
        assert_eq!(snap.cancelled, 1);
        assert_eq!(snap.failed, 0);
        assert_eq!(snap.first_failure, None);
    }

    #[tokio::test]
    async fn live_driver_failure_before_shutdown_is_preserved() {
        let drivers = ClientDrivers::new(4);
        let handle = drivers.handle();
        let monitor = drivers.monitor();
        let (done_tx, done_rx) = oneshot::channel::<()>();

        handle
            .spawn(async move {
                let _ = done_tx.send(());
                DriverEnd::Failed(MkcpDriverFailure {
                    kind: io::ErrorKind::ConnectionAborted,
                    raw_os_error: None,
                })
            })
            .expect("spawn driver");

        done_rx.await.expect("driver reached failure");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            if monitor.snapshot().joined == 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "driver failure was not reaped before shutdown"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drivers.shutdown(Duration::from_secs(1)).await;

        let snap = monitor.snapshot();
        assert!(snap.clean(), "expected clean shutdown snapshot: {snap:?}");
        assert_eq!(snap.failed, 1);
        assert_eq!(snap.cancelled, 0);
        assert_eq!(
            snap.first_failure,
            Some(MkcpDriverFailure {
                kind: io::ErrorKind::ConnectionAborted,
                raw_os_error: None,
            })
        );
    }
}
