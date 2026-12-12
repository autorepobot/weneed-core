// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Own the Quinn endpoint and connection tasks until the UDP socket is released.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::UdpSocket;
use std::pin::Pin;
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
};
use std::time::Instant;

use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, TokioRuntime};
use tokio::task::JoinSet;

#[derive(Debug, Default)]
pub(super) struct Counters {
    pub(super) connections: AtomicUsize,
    pub(super) connected: AtomicUsize,
    pub(super) streams: AtomicUsize,
    pub(super) opened: AtomicUsize,
    pub(super) last_local_port: AtomicUsize,
    pub(super) workers_started: AtomicUsize,
    pub(super) workers_joined: AtomicUsize,
    pub(super) worker_budget_exceeded: AtomicBool,
    started: AtomicUsize,
    joined: AtomicUsize,
    pub(super) task_failures: AtomicUsize,
    pub(super) drain_timeouts: AtomicUsize,
    pub(super) h3_driver_failures: AtomicUsize,
}

/// Cumulative QUIC carrier and session ownership. The same counters cover
/// the endpoint drivers, connection drivers and connection supervisor tasks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuicTransportSnapshot {
    pub connections: usize,
    pub connections_established: usize,
    pub streams: usize,
    pub streams_opened: usize,
    pub last_local_port: usize,
    pub workers_started: usize,
    pub workers_joined: usize,
    pub worker_budget_exceeded: bool,
    pub tasks_started: usize,
    pub tasks_joined: usize,
    pub task_failures: usize,
    pub drain_timeouts: usize,
    /// Unexpected completion of an XHTTP/3 connection driver.
    pub h3_driver_failures: usize,
}

impl QuicTransportSnapshot {
    #[must_use]
    pub const fn clean(self) -> bool {
        self.connections == 0
            && self.streams == 0
            && self.tasks_started == self.tasks_joined
            && self.workers_started == self.workers_joined
            && !self.worker_budget_exceeded
            && self.task_failures == 0
            && self.drain_timeouts == 0
            && self.h3_driver_failures == 0
    }
}

impl Counters {
    pub(super) fn snapshot(&self) -> QuicTransportSnapshot {
        QuicTransportSnapshot {
            connections: self.connections.load(Relaxed),
            connections_established: self.connected.load(Relaxed),
            streams: self.streams.load(Relaxed),
            streams_opened: self.opened.load(Relaxed),
            last_local_port: self.last_local_port.load(Relaxed),
            workers_started: self.workers_started.load(Relaxed),
            workers_joined: self.workers_joined.load(Relaxed),
            worker_budget_exceeded: self.worker_budget_exceeded.load(Relaxed),
            tasks_started: self.started.load(Relaxed),
            tasks_joined: self.joined.load(Relaxed),
            task_failures: self.task_failures.load(Relaxed),
            drain_timeouts: self.drain_timeouts.load(Relaxed),
            h3_driver_failures: self.h3_driver_failures.load(Relaxed),
        }
    }
}

pub(super) struct Tasks {
    joins: Mutex<JoinSet<()>>,
    pub(super) counters: Arc<Counters>,
}

impl Tasks {
    pub(super) fn new(counters: Arc<Counters>) -> Self {
        Self {
            joins: Mutex::new(JoinSet::new()),
            counters,
        }
    }

    fn lock(&self) -> MutexGuard<'_, JoinSet<()>> {
        self.joins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn record_join(&self, result: Result<(), tokio::task::JoinError>, aborted: bool) {
        self.counters.joined.fetch_add(1, Relaxed);
        if result.is_err_and(|error| !aborted || !error.is_cancelled()) {
            self.counters.task_failures.fetch_add(1, Relaxed);
        }
    }

    pub(super) fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) {
        let mut joins = self.lock();
        while let Some(result) = joins.try_join_next() {
            self.record_join(result, false);
        }
        self.counters.started.fetch_add(1, Relaxed);
        joins.spawn(future);
    }

    pub(super) fn reap(&self) {
        let mut joins = self.lock();
        while let Some(result) = joins.try_join_next() {
            self.record_join(result, false);
        }
    }

    async fn join(&self, joins: &mut JoinSet<()>, aborted: bool) {
        while let Some(result) = joins.join_next().await {
            self.record_join(result, aborted);
        }
    }

    /// No caller may start a new task after its owner enters this drain.
    pub(super) async fn drain(&self, deadline: Instant, abort: bool) {
        let mut joins = std::mem::take(&mut *self.lock());
        if !abort {
            if tokio::time::timeout_at(deadline.into(), self.join(&mut joins, false))
                .await
                .is_ok()
            {
                return;
            }
            self.counters.drain_timeouts.fetch_add(1, Relaxed);
        }
        joins.abort_all();
        self.join(&mut joins, true).await;
    }

    pub(super) fn take_supervisors(&self) -> JoinSet<()> {
        std::mem::take(&mut *self.lock())
    }

    pub(super) async fn drain_supervisors(
        &self,
        joins: &mut JoinSet<()>,
        deadline: &mut Option<Instant>,
    ) {
        if joins.is_empty() {
            return;
        }
        if let Some(end) = *deadline {
            if tokio::time::timeout_at(end.into(), self.join(joins, false))
                .await
                .is_ok()
            {
                return;
            }
            self.counters.drain_timeouts.fetch_add(1, Relaxed);
            *deadline = None;
        }
        // Each supervisor owns the remaining endpoint and driver joins.
        self.join(joins, false).await;
    }

    pub(super) async fn close_endpoint(
        &self,
        endpoint: quinn::Endpoint,
        close_code: u32,
        deadline: Instant,
        graceful: bool,
        path_revoked: impl Future<Output = ()>,
    ) {
        endpoint.close(close_code.into(), b"");
        let abort = if graceful {
            tokio::select! {
                biased;
                // Revocation can race with the close handshake. Quinn can no
                // longer send on this socket or drive its endpoint idle signal.
                () = path_revoked => true,
                result = tokio::time::timeout_at(deadline.into(), endpoint.wait_idle()) => {
                    if result.is_err() {
                        self.counters.drain_timeouts.fetch_add(1, Relaxed);
                        true
                    } else {
                        false
                    }
                }
            }
        } else {
            true
        };
        drop(endpoint);
        self.drain(deadline, abort).await;
    }
}

impl fmt::Debug for Tasks {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("QuicTasks").finish_non_exhaustive()
    }
}

impl Runtime for Tasks {
    fn new_timer(&self, instant: Instant) -> Pin<Box<dyn AsyncTimer>> {
        TokioRuntime.new_timer(instant)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        self.spawn(future);
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        TokioRuntime.wrap_udp_socket(socket)
    }
}
