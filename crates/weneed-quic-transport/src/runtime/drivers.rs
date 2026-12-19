// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Own the Quinn endpoint and connection tasks until the UDP socket is released.

use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{
        AtomicBool, AtomicUsize,
        Ordering::{Acquire, Relaxed, Release},
    },
};
use std::task::{Context, Poll};
use std::time::Instant;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller};
use tokio::task::JoinSet;

#[derive(Debug, Default)]
pub struct Counters {
    // Shared by the registry and every endpoint it creates. A health probe
    // may be the first user, but its runtime can disappear before shutdown.
    owner: std::sync::OnceLock<tokio::sync::watch::Receiver<Option<tokio::runtime::Handle>>>,
    pub(super) connections: AtomicUsize,
    pub(super) retiring: AtomicUsize,
    pub(super) peak_retiring: AtomicUsize,
    pub(super) retirement_waits: AtomicUsize,
    pub(super) connected: AtomicUsize,
    pub(super) streams: AtomicUsize,
    pub(super) opened: AtomicUsize,
    #[cfg(feature = "test-support")]
    pub(super) h3_get_attempts: AtomicUsize,
    pub(super) last_local_port: AtomicUsize,
    pub(super) sockets_opened: AtomicUsize,
    pub(super) sockets_closed: AtomicUsize,
    pub(super) workers_started: AtomicUsize,
    pub(super) workers_joined: AtomicUsize,
    pub(super) worker_budget_exceeded: AtomicBool,
    started: AtomicUsize,
    joined: AtomicUsize,
    pub(super) task_failures: AtomicUsize,
    pub(super) endpoint_idle_timeouts: AtomicUsize,
    pub(super) driver_drain_timeouts: AtomicUsize,
    pub(super) supervisor_drain_timeouts: AtomicUsize,
    pub(super) path_revocations: AtomicUsize,
    pub(super) forced_drains: AtomicUsize,
    pub(super) pool_grace_expirations: AtomicUsize,
    pub(super) h3_driver_failures: AtomicUsize,
}

pub struct ConnectionGuard(Arc<Counters>);

impl ConnectionGuard {
    pub fn new(counters: Arc<Counters>) -> Self {
        counters.connections.fetch_add(1, Relaxed);
        Self(counters)
    }

    #[must_use]
    pub fn retire(self) -> RetiringConnection {
        let count = self.0.retiring.fetch_add(1, Relaxed) + 1;
        self.0.peak_retiring.fetch_max(count, Relaxed);
        RetiringConnection { owner: self }
    }
}

pub struct RetiringConnection {
    owner: ConnectionGuard,
}

impl Drop for RetiringConnection {
    fn drop(&mut self) {
        self.owner.0.retiring.fetch_sub(1, Relaxed);
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Relaxed);
    }
}

use crate::QuicTransportSnapshot;

/// Counts a single successfully opened business stream until the last owner drops it.
#[derive(Debug)]
pub struct StreamGuard(Arc<Counters>);

impl StreamGuard {
    #[must_use]
    pub fn new(counters: Arc<Counters>) -> Self {
        counters.streams.fetch_add(1, Relaxed);
        counters.opened.fetch_add(1, Relaxed);
        Self(counters)
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.streams.fetch_sub(1, Relaxed);
    }
}

impl Counters {
    pub fn connection_established(&self) -> usize {
        self.connected.fetch_add(1, Relaxed).wrapping_add(1)
    }

    pub fn record_local_port(&self, port: u16) {
        self.last_local_port.store(usize::from(port), Relaxed);
    }

    pub fn record_retirement_wait(&self) {
        self.retirement_waits.fetch_add(1, Relaxed);
    }

    pub fn record_worker_start(&self) {
        self.workers_started.fetch_add(1, Relaxed);
    }

    pub fn record_worker_join(&self) {
        self.workers_joined.fetch_add(1, Relaxed);
    }

    pub fn record_worker_expiry(&self) {
        self.worker_budget_exceeded.store(true, Relaxed);
    }

    pub fn record_task_failure(&self) {
        self.task_failures.fetch_add(1, Relaxed);
    }

    pub fn record_h3_driver_failure(&self) {
        self.h3_driver_failures.fetch_add(1, Relaxed);
    }

    #[cfg(feature = "test-support")]
    pub fn observe_h3_get(&self) {
        self.h3_get_attempts.fetch_add(1, Relaxed);
    }

    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn h3_get_attempts(&self) -> usize {
        self.h3_get_attempts.load(Relaxed)
    }

    #[must_use]
    pub fn snapshot(&self) -> QuicTransportSnapshot {
        let idle = self.endpoint_idle_timeouts.load(Relaxed);
        let drivers = self.driver_drain_timeouts.load(Relaxed);
        let supervisors = self.supervisor_drain_timeouts.load(Relaxed);
        let sockets_closed = self.sockets_closed.load(Acquire);
        let sockets_opened = self.sockets_opened.load(Acquire);
        QuicTransportSnapshot {
            connections: self.connections.load(Relaxed),
            retiring_connections: self.retiring.load(Relaxed),
            peak_retiring_per_pool: self.peak_retiring.load(Relaxed),
            retirement_waits: self.retirement_waits.load(Relaxed),
            connections_established: self.connected.load(Relaxed),
            streams: self.streams.load(Relaxed),
            streams_opened: self.opened.load(Relaxed),
            last_local_port: self.last_local_port.load(Relaxed),
            sockets_opened,
            sockets_closed,
            workers_started: self.workers_started.load(Relaxed),
            workers_joined: self.workers_joined.load(Relaxed),
            worker_budget_exceeded: self.worker_budget_exceeded.load(Relaxed),
            tasks_started: self.started.load(Relaxed),
            tasks_joined: self.joined.load(Relaxed),
            task_failures: self.task_failures.load(Relaxed),
            drain_timeouts: idle.saturating_add(drivers).saturating_add(supervisors),
            endpoint_idle_timeouts: idle,
            driver_drain_timeouts: drivers,
            supervisor_drain_timeouts: supervisors,
            path_revocations: self.path_revocations.load(Relaxed),
            forced_drains: self.forced_drains.load(Relaxed),
            pool_grace_expirations: self.pool_grace_expirations.load(Relaxed),
            h3_driver_failures: self.h3_driver_failures.load(Relaxed),
        }
    }
}

/// Drop guard that records when an owned OS UDP socket is closed.
///
/// Must be declared *after* the socket field in any owning struct so Rust drops
/// (and closes) the OS socket before `sockets_closed` is incremented.
#[derive(Debug)]
pub struct SocketCloseGuard {
    counters: Arc<Counters>,
}

impl SocketCloseGuard {
    fn new(counters: Arc<Counters>) -> Self {
        counters.sockets_opened.fetch_add(1, Release);
        Self { counters }
    }
}

impl Drop for SocketCloseGuard {
    fn drop(&mut self) {
        self.counters.sockets_closed.fetch_add(1, Release);
    }
}

/// Lightweight handle for tracking QUIC UDP socket lifetimes without retaining `Tasks`.
#[derive(Clone, Debug)]
pub struct SocketTracker {
    counters: Arc<Counters>,
}

impl SocketTracker {
    #[must_use]
    pub fn guard(&self) -> SocketCloseGuard {
        SocketCloseGuard::new(Arc::clone(&self.counters))
    }

    #[must_use]
    pub fn track_udp_socket(&self, inner: Arc<dyn AsyncUdpSocket>) -> Arc<dyn AsyncUdpSocket> {
        Arc::new(TrackedAsyncUdpSocket {
            inner,
            _guard: self.guard(),
        })
    }
}

#[derive(Debug)]
struct TrackedAsyncUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    // Declared after `inner` so the OS UDP socket drops before `_guard`
    // increments `sockets_closed`.
    _guard: SocketCloseGuard,
}

#[derive(Debug)]
struct TrackedUdpPoller {
    inner: Pin<Box<dyn UdpPoller>>,
    // Declared after `inner` so the inner poller releases any clone of the OS
    // UDP socket before `_socket` drops.
    _socket: Arc<TrackedAsyncUdpSocket>,
}

impl UdpPoller for TrackedUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner.as_mut().poll_writable(cx)
    }
}

impl AsyncUdpSocket for TrackedAsyncUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = Arc::clone(&self.inner).create_io_poller();
        Box::pin(TrackedUdpPoller {
            inner,
            _socket: self,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

pub struct Tasks {
    joins: Mutex<JoinSet<()>>,
    closed: AtomicBool,
    counters: Arc<Counters>,
}

impl Tasks {
    pub fn bind_owner(&self, owner: tokio::sync::watch::Receiver<Option<tokio::runtime::Handle>>) {
        // A generation binds once. Later subscriptions cannot replace the owner.
        self.counters.owner.get_or_init(|| owner);
    }

    pub async fn owner(&self) -> Option<tokio::runtime::Handle> {
        let Some(owner) = self.counters.owner.get() else {
            return tokio::runtime::Handle::try_current().ok();
        };
        let mut owner = owner.clone();
        owner.wait_for(Option::is_some).await.ok()?.clone()
    }

    #[must_use]
    pub fn counters(&self) -> &Arc<Counters> {
        &self.counters
    }

    #[must_use]
    pub fn new(counters: Arc<Counters>) -> Self {
        Self {
            joins: Mutex::new(JoinSet::new()),
            closed: AtomicBool::new(false),
            counters,
        }
    }

    #[must_use]
    pub fn socket_tracker(&self) -> SocketTracker {
        SocketTracker {
            counters: Arc::clone(&self.counters),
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

    pub fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) {
        let mut joins = self.lock();
        if self.closed.load(Relaxed) {
            return;
        }
        while let Some(result) = joins.try_join_next() {
            self.record_join(result, false);
        }
        if let Some(owner) = self.counters.owner.get() {
            let Some(handle) = owner.borrow().clone() else {
                self.counters.task_failures.fetch_add(1, Relaxed);
                return;
            };
            joins.spawn_on(future, &handle);
        } else {
            joins.spawn(future);
        }
        self.counters.started.fetch_add(1, Relaxed);
    }

    pub fn reap(&self) {
        let mut joins = self.lock();
        while let Some(result) = joins.try_join_next() {
            self.record_join(result, false);
        }
    }

    pub fn abort_pending(&self) {
        let mut joins = self.lock();
        self.closed.store(true, Relaxed);
        joins.abort_all();
    }

    pub(crate) async fn stop_auxiliary(&self) {
        // Close admission under the spawn lock before cancelling parents
        // and nested readers. A normal auxiliary stop is not a forced drain.
        let mut joins = self.take_supervisors();
        joins.abort_all();
        self.join(&mut joins, true).await;
    }

    async fn join(&self, joins: &mut JoinSet<()>, aborted: bool) {
        while let Some(result) = joins.join_next().await {
            self.record_join(result, aborted);
        }
    }

    /// No caller may start a new task after its owner enters this drain.
    pub async fn drain(&self, deadline: Instant, abort: bool) {
        self.drain_until(tokio::time::sleep_until(deadline.into()), abort)
            .await;
    }

    pub(super) async fn drain_until(&self, expired: impl Future<Output = ()>, abort: bool) {
        let mut joins = self.take_supervisors();
        if !abort {
            tokio::select! {
                biased;
                () = self.join(&mut joins, false) => return,
                () = expired => {}
            }
            self.counters.driver_drain_timeouts.fetch_add(1, Relaxed);
        }
        if !joins.is_empty() {
            self.counters.forced_drains.fetch_add(1, Relaxed);
        }
        joins.abort_all();
        self.join(&mut joins, true).await;
    }

    pub fn take_supervisors(&self) -> JoinSet<()> {
        let mut tasks = self.lock();
        self.closed.store(true, Relaxed);
        std::mem::take(&mut *tasks)
    }

    pub async fn drain_supervisors(&self, joins: &mut JoinSet<()>, deadline: &mut Option<Instant>) {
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
            self.counters
                .supervisor_drain_timeouts
                .fetch_add(1, Relaxed);
            *deadline = None;
        }
        // Each supervisor owns the remaining endpoint and driver joins.
        self.join(joins, false).await;
    }

    pub async fn close_endpoint(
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
                        self.counters.endpoint_idle_timeouts.fetch_add(1, Relaxed);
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

/// Own the socket driver even when the outer listener task is cancelled.
pub struct ListenerDrivers(Arc<Tasks>);

impl Default for ListenerDrivers {
    fn default() -> Self {
        Self::new()
    }
}

impl ListenerDrivers {
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(Tasks::new(Arc::new(Counters::default()))))
    }

    #[must_use]
    pub fn runtime(&self) -> Arc<dyn Runtime> {
        self.0.clone()
    }

    /// Close the endpoint and account for all socket drivers.
    ///
    /// # Errors
    /// Reports deadline exhaustion or a failed driver join.
    pub async fn finish(self, endpoint: quinn::Endpoint, deadline: Instant) -> io::Result<()> {
        let reserve = deadline.saturating_duration_since(Instant::now()) / 4;
        let idle_end = deadline.checked_sub(reserve).unwrap_or(deadline);
        let expired = tokio::time::timeout_at(idle_end.into(), endpoint.wait_idle())
            .await
            .is_err();
        drop(endpoint);
        self.0.drain(deadline, expired).await;
        if expired {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "QUIC endpoint idle timeout",
            ));
        }
        if !self.0.counters.snapshot().clean() {
            return Err(io::Error::other("QUIC driver cleanup failed"));
        }
        Ok(())
    }
}

impl Drop for ListenerDrivers {
    fn drop(&mut self) {
        self.0.abort_pending();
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
        let wrapped = TokioRuntime.wrap_udp_socket(socket)?;
        Ok(self.socket_tracker().track_udp_socket(wrapped))
    }
}
