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
pub(super) struct Counters {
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
    #[cfg(all(feature = "transport-xhttp-h3", feature = "test-support"))]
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

/// Cumulative QUIC carrier and session ownership. The same counters cover
/// the endpoint drivers, connection drivers and connection supervisor tasks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuicTransportSnapshot {
    /// Owned parents, including handshakes and retiring connections.
    pub connections: usize,
    /// Parents closed to new traffic whose transport cleanup is still pending.
    pub retiring_connections: usize,
    /// Highest simultaneous retirement count in any single registry or pool.
    pub peak_retiring_per_pool: usize,
    /// Waits for a retiring parent's transport slot or window release.
    pub retirement_waits: usize,
    pub connections_established: usize,
    pub streams: usize,
    pub streams_opened: usize,
    pub last_local_port: usize,
    pub sockets_opened: usize,
    pub sockets_closed: usize,
    pub workers_started: usize,
    pub workers_joined: usize,
    pub worker_budget_exceeded: bool,
    pub tasks_started: usize,
    pub tasks_joined: usize,
    pub task_failures: usize,
    /// Total phase timeouts, not a count of distinct connections.
    pub drain_timeouts: usize,
    pub endpoint_idle_timeouts: usize,
    pub driver_drain_timeouts: usize,
    pub supervisor_drain_timeouts: usize,
    pub path_revocations: usize,
    pub forced_drains: usize,
    /// Exhaustion of the optional short idle grace for pooled transports.
    pub pool_grace_expirations: usize,
    /// Unexpected completion of an XHTTP/3 connection driver.
    pub h3_driver_failures: usize,
}

impl QuicTransportSnapshot {
    /// Includes handshakes. Counter samples may span a concurrent transition.
    #[must_use]
    pub const fn active_connections(self) -> usize {
        self.connections.saturating_sub(self.retiring_connections)
    }

    #[cfg(any(feature = "transport-quic", feature = "transport-hysteria2", feature = "transport-tuic"))]
    /// Include the terminal driver and supervisor counts of a pooled transport.
    pub fn include_pool(&mut self, pool: Self) {
        self.connections += pool.connections;
        self.retiring_connections += pool.retiring_connections;
        self.peak_retiring_per_pool = self.peak_retiring_per_pool.max(pool.peak_retiring_per_pool);
        self.retirement_waits += pool.retirement_waits;
        self.connections_established += pool.connections_established;
        self.sockets_opened += pool.sockets_opened;
        self.sockets_closed += pool.sockets_closed;
        self.tasks_started += pool.tasks_started;
        self.tasks_joined += pool.tasks_joined;
        self.task_failures += pool.task_failures;
        self.drain_timeouts += pool.drain_timeouts;
        self.endpoint_idle_timeouts += pool.endpoint_idle_timeouts;
        self.driver_drain_timeouts += pool.driver_drain_timeouts;
        self.supervisor_drain_timeouts += pool.supervisor_drain_timeouts;
        self.path_revocations += pool.path_revocations;
        self.forced_drains += pool.forced_drains;
        self.pool_grace_expirations += pool.pool_grace_expirations;
    }

    #[must_use]
    pub const fn clean(self) -> bool {
        self.connections == 0
            && self.retiring_connections == 0
            && self.streams == 0
            && self.tasks_started == self.tasks_joined
            && self.workers_started == self.workers_joined
            && self.sockets_opened == self.sockets_closed
            && !self.worker_budget_exceeded
            && self.task_failures == 0
            && self.drain_timeouts == 0
            && self.h3_driver_failures == 0
    }
}

impl Counters {
    pub(super) fn snapshot(&self) -> QuicTransportSnapshot {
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
pub(crate) struct SocketCloseGuard {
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
pub(crate) struct SocketTracker {
    counters: Arc<Counters>,
}

impl SocketTracker {
    pub(crate) fn guard(&self) -> SocketCloseGuard {
        SocketCloseGuard::new(Arc::clone(&self.counters))
    }

    pub(crate) fn track_udp_socket(
        &self,
        inner: Arc<dyn AsyncUdpSocket>,
    ) -> Arc<dyn AsyncUdpSocket> {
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

pub(crate) struct Tasks {
    joins: Mutex<JoinSet<()>>,
    closed: AtomicBool,
    pub(super) counters: Arc<Counters>,
}

impl Tasks {
    pub(crate) fn bind_owner(
        &self,
        owner: tokio::sync::watch::Receiver<Option<tokio::runtime::Handle>>,
    ) {
        let _ = self.counters.owner.set(owner);
    }

    pub(super) async fn owner(&self) -> Option<tokio::runtime::Handle> {
        let Some(owner) = self.counters.owner.get() else {
            return tokio::runtime::Handle::try_current().ok();
        };
        let mut owner = owner.clone();
        owner.wait_for(Option::is_some).await.ok()?.clone()
    }

    pub(super) fn new(counters: Arc<Counters>) -> Self {
        Self {
            joins: Mutex::new(JoinSet::new()),
            closed: AtomicBool::new(false),
            counters,
        }
    }

    pub(crate) fn socket_tracker(&self) -> SocketTracker {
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

    pub(crate) fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) {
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

    pub(super) fn reap(&self) {
        let mut joins = self.lock();
        while let Some(result) = joins.try_join_next() {
            self.record_join(result, false);
        }
    }

    pub(super) fn abort_pending(&self) {
        let mut joins = self.lock();
        self.closed.store(true, Relaxed);
        joins.abort_all();
    }

    #[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
    pub(super) async fn stop_auxiliary(&self) {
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
    pub(super) async fn drain(&self, deadline: Instant, abort: bool) {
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

    pub(super) fn take_supervisors(&self) -> JoinSet<()> {
        let mut tasks = self.lock();
        self.closed.store(true, Relaxed);
        std::mem::take(&mut *tasks)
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
            self.counters
                .supervisor_drain_timeouts
                .fetch_add(1, Relaxed);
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
pub(crate) struct ListenerDrivers(Arc<Tasks>);

impl ListenerDrivers {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Tasks::new(Arc::new(Counters::default()))))
    }

    pub(crate) fn runtime(&self) -> Arc<dyn Runtime> {
        self.0.clone()
    }

    pub(crate) async fn finish(
        self,
        endpoint: quinn::Endpoint,
        deadline: Instant,
    ) -> io::Result<()> {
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
                "DNS QUIC endpoint idle timeout",
            ));
        }
        if !self.0.counters.snapshot().clean() {
            return Err(io::Error::other("DNS QUIC driver cleanup failed"));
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
