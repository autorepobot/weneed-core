// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One owner per pooled QUIC dial, from the first UDP packet to the last driver join.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak, atomic::Ordering::Relaxed};
use std::time::{Duration, Instant};

use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;

use super::drivers::{Counters, StreamGuard, Tasks};
use super::retirement::Retirement;
use super::window::{WindowHandoffs, WindowSource};
use crate::QuicTransportSnapshot;
use crate::{HoppingController, QuicMemoryBudget, QuicMemoryGuard};
use weneed_platform_net::PathLease;
use weneed_platform_net::network_causal::NetworkOwnerKind;

#[cfg(test)]
mod tests;

const IDLE_GRACE: Duration = Duration::from_millis(100);
const DRIVER_BUDGET: Duration = Duration::from_secs(1);
pub const STOP_BUDGET: Duration = Duration::from_secs(2);

/// Infrastructure failures before a protocol-specific connection is published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    Cancelled,
    Deadline,
    MemoryLimit,
    InvalidState,
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "QUIC session failure: {self:?}")
    }
}

impl std::error::Error for SessionError {}

/// Drain queued packets first. A reader can keep a sender alive after the connection closes.
///
/// # Errors
/// Returns unexpected EOF when both the connection and its pending packets are gone.
pub async fn receive_packet<T>(
    connection: &quinn::Connection,
    packets: &mut tokio::sync::mpsc::Receiver<T>,
) -> std::io::Result<T> {
    let packet = tokio::select! {
        biased;
        packet = packets.recv() => packet,
        _ = connection.closed() => None,
    };
    packet.ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
}

struct Drain {
    tasks: JoinSet<()>,
    deadline: Option<Instant>,
}

/// The last half of a relay releases this lease, its stream count and its
/// reference to the authenticated parent together.
pub struct StreamLease<S> {
    session: Arc<S>,
    _stream: StreamGuard,
    activity: Option<super::ActivityLease>,
}

impl<S> StreamLease<S> {
    #[must_use]
    pub fn with_activity(mut self, activity: super::ActivityLease) -> Self {
        self.activity = Some(activity);
        self
    }

    #[must_use]
    pub fn session(&self) -> &S {
        &self.session
    }
}

pub struct SessionPool<S> {
    sessions: Mutex<Vec<Arc<S>>>,
    windows: Arc<WindowHandoffs<()>>,
    dial: Arc<AsyncMutex<()>>,
    supervisors: Tasks,
    shutdown: AsyncMutex<Option<Drain>>,
    deadline: Arc<OnceLock<Instant>>,
    registered: OnceLock<()>,
    stop: CancellationToken,
}

struct DriverGuard(Arc<Tasks>);

/// Created before the first dial poll so cancellation cannot orphan
/// pre-authentication tasks or refund a live driver's window reservation.
pub struct SessionResources {
    aux: Arc<Tasks>,
    windows: Arc<WindowHandoffs<()>>,
    // Keep the reservation accessible to connection observers through auth.
    window: OnceLock<QuicMemoryGuard>,
    window_source: Mutex<Option<WindowSource<()>>>,
    hopper: OnceLock<Arc<HoppingController>>,
    race_drivers: Mutex<Vec<Arc<Tasks>>>,
    race_hoppers: Mutex<Vec<Arc<HoppingController>>>,
}

impl SessionResources {
    fn new(counters: &Arc<Counters>, windows: &Arc<WindowHandoffs<()>>) -> Arc<Self> {
        Arc::new(Self {
            aux: Arc::new(Tasks::new(Arc::clone(counters))),
            windows: Arc::clone(windows),
            window: OnceLock::new(),
            window_source: Mutex::default(),
            hopper: OnceLock::new(),
            race_drivers: Mutex::default(),
            race_hoppers: Mutex::default(),
        })
    }

    #[must_use]
    pub fn auxiliary(&self) -> &Arc<Tasks> {
        &self.aux
    }

    /// Transfer a successful contender to the session.
    ///
    /// # Errors
    /// Rejects a second hopping socket for the same parent.
    pub fn install_hopper(&self, hopper: Arc<HoppingController>) -> Result<(), SessionError> {
        self.hopper
            .set(hopper)
            .map_err(|_| SessionError::InvalidState)
    }

    #[must_use]
    pub fn spawn_race_drivers(&self) -> Arc<Tasks> {
        let drivers = Arc::new(Tasks::new(Arc::clone(self.aux.counters())));
        self.register_race_drivers(&drivers);
        drivers
    }

    pub async fn finish_race_drivers(&self, drivers: &Arc<Tasks>, deadline: Instant) {
        drivers.drain(deadline, true).await;
        self.unregister_race_drivers(drivers);
    }

    fn register_race_drivers(&self, drivers: &Arc<Tasks>) {
        self.race_drivers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::clone(drivers));
    }

    pub fn unregister_race_drivers(&self, drivers: &Arc<Tasks>) {
        self.race_drivers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|item| !Arc::ptr_eq(item, drivers));
    }

    pub fn register_race_hopper(&self, hopper: &Arc<HoppingController>) {
        self.race_hoppers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::clone(hopper));
    }

    pub fn unregister_race_hopper(&self, hopper: &Arc<HoppingController>) {
        self.race_hoppers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|item| !Arc::ptr_eq(item, hopper));
    }

    /// # Errors
    /// Returns cancellation if the retiring owner cannot confirm release.
    pub async fn claim_window_handoff(
        &self,
        budget: &Arc<QuicMemoryBudget>,
        cost: u64,
    ) -> Result<(), SessionError> {
        let counters = self.aux.counters();
        if let Some(released) = self.windows.claim(budget, counters, cost, &()) {
            counters.record_retirement_wait();
            budget.record_wait();
            released.await.map_err(|_| SessionError::Cancelled)?;
        }
        Ok(())
    }

    /// # Errors
    /// Rejects a second window reservation on a single connection.
    pub fn install_window(
        &self,
        budget: &Arc<QuicMemoryBudget>,
        cost: u64,
        guard: QuicMemoryGuard,
    ) -> Result<(), SessionError> {
        let counters = self.aux.counters();
        self.window
            .set(guard)
            .map_err(|_| SessionError::InvalidState)?;
        if let Some(source) = self.windows.source(budget, counters, cost, || ()) {
            *self.window_source() = Some(source);
        }
        Ok(())
    }

    async fn drain_race_drivers(&self, deadline: Instant) {
        let pending = std::mem::take(
            &mut *self
                .race_drivers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for drivers in pending {
            drivers.drain(deadline, true).await;
        }
    }

    fn window_source(&self) -> MutexGuard<'_, Option<WindowSource<()>>> {
        self.window_source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// # Errors
    /// Reports an unavailable budget, an interrupted handoff, or duplicate ownership.
    pub async fn reserve_window(
        &self,
        budget: &Arc<QuicMemoryBudget>,
        cost: u64,
        protocol: &str,
        tag: &str,
    ) -> Result<(), SessionError> {
        self.claim_window_handoff(budget, cost).await?;
        let guard = budget
            .admit(cost, protocol, "client", tag)
            .ok_or(SessionError::MemoryLimit)?;
        self.install_window(budget, cost, guard)
    }

    fn stop_hopping(&self) {
        if let Some(hopper) = self.hopper.get() {
            hopper.mark_closed();
        }
        let hoppers = self
            .race_hoppers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for hopper in hoppers.iter() {
            hopper.mark_closed();
        }
    }
}

impl Drop for SessionResources {
    fn drop(&mut self) {
        self.stop_hopping();
        self.aux.abort_pending();
        let pending = self
            .race_drivers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for drivers in pending.iter() {
            drivers.abort_pending();
        }
    }
}

impl Drop for DriverGuard {
    fn drop(&mut self) {
        // A panic or a runtime being dropped must also break the Quinn
        // driver -> runtime -> task set cycle.
        self.0.abort_pending();
    }
}

impl<S: Send + Sync + 'static> SessionPool<S> {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(Vec::new()),
            windows: Arc::default(),
            dial: Arc::new(AsyncMutex::new(())),
            supervisors: Tasks::new(Arc::new(Counters::default())),
            shutdown: AsyncMutex::new(None),
            deadline: Arc::new(OnceLock::new()),
            registered: OnceLock::new(),
            stop: CancellationToken::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Arc<S>>> {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn claim_owner(&self) -> Result<&Tasks, SessionError> {
        let _admission = self.lock();
        if self.stop.is_cancelled() {
            return Err(SessionError::Cancelled);
        }
        self.registered
            .set(())
            .map_err(|()| SessionError::InvalidState)?;
        Ok(&self.supervisors)
    }

    #[must_use]
    pub fn stop_signal(&self) -> &CancellationToken {
        &self.stop
    }

    #[must_use]
    pub fn retain_stream(&self, session: Arc<S>) -> StreamLease<S> {
        StreamLease {
            session,
            _stream: StreamGuard::new(Arc::clone(self.supervisors.counters())),
            activity: None,
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> QuicTransportSnapshot {
        self.supervisors.reap();
        self.supervisors.counters().snapshot()
    }

    pub fn bind_owner(&self, owner: tokio::sync::watch::Receiver<Option<tokio::runtime::Handle>>) {
        self.supervisors.bind_owner(owner);
    }

    // Use the same lock as selection and publication. An unclaimed grant
    // already has a strong reference, as does each active stream or datagram
    // association. The final Drop wakes the existing supervisor on its owner.
    pub(super) fn release_parked(&self) -> Option<(Weak<Counters>, usize)> {
        let mut sessions = self.lock();
        if self.stop.is_cancelled() || sessions.is_empty()
            || sessions.iter().any(|parent| Arc::strong_count(parent) != 1)
        {
            return None;
        }
        let counters = self.supervisors.counters();
        let opened = counters.snapshot().sockets_opened;
        let retired = std::mem::take(&mut *sessions);
        drop(sessions);
        drop(retired);
        Some((Arc::downgrade(counters), opened))
    }

    pub fn request_stop(&self, deadline: Instant) {
        // Publication and closing admission share this short critical section.
        let mut sessions = self.lock();
        self.deadline.get_or_init(|| deadline);
        self.stop.cancel();
        let retired = std::mem::take(&mut *sessions);
        drop(sessions);
        drop(retired);
    }

    pub async fn shutdown(&self, deadline: Instant) {
        self.request_stop(deadline);
        let mut guard = self.shutdown.lock().await;
        let drain = guard.get_or_insert_with(|| Drain {
            tasks: self.supervisors.take_supervisors(),
            deadline: self.deadline.get().copied(),
        });
        self.supervisors
            .drain_supervisors(&mut drain.tasks, &mut drain.deadline)
            .await;
    }

    /// Reuse an eligible session or supervise a new connection attempt.
    /// The selector runs under the admission lock and must never do I/O.
    ///
    /// # Errors
    /// Preserves the connector's typed failure and converts infrastructure errors into it.
    pub async fn acquire<F, E>(
        self: &Arc<Self>,
        deadline: Instant,
        cancel: &CancellationToken,
        select: impl Fn(&mut Vec<Arc<S>>) -> Option<Arc<S>>,
        connect: impl FnOnce(Arc<Tasks>, Arc<SessionResources>) -> F + Send + 'static,
    ) -> Result<Arc<S>, E>
    where
        F: Future<Output = Result<(Arc<S>, SessionIo), E>> + Send + 'static,
        E: From<SessionError> + Send + 'static,
    {
        self.acquire_reserved(
            deadline,
            cancel,
            |sessions| select(sessions).map(|session| (session, ())),
            move |drivers, resources| async move {
                let (session, io) = connect(drivers, resources).await?;
                Ok::<_, E>((session, io, ()))
            },
        )
        .await
        .map(|(session, ())| session)
    }

    /// Transfer the caller's first reservation with the selected session.
    /// Acquire it either under the reuse gate or before a new session is
    /// published. Dropping an unclaimed reply releases its reservation.
    ///
    /// # Errors
    /// Returns the same deadline, cancellation and connection errors as
    /// [`Self::acquire`].
    pub async fn acquire_reserved<F, E, R>(
        self: &Arc<Self>,
        deadline: Instant,
        cancel: &CancellationToken,
        select: impl Fn(&mut Vec<Arc<S>>) -> Option<(Arc<S>, R)>,
        connect: impl FnOnce(Arc<Tasks>, Arc<SessionResources>) -> F + Send + 'static,
    ) -> Result<(Arc<S>, R), E>
    where
        F: Future<Output = Result<(Arc<S>, SessionIo, R), E>> + Send + 'static,
        R: Send + 'static,
        E: From<SessionError> + Send + 'static,
    {
        {
            let mut sessions = self.lock();
            self.check(cancel, deadline)?;
            if let Some(session) = select(&mut sessions) {
                return Ok(session);
            }
        }
        // Serialize only misses. No session lock is held across network I/O.
        let permit = tokio::select! {
            biased;
            () = self.stop.cancelled() => return Err(SessionError::Cancelled.into()),
            () = cancel.cancelled() => return Err(SessionError::Cancelled.into()),
            () = tokio::time::sleep_until(deadline.into()) => return Err(SessionError::Deadline.into()),
            permit = async {
                self.supervisors.owner().await.ok_or(SessionError::Cancelled)?;
                Ok::<_, SessionError>(Arc::clone(&self.dial).lock_owned().await)
            } => permit?,
        };
        let (tx, rx) = oneshot::channel();
        {
            let mut sessions = self.lock();
            self.check(cancel, deadline)?;
            if let Some(session) = select(&mut sessions) {
                return Ok(session);
            }
            let attempt = Attempt {
                pool: Arc::downgrade(self),
                stop: self.stop.clone(),
                cancel: cancel.clone(),
                deadline,
                shutdown: Arc::clone(&self.deadline),
                resources: SessionResources::new(self.supervisors.counters(), &self.windows),
                drivers: DriverGuard(Arc::new(Tasks::new(Arc::clone(
                    self.supervisors.counters(),
                )))),
            };
            self.supervisors.spawn(async move {
                let future = connect(
                    Arc::clone(&attempt.drivers.0),
                    Arc::clone(&attempt.resources),
                );
                if let Some((attempt, io, session)) = attempt.publish(future, tx).await {
                    let handoff = attempt
                        .resources
                        .window_source()
                        .take()
                        .map(|source| source.publish(&io.conn));
                    drop(permit);
                    let pool = attempt.pool;
                    drop(attempt.cancel);
                    let active_drivers = io
                        .drivers
                        .clone()
                        .unwrap_or_else(|| Arc::clone(&attempt.drivers.0));
                    io.run(&active_drivers, &attempt.stop, &attempt.shutdown, || {
                        if let Some(handoff) = &handoff {
                            handoff.retire();
                        }
                        // The peer may close without another lookup. Evict only
                        // this entry and let existing readers keep their Arcs.
                        if let (Some(pool), Some(closed)) = (pool.upgrade(), session.upgrade()) {
                            pool.lock().retain(|item| !Arc::ptr_eq(item, &closed));
                        }
                    })
                    .await;
                    // SessionIo has now joined the drivers. An unexpected
                    // extra owner must cancel the receipt instead of reporting
                    // a release while the reservation is still charged.
                    if let Some(handoff) = handoff
                        && let Some(resources) = Arc::into_inner(attempt.resources)
                    {
                        drop(resources);
                        handoff.released();
                    }
                }
            });
        }
        let session = rx.await.map_err(|_| SessionError::InvalidState)??;
        self.check(cancel, deadline)?;
        Ok(session)
    }

    fn check(&self, cancel: &CancellationToken, deadline: Instant) -> Result<(), SessionError> {
        if self.stop.is_cancelled() || cancel.is_cancelled() {
            Err(SessionError::Cancelled)
        } else if Instant::now() >= deadline {
            Err(SessionError::Deadline)
        } else {
            Ok(())
        }
    }
}

struct Attempt<S> {
    pool: Weak<SessionPool<S>>,
    stop: CancellationToken,
    cancel: CancellationToken,
    deadline: Instant,
    shutdown: Arc<OnceLock<Instant>>,
    resources: Arc<SessionResources>,
    drivers: DriverGuard,
}

impl<S: Send + Sync + 'static> Attempt<S> {
    async fn publish<E: From<SessionError>, R>(
        self,
        connect: impl Future<Output = Result<(Arc<S>, SessionIo, R), E>>,
        mut reply: oneshot::Sender<Result<(Arc<S>, R), E>>,
    ) -> Option<(Self, SessionIo, Weak<S>)> {
        let result = tokio::select! {
            biased;
            () = self.stop.cancelled() => Err(SessionError::Cancelled.into()),
            () = self.cancel.cancelled() => Err(SessionError::Cancelled.into()),
            () = reply.closed() => Err(SessionError::Cancelled.into()),
            () = tokio::time::sleep_until(self.deadline.into()) => Err(SessionError::Deadline.into()),
            result = connect => result,
        };
        let mut reply = Some(reply);
        let error = match result {
            Ok((session, io, reservation)) => {
                let mut handoff = Some(Ok((Arc::clone(&session), reservation)));
                let rejected = if let Some(pool) = self.pool.upgrade() {
                    let mut sessions = pool.lock();
                    if let Err(error) = pool.check(&self.cancel, self.deadline) {
                        error.into()
                    } else {
                        if !io.lease.is_revoked()
                            && let Some(tx) = reply.take()
                            && let Some(grant) = handoff.take()
                        {
                            match tx.send(grant) {
                                Ok(()) => {
                                    let published = Arc::downgrade(&session);
                                    sessions.push(session);
                                    return Some((self, io, published));
                                }
                                Err(unclaimed) => handoff = Some(unclaimed),
                            }
                        }
                        SessionError::Cancelled.into()
                    }
                } else {
                    SessionError::Cancelled.into()
                };
                // The session never became visible. Close it outside the
                // pool lock and join its children before reporting failure.
                // Refund the unused grant outside the session registry lock.
                drop(handoff);
                io.resources.stop_hopping();
                io.conn.close(io.code.into(), b"");
                io.endpoint.close(io.code.into(), b"");
                if let Some(ref drivers) = io.drivers {
                    self.resources.register_race_drivers(drivers);
                }
                drop(io);
                rejected
            }
            Err(err) => err,
        };
        // Unpublished endpoints still own a UDP socket. Join their drivers
        // before reporting failure, even if the requesting future was dropped.
        self.resources.stop_hopping();
        self.resources.aux.stop_auxiliary().await;
        self.drivers.0.drain(Instant::now(), true).await;
        self.resources.drain_race_drivers(Instant::now()).await;
        drop(self);
        if let Some(tx) = reply
            && let Err(unclaimed) = tx.send(Err(error))
        {
            // The caller cancelled its wait. All unpublished resources are already joined.
            drop(unclaimed);
        }
        None
    }
}

pub struct SessionIo {
    pub endpoint: quinn::Endpoint,
    pub conn: quinn::Connection,
    pub code: u32,
    pub released: CancellationToken,
    pub lease: PathLease,
    pub resources: Arc<SessionResources>,
    pub drivers: Option<Arc<Tasks>>,
}

impl SessionIo {
    async fn run(
        self,
        drivers: &Tasks,
        stop: &CancellationToken,
        shutdown: &OnceLock<Instant>,
        evict: impl FnOnce(),
    ) {
        let counters = drivers.counters();
        counters.connection_established();
        let active = super::drivers::ConnectionGuard::new(Arc::clone(counters));
        if let Some(hopper) = self.resources.hopper.get() {
            hopper.start_endpoint_hopping(&self.endpoint, &self.resources.aux);
        }
        tokio::select! {
            biased;
            () = self.lease.cancelled_by(NetworkOwnerKind::QuicParent) => {}
            () = stop.cancelled() => {}
            () = self.released.cancelled() => {}
            _ = self.conn.closed() => {}
        }
        self.resources.stop_hopping();
        self.conn.close(self.code.into(), b"");
        let close_deadline = self.conn.close_deadline();
        drop(self.conn);
        evict();
        let _retiring = active.retire();
        self.resources.aux.stop_auxiliary().await;
        drop(self.released);
        if !stop.is_cancelled() {
            let active_drivers = self.drivers.as_deref().unwrap_or(drivers);
            Retirement {
                stop,
                shutdown,
                lease: &self.lease,
                graceful: !self.lease.is_revoked(),
                endpoint_kind: "pooled",
                close_deadline,
            }
            .close(active_drivers, self.endpoint, self.code)
            .await;
            if self.drivers.is_some() {
                drivers
                    .drain(Instant::now() + DRIVER_BUDGET, false)
                    .await;
            }
            return;
        }
        self.endpoint.close(self.code.into(), b"");
        let now = Instant::now();
        let end = shutdown.get().copied().unwrap_or(now + STOP_BUDGET);
        let abort = if self.lease.is_revoked() {
            counters.path_revocations.fetch_add(1, Relaxed);
            true
        } else {
            tokio::select! {
                biased;
                () = self.lease.cancelled_by(NetworkOwnerKind::QuicParent) => {
                    counters.path_revocations.fetch_add(1, Relaxed);
                    true
                }
                () = self.endpoint.wait_idle() => false,
                () = tokio::time::sleep_until(end.min(now + IDLE_GRACE).into()) => {
                    counters.pool_grace_expirations.fetch_add(1, Relaxed);
                    true
                }
            }
        };
        drop(self.endpoint);
        let drain_deadline = end.min(Instant::now() + DRIVER_BUDGET);
        if let Some(ref session_drivers) = self.drivers {
            session_drivers.drain(drain_deadline, abort).await;
        }
        drivers.drain(drain_deadline, abort).await;
    }
}
