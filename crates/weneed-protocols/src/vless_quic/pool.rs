// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One owner per HY2/TUIC dial, from the first UDP packet to the last driver join.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak, atomic::Ordering::Relaxed};
use std::time::{Duration, Instant};

use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;

use super::drivers::{Counters, QuicTransportSnapshot, Tasks};
use super::retirement::Retirement;
use super::window::{WindowHandoffs, WindowSource};
use crate::PathLease;
use crate::network_causal::NetworkOwnerKind;
use crate::quic_shared::{HoppingUdpSocket, QuicMemoryBudget, QuicMemoryGuard};
use crate::vless_raw_state::{
    VlessRawFailure as Failure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};

#[cfg(test)]
#[path = "pool_tests.rs"]
mod tests;

const IDLE_GRACE: Duration = Duration::from_millis(100);
const DRIVER_BUDGET: Duration = Duration::from_secs(1);
pub(crate) const STOP_BUDGET: Duration = Duration::from_secs(2);

fn failure(kind: Kind) -> Failure {
    Failure::new(Phase::Connect, kind)
}

// The session owns the demultiplexer senders, so a reader keeping the
// session alive cannot rely on channel closure alone. Drain queued data first.
#[cfg(feature = "tun-tcp")]
pub(crate) async fn receive_packet<T>(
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

pub(crate) struct SessionPool<S> {
    sessions: Mutex<Vec<Arc<S>>>,
    windows: Arc<WindowHandoffs<()>>,
    dial: Arc<AsyncMutex<()>>,
    supervisors: Tasks,
    shutdown: AsyncMutex<Option<Drain>>,
    deadline: Arc<OnceLock<Instant>>,
    pub(crate) stop: CancellationToken,
}

struct DriverGuard(Arc<Tasks>);

/// Created before the first dial poll so cancellation cannot orphan
/// pre-authentication tasks or refund a live driver's window reservation.
pub(crate) struct SessionResources {
    pub(crate) aux: Arc<Tasks>,
    windows: Arc<WindowHandoffs<()>>,
    // Keep the reservation accessible to connection observers through auth.
    pub(crate) window: OnceLock<QuicMemoryGuard>,
    window_source: Mutex<Option<WindowSource<()>>>,
    pub(crate) hopper: OnceLock<Arc<HoppingUdpSocket>>,
    race_drivers: Mutex<Vec<Arc<Tasks>>>,
    race_hoppers: Mutex<Vec<Arc<HoppingUdpSocket>>>,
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

    pub(crate) fn spawn_race_drivers(&self) -> Arc<Tasks> {
        let drivers = Arc::new(Tasks::new(Arc::clone(&self.aux.counters)));
        self.register_race_drivers(&drivers);
        drivers
    }

    pub(crate) async fn finish_race_drivers(&self, drivers: &Arc<Tasks>, deadline: Instant) {
        drivers.drain(deadline, true).await;
        self.unregister_race_drivers(drivers);
    }

    fn register_race_drivers(&self, drivers: &Arc<Tasks>) {
        self.race_drivers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::clone(drivers));
    }

    pub(crate) fn unregister_race_drivers(&self, drivers: &Arc<Tasks>) {
        self.race_drivers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|item| !Arc::ptr_eq(item, drivers));
    }

    pub(crate) fn register_race_hopper(&self, hopper: &Arc<HoppingUdpSocket>) {
        self.race_hoppers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::clone(hopper));
    }

    pub(crate) fn unregister_race_hopper(&self, hopper: &Arc<HoppingUdpSocket>) {
        self.race_hoppers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|item| !Arc::ptr_eq(item, hopper));
    }

    pub(crate) async fn claim_window_handoff(
        &self,
        budget: &Arc<QuicMemoryBudget>,
        cost: u64,
    ) -> Result<(), Failure> {
        let counters = &self.aux.counters;
        if let Some(released) = self.windows.claim(budget, counters, cost, &()) {
            counters.retirement_waits.fetch_add(1, Relaxed);
            budget.record_wait();
            released.await.map_err(|_| failure(Kind::Cancelled))?;
        }
        Ok(())
    }

    pub(crate) fn install_window(
        &self,
        budget: &Arc<QuicMemoryBudget>,
        cost: u64,
        guard: QuicMemoryGuard,
    ) -> Result<(), Failure> {
        let counters = &self.aux.counters;
        self.window.set(guard).map_err(|_| failure(Kind::Internal))?;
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

    pub(crate) async fn reserve_window(
        &self,
        budget: &Arc<QuicMemoryBudget>,
        cost: u64,
        protocol: &str,
        tag: &str,
    ) -> Result<(), Failure> {
        let counters = &self.aux.counters;
        // Attempt::publish bounds this one wait by the existing deadline,
        // stop token, caller lifetime and cancellation. Hits bypass it.
        if let Some(released) = self.windows.claim(budget, counters, cost, &()) {
            counters.retirement_waits.fetch_add(1, Relaxed);
            budget.record_wait();
            released.await.map_err(|_| failure(Kind::Cancelled))?;
        }
        let guard = budget
            .admit(cost, protocol, "client", tag)
            .ok_or_else(|| failure(Kind::Platform(crate::PlatformNetworkError::QuicMemoryLimit)))?;
        self.window.set(guard).map_err(|_| failure(Kind::Internal))?;
        if let Some(source) = self.windows.source(budget, counters, cost, || ()) {
            *self.window_source() = Some(source);
        }
        Ok(())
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
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(Vec::new()),
            windows: Arc::default(),
            dial: Arc::new(AsyncMutex::new(())),
            supervisors: Tasks::new(Arc::new(Counters::default())),
            shutdown: AsyncMutex::new(None),
            deadline: Arc::new(OnceLock::new()),
            stop: CancellationToken::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Arc<S>>> {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn snapshot(&self) -> QuicTransportSnapshot {
        self.supervisors.reap();
        self.supervisors.counters.snapshot()
    }

    pub(crate) fn bind_owner(
        &self,
        owner: tokio::sync::watch::Receiver<Option<tokio::runtime::Handle>>,
    ) {
        self.supervisors.bind_owner(owner);
    }

    pub(crate) fn request_stop(&self, deadline: Instant) {
        // Publication and closing admission share this short critical section.
        let mut sessions = self.lock();
        self.deadline.get_or_init(|| deadline);
        self.stop.cancel();
        sessions.clear();
    }

    pub(crate) async fn shutdown(&self, deadline: Instant) {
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

    pub(crate) async fn acquire<F>(
        self: &Arc<Self>,
        deadline: Instant,
        cancel: &CancellationToken,
        select: impl Fn(&mut Vec<Arc<S>>) -> Option<Arc<S>>,
        connect: impl FnOnce(Arc<Tasks>, Arc<SessionResources>) -> F + Send + 'static,
    ) -> Result<Arc<S>, Failure>
    where
        F: Future<Output = Result<(Arc<S>, SessionIo), Failure>> + Send + 'static,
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
            () = self.stop.cancelled() => return Err(failure(Kind::Cancelled)),
            () = cancel.cancelled() => return Err(failure(Kind::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(failure(Kind::Deadline)),
            permit = async {
                self.supervisors.owner().await.ok_or_else(|| failure(Kind::Cancelled))?;
                Ok::<_, Failure>(Arc::clone(&self.dial).lock_owned().await)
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
                resources: SessionResources::new(&self.supervisors.counters, &self.windows),
                drivers: DriverGuard(Arc::new(Tasks::new(Arc::clone(&self.supervisors.counters)))),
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
        let session = rx.await.map_err(|_| failure(Kind::Internal))??;
        self.check(cancel, deadline)?;
        Ok(session)
    }

    fn check(&self, cancel: &CancellationToken, deadline: Instant) -> Result<(), Failure> {
        if self.stop.is_cancelled() || cancel.is_cancelled() {
            Err(failure(Kind::Cancelled))
        } else if Instant::now() >= deadline {
            Err(failure(Kind::Deadline))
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
    async fn publish(
        self,
        connect: impl Future<Output = Result<(Arc<S>, SessionIo), Failure>>,
        mut reply: oneshot::Sender<Result<Arc<S>, Failure>>,
    ) -> Option<(Self, SessionIo, Weak<S>)> {
        let result = tokio::select! {
            biased;
            () = self.stop.cancelled() => Err(failure(Kind::Cancelled)),
            () = self.cancel.cancelled() => Err(failure(Kind::Cancelled)),
            () = reply.closed() => Err(failure(Kind::Cancelled)),
            () = tokio::time::sleep_until(self.deadline.into()) => Err(failure(Kind::Deadline)),
            result = connect => result,
        };
        let mut reply = Some(reply);
        let error = match result {
            Ok((session, io)) => {
                let rejected = if let Some(pool) = self.pool.upgrade() {
                    let mut sessions = pool.lock();
                    if let Err(error) = pool.check(&self.cancel, self.deadline) {
                        error
                    } else {
                        if !io.lease.is_cancelled()
                            && let Some(tx) = reply.take()
                            && tx.send(Ok(Arc::clone(&session))).is_ok()
                        {
                            let published = Arc::downgrade(&session);
                            sessions.push(session);
                            return Some((self, io, published));
                        }
                        failure(Kind::Cancelled)
                    }
                } else {
                    failure(Kind::Cancelled)
                };
                // The session never became visible. Close it outside the
                // pool lock and join its children before reporting failure.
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
        if let Some(tx) = reply {
            let _ = tx.send(Err(error));
        }
        None
    }
}

pub(crate) struct SessionIo {
    pub(crate) endpoint: quinn::Endpoint,
    pub(crate) conn: quinn::Connection,
    pub(crate) code: u32,
    pub(crate) released: CancellationToken,
    pub(crate) lease: PathLease,
    pub(crate) resources: Arc<SessionResources>,
    pub(crate) drivers: Option<Arc<Tasks>>,
}

impl SessionIo {
    async fn run(
        self,
        drivers: &Tasks,
        stop: &CancellationToken,
        shutdown: &OnceLock<Instant>,
        evict: impl FnOnce(),
    ) {
        let counters = &drivers.counters;
        counters.connected.fetch_add(1, Relaxed);
        let active = super::client::ConnectionGuard::new(Arc::clone(counters));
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
            Retirement {
                stop,
                shutdown,
                lease: &self.lease,
                graceful: !self.lease.is_cancelled(),
                endpoint_kind: "pooled",
                close_deadline,
            }
            .close(drivers, self.endpoint, self.code)
            .await;
            return;
        }
        self.endpoint.close(self.code.into(), b"");
        let now = Instant::now();
        let end = shutdown.get().copied().unwrap_or(now + STOP_BUDGET);
        let abort = tokio::select! {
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
        };
        drop(self.endpoint);
        drivers
            .drain(end.min(Instant::now() + DRIVER_BUDGET), abort)
            .await;
    }
}
