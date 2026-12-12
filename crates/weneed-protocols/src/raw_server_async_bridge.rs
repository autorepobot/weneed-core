// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded synchronous-island bridge for the raw async server establishment.
//! Routing, scoped DNS and the single dial stay on the existing sync
//! `VlessTcpService` code path; this owner only moves that computation onto a
//! constant number of dedicated workers with bounded queues, an absolute
//! deadline and whole-server cancellation. Mirrors the proven
//! `SocksAsyncAuthOwner` shape (design §3.5/§5.3): every worker owns its
//! receiver outright (no shared receiver, no mutex) — the c13 lesson is that
//! the reply path must stay on the exact shape the auth owner already proves
//! in production.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::plain_vless_tcp::{EstablishTarget, PlainVlessTcpServiceError};

// Compile-time proof for the bridge's cross-thread payload (design §3.5):
// the boxed job and its reply travel between runtime tasks and bridge
// workers, so both payload types must be Send.
const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<PlainVlessTcpServiceError>();
    assert_send::<EstablishTarget>();
};

/// Constant bridge worker count (design §3.5: constant thread floor,
/// deadline-bound queueing under slow upstreams, `peak_pending_handshakes`
/// and the bridge queue peak stay observable). With a handshake budget of
/// one, a single (queue, worker) pair runs; otherwise two pairs split the
/// budget so total queue capacity stays exactly `max_pending_handshakes`.
pub const RAW_SERVER_ESTABLISH_WORKERS: usize = 2;

/// One boxed establishment computation produced by a session task.
pub type EstablishJob =
    Box<dyn FnOnce() -> Result<EstablishTarget, PlainVlessTcpServiceError> + Send>;

/// Typed bridge-side establishment outcome (design §4.1 mapping).
#[derive(Debug)]
pub enum RawAsyncEstablishError {
    /// Whole-server cancellation observed before or while queued.
    Cancelled,
    /// The session's absolute establishment deadline expired while queued.
    Deadline,
    /// The bridge stopped before accepting or answering the job.
    Unavailable,
    /// The job itself panicked; the worker survived and stays accountable.
    Panicked,
    /// The sync service path produced its original typed failure.
    Service(PlainVlessTcpServiceError),
}

struct EstablishJobLease {
    state: Arc<RawServerEstablishState>,
    executing: bool,
    // Declared last: the accounting lease retires before capacity reuse can
    // wake another submitter. A cancelled caller never owns this slot.
    _inflight: Option<BridgeInflightLease>,
}

impl EstablishJobLease {
    fn queued(
        state: &Arc<RawServerEstablishState>,
        inflight: Option<BridgeInflightLease>,
    ) -> Self {
        let queued = state.queued.fetch_add(1, Ordering::AcqRel) + 1;
        state.queue_peak.fetch_max(queued, Ordering::AcqRel);
        state.submitted.fetch_add(1, Ordering::AcqRel);
        Self {
            state: Arc::clone(state),
            executing: false,
            _inflight: inflight,
        }
    }

    fn begin(&mut self) {
        self.executing = true;
        self.state.queued.fetch_sub(1, Ordering::AcqRel);
        let active = self.state.active.fetch_add(1, Ordering::AcqRel) + 1;
        self.state.active_peak.fetch_max(active, Ordering::AcqRel);
    }
}

struct BridgeInflightLease {
    state: Arc<RawServerEstablishState>,
    _permit: OwnedSemaphorePermit,
}

impl BridgeInflightLease {
    fn new(state: &Arc<RawServerEstablishState>, permit: OwnedSemaphorePermit) -> Self {
        let current = state.inflight.fetch_add(1, Ordering::AcqRel) + 1;
        state.inflight_peak.fetch_max(current, Ordering::AcqRel);
        Self { state: Arc::clone(state), _permit: permit }
    }
}

impl Drop for BridgeInflightLease {
    fn drop(&mut self) {
        self.state.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for EstablishJobLease {
    fn drop(&mut self) {
        if self.executing {
            self.state.active.fetch_sub(1, Ordering::AcqRel);
        } else {
            self.state.queued.fetch_sub(1, Ordering::AcqRel);
        }
        self.state.finished.fetch_add(1, Ordering::AcqRel);
    }
}

struct EstablishJobInner {
    job: EstablishJob,
    reply: oneshot::Sender<EstablishReply>,
    lease: EstablishJobLease,
}

type EstablishReply = Result<EstablishTarget, EstablishJobFailure>;

#[derive(Debug)]
enum EstablishJobFailure {
    Panicked,
    Service(PlainVlessTcpServiceError),
}

enum EstablishCommand {
    Advance(EstablishJobInner),
    Stop,
}

/// Numeric bridge state; the server observer samples it without ownership.
pub struct RawServerEstablishState {
    stop: CancellationToken,
    inflight_capacity: usize,
    inflight: AtomicUsize,
    inflight_peak: AtomicUsize,
    queued: AtomicUsize,
    queue_peak: AtomicUsize,
    active: AtomicUsize,
    active_peak: AtomicUsize,
    submitted: AtomicUsize,
    finished: AtomicUsize,
    skipped: AtomicUsize,
    dropped_replies: AtomicUsize,
    panics: AtomicUsize,
    worker_alive: AtomicUsize,
}

impl RawServerEstablishState {
    pub fn inflight_snapshot(&self) -> (usize, usize, usize) {
        (self.inflight_capacity, self.inflight.load(Ordering::Acquire),
         self.inflight_peak.load(Ordering::Acquire))
    }

    #[allow(
        clippy::type_complexity,
        reason = "The ten bridge counters stay one atomic sampling unit"
    )]
    pub fn snapshot_values(
        &self,
    ) -> (usize, usize, usize, usize, usize, usize, usize, usize, usize, usize) {
        (
            self.queued.load(Ordering::Acquire),
            self.queue_peak.load(Ordering::Acquire),
            self.active.load(Ordering::Acquire),
            self.active_peak.load(Ordering::Acquire),
            self.submitted.load(Ordering::Acquire),
            self.finished.load(Ordering::Acquire),
            self.skipped.load(Ordering::Acquire),
            self.dropped_replies.load(Ordering::Acquire),
            self.panics.load(Ordering::Acquire),
            self.worker_alive.load(Ordering::Acquire),
        )
    }
}

/// Cloneable submission handle handed to every session task.
#[derive(Clone)]
pub struct RawServerEstablishHandle {
    senders: Arc<Vec<mpsc::Sender<EstablishCommand>>>,
    state: Arc<RawServerEstablishState>,
    next_queue: Arc<AtomicUsize>,
    inflight: Option<Arc<Semaphore>>,
}

impl RawServerEstablishHandle {
    /// Submits one establishment job under the session's absolute deadline and
    /// the whole-server cancellation. `deadline: None` keeps the plaintext
    /// contract (routing/DNS/dial bounded by cancellation only, design §5.2).
    ///
    /// # Errors
    /// Returns cancellation, deadline expiry, bridge unavailability, worker panic,
    /// or the underlying service error.
    pub async fn establish(
        &self,
        job: EstablishJob,
        deadline: Option<Instant>,
        cancellation: &CancellationToken,
    ) -> Result<EstablishTarget, RawAsyncEstablishError> {
        check_establish_lifetime(&self.state, deadline, cancellation)?;
        let inflight = if let Some(gate) = &self.inflight {
            let permit = tokio::select! {
                biased;
                () = cancellation.cancelled() => return Err(RawAsyncEstablishError::Cancelled),
                () = self.state.stop.cancelled() => return Err(RawAsyncEstablishError::Cancelled),
                () = wait_optional_deadline(deadline) => return Err(RawAsyncEstablishError::Deadline),
                permit = Arc::clone(gate).acquire_owned() => permit.map_err(|_| RawAsyncEstablishError::Unavailable)?,
            };
            Some(BridgeInflightLease::new(&self.state, permit))
        } else {
            None
        };
        let permit = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(RawAsyncEstablishError::Cancelled),
            () = self.state.stop.cancelled() => return Err(RawAsyncEstablishError::Cancelled),
            () = wait_optional_deadline(deadline) => return Err(RawAsyncEstablishError::Deadline),
            permit = reserve_on(&self.senders, &self.next_queue) => permit?,
        };
        check_establish_lifetime(&self.state, deadline, cancellation)?;
        let (reply, result) = oneshot::channel();
        permit.send(EstablishCommand::Advance(EstablishJobInner {
            job,
            reply,
            lease: EstablishJobLease::queued(&self.state, inflight),
        }));
        // Dropping this waiter leaves the job in the worker's bounded
        // ownership; the reply send then lands in dropped_replies, never on
        // the floor.
        let reply = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(RawAsyncEstablishError::Cancelled),
            () = self.state.stop.cancelled() => return Err(RawAsyncEstablishError::Cancelled),
            () = wait_optional_deadline(deadline) => return Err(RawAsyncEstablishError::Deadline),
            result = result => result.map_err(|_| RawAsyncEstablishError::Unavailable)?,
        };
        match reply {
            Ok(target) => Ok(target),
            Err(EstablishJobFailure::Panicked) => Err(RawAsyncEstablishError::Panicked),
            Err(EstablishJobFailure::Service(error)) => Err(RawAsyncEstablishError::Service(error)),
        }
    }
}

/// Reserves a slot with round-robin queue selection when two run, keeping
/// FIFO order per queue; `reserve` is cancel-safe, so the losing future
/// releases nothing. Round-robin (not permit availability) is what keeps two
/// back-to-back jobs on different queues: a worker taking its job frees the
/// slot at once, so availability alone would bounce every job onto queue 0
/// (c16 lesson: both blockers landed on one worker and `active` never
/// reached two).
async fn reserve_on<'a>(
    senders: &'a [mpsc::Sender<EstablishCommand>],
    next_queue: &AtomicUsize,
) -> Result<mpsc::Permit<'a, EstablishCommand>, RawAsyncEstablishError> {
    match senders {
        [] => Err(RawAsyncEstablishError::Unavailable),
        [only] => only
            .reserve()
            .await
            .map_err(|_| RawAsyncEstablishError::Unavailable),
        [first, second, ..] => {
            let start = next_queue.fetch_add(1, Ordering::Relaxed) % 2;
            let (preferred, fallback) = if start == 0 {
                (first, second)
            } else {
                (second, first)
            };
            tokio::select! {
                biased;
                permit = preferred.reserve() => permit.map_err(|_| RawAsyncEstablishError::Unavailable),
                permit = fallback.reserve() => permit.map_err(|_| RawAsyncEstablishError::Unavailable),
            }
        }
    }
}

async fn wait_optional_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
        None => std::future::pending::<()>().await,
    }
}

fn check_establish_lifetime(
    state: &RawServerEstablishState,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
) -> Result<(), RawAsyncEstablishError> {
    if state.stop.is_cancelled() || cancellation.is_cancelled() {
        return Err(RawAsyncEstablishError::Cancelled);
    }
    if let Some(deadline) = deadline
        && deadline.saturating_duration_since(Instant::now()).is_zero()
    {
        return Err(RawAsyncEstablishError::Deadline);
    }
    Ok(())
}

/// Terminal bridge snapshot returned by the engine owner's shutdown path.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawServerEstablishReport {
    pub join_duration: Duration,
    pub join_panicked: bool,
}

/// Owner of the constant bridge workers; constructed, shut down and joined
/// by the raw server engine owner outside any Tokio runtime.
pub struct RawServerEstablishBridge {
    handle: RawServerEstablishHandle,
    workers: Vec<JoinHandle<()>>,
}

impl RawServerEstablishBridge {
    /// Starts the bounded queues and their constant worker set. Every worker
    /// owns its receiver outright (the proven auth-owner shape).
    ///
    /// # Errors
    /// Rejects a zero queue capacity or an OS thread creation failure after
    /// the workers already started were stopped and joined.
    pub fn start(queue_capacity: usize) -> io::Result<Self> {
        Self::start_bounded(queue_capacity, None)
    }

    /// Reality's application jobs outlive its outer handshake permits. Bound
    /// queued plus running work independently, including cancelled callers.
    ///
    /// # Errors
    /// Rejects a zero queue capacity or an OS thread creation failure after
    /// joining any workers that already started.
    pub fn start_with_inflight_limit(queue_capacity: usize) -> io::Result<Self> {
        Self::start_bounded(queue_capacity, Some(queue_capacity))
    }

    fn start_bounded(queue_capacity: usize, inflight_capacity: Option<usize>) -> io::Result<Self> {
        if queue_capacity == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "raw async establish bridge requires a positive queue capacity",
            ));
        }
        let workers = RAW_SERVER_ESTABLISH_WORKERS.min(queue_capacity);
        let single = [queue_capacity];
        let pair = [
            queue_capacity.div_ceil(2),
            queue_capacity - queue_capacity.div_ceil(2),
        ];
        let capacities: &[usize] = if workers == 1 { &single } else { &pair };
        let state = Arc::new(RawServerEstablishState {
            stop: CancellationToken::new(),
            inflight_capacity: inflight_capacity.unwrap_or(0),
            inflight: AtomicUsize::new(0),
            inflight_peak: AtomicUsize::new(0),
            queued: AtomicUsize::new(0),
            queue_peak: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            active_peak: AtomicUsize::new(0),
            submitted: AtomicUsize::new(0),
            finished: AtomicUsize::new(0),
            skipped: AtomicUsize::new(0),
            dropped_replies: AtomicUsize::new(0),
            panics: AtomicUsize::new(0),
            worker_alive: AtomicUsize::new(workers),
        });
        let mut senders = Vec::with_capacity(workers);
        let mut worker_handles = Vec::with_capacity(workers);
        for (index, capacity) in capacities.iter().enumerate() {
            let (sender, receiver) = mpsc::channel(*capacity);
            senders.push(sender);
            let worker_state = Arc::clone(&state);
            let spawned = thread::Builder::new()
                .name(format!("weneed-raw-server-establish-{}", index + 1))
                .spawn(move || establish_worker(receiver, &worker_state));
            match spawned {
                Ok(worker) => worker_handles.push(worker),
                Err(source) => {
                    state.stop.cancel();
                    for sender in &senders {
                        let _released = sender.blocking_send(EstablishCommand::Stop);
                    }
                    for worker in worker_handles {
                        let _ignored = worker.join();
                    }
                    return Err(source);
                }
            }
        }
        state
            .worker_alive
            .store(worker_handles.len(), Ordering::Release);
        Ok(Self {
            handle: RawServerEstablishHandle {
                senders: Arc::new(senders),
                state,
                next_queue: Arc::new(AtomicUsize::new(0)),
                inflight: inflight_capacity.map(|capacity| Arc::new(Semaphore::new(capacity))),
            },
            workers: worker_handles,
        })
    }

    #[must_use]
    pub fn handle(&self) -> RawServerEstablishHandle {
        self.handle.clone()
    }

    #[must_use]
    pub fn state(&self) -> Arc<RawServerEstablishState> {
        Arc::clone(&self.handle.state)
    }

    /// Stops admissions, sends one Stop into every worker's own queue and
    /// joins them. Queued-but-undelivered jobs stay in their bounded
    /// ownership and are dropped with their leases accounted.
    pub fn shutdown(&mut self) -> RawServerEstablishReport {
        let started = Instant::now();
        self.handle.state.stop.cancel();
        let mut join_panicked = false;
        for (index, worker) in self.workers.drain(..).enumerate() {
            if let Some(sender) = self.handle.senders.get(index) {
                let _released = sender.blocking_send(EstablishCommand::Stop);
            }
            join_panicked |= worker.join().is_err();
        }
        RawServerEstablishReport {
            join_duration: started.elapsed(),
            join_panicked,
        }
    }
}

impl Drop for RawServerEstablishBridge {
    fn drop(&mut self) {
        let _report = self.shutdown();
    }
}

/// One bridge worker with its own receiver (the exact proven auth-owner
/// shape: owned receiver, `blocking_recv` on a plain thread, no mutex).
fn establish_worker(
    mut receiver: mpsc::Receiver<EstablishCommand>,
    state: &RawServerEstablishState,
) {
    while let Some(command) = receiver.blocking_recv() {
        let EstablishCommand::Advance(mut job) = command else {
            break;
        };
        job.lease.begin();
        let reply = if job.reply.is_closed() {
            state.skipped.fetch_add(1, Ordering::AcqRel);
            None
        } else {
            Some(match catch_unwind(AssertUnwindSafe(job.job)) {
                Ok(Ok(target)) => Ok(target),
                Ok(Err(error)) => Err(EstablishJobFailure::Service(error)),
                Err(_payload) => {
                    state.panics.fetch_add(1, Ordering::AcqRel);
                    Err(EstablishJobFailure::Panicked)
                }
            })
        };
        if let Some(reply) = reply
            && job.reply.send(reply).is_err()
        {
            state.dropped_replies.fetch_add(1, Ordering::AcqRel);
        }
        // The job and its lease are dropped here on every path, including
        // panics; unclaimed work is never retransmitted or reconstructed.
    }
    drop(receiver);
    state.worker_alive.fetch_sub(1, Ordering::AcqRel);
}
