// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exactly two owned pure-CPU workers. Jobs contain no socket, resolver,
//! network reader, or caller closure. Their inflight permit survives cancellation
//! of the async waiter until the actual job and any abandoned reply are dropped.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server::{AuthenticatedRealityClient, ParsedClientHello};
use weneed_reality_server_runtime::{ConnectionLifetime, DeadlineError, PhaseBudget,
    PreparedAuthenticatedHandshake, RealityServerRuntime, RuntimeError};
use rustls::ServerConnection;
use rustls::server::ServerHandshakeFlightShape;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::reality_server_async_buffer::OwnedClientWire;

const CPU_WORKERS: usize = 2;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RealityCpuSnapshot {
    pub queued: usize,
    pub queue_peak: usize,
    pub active: usize,
    pub active_peak: usize,
    pub inflight: usize,
    pub inflight_peak: usize,
    pub submitted: usize,
    pub finished: usize,
    pub skipped: usize,
    pub dropped_replies: usize,
    pub panics: usize,
    pub worker_alive: usize,
}

pub struct RealityCpuState {
    stop: CancellationToken,
    publication: Mutex<()>,
    queued: AtomicUsize,
    queue_peak: AtomicUsize,
    active: AtomicUsize,
    active_peak: AtomicUsize,
    inflight: AtomicUsize,
    inflight_peak: AtomicUsize,
    submitted: AtomicUsize,
    finished: AtomicUsize,
    skipped: AtomicUsize,
    dropped_replies: AtomicUsize,
    panics: AtomicUsize,
    worker_alive: AtomicUsize,
    #[cfg(test)]
    reservation_pause: Mutex<Option<ReservationPause>>,
}

impl RealityCpuState {
    fn new(stop: CancellationToken) -> Self {
        Self { stop, publication: Mutex::new(()), queued: AtomicUsize::new(0), queue_peak: AtomicUsize::new(0),
            active: AtomicUsize::new(0), active_peak: AtomicUsize::new(0),
            inflight: AtomicUsize::new(0), inflight_peak: AtomicUsize::new(0),
            submitted: AtomicUsize::new(0), finished: AtomicUsize::new(0),
            skipped: AtomicUsize::new(0), dropped_replies: AtomicUsize::new(0),
            panics: AtomicUsize::new(0), worker_alive: AtomicUsize::new(0),
            #[cfg(test)] reservation_pause: Mutex::new(None),
        }
    }

    pub fn snapshot(&self) -> RealityCpuSnapshot {
        RealityCpuSnapshot {
            queued: self.queued.load(Ordering::Acquire),
            queue_peak: self.queue_peak.load(Ordering::Acquire),
            active: self.active.load(Ordering::Acquire),
            active_peak: self.active_peak.load(Ordering::Acquire),
            inflight: self.inflight.load(Ordering::Acquire),
            inflight_peak: self.inflight_peak.load(Ordering::Acquire),
            submitted: self.submitted.load(Ordering::Acquire),
            finished: self.finished.load(Ordering::Acquire),
            skipped: self.skipped.load(Ordering::Acquire),
            dropped_replies: self.dropped_replies.load(Ordering::Acquire),
            panics: self.panics.load(Ordering::Acquire),
            worker_alive: self.worker_alive.load(Ordering::Acquire),
        }
    }
}

/// Each worker retains its unique receiver. This short predicate lock owns
/// only a wake flag, never the queue or a running CPU operation.
#[derive(Default)]
struct WorkerWake { pending: Mutex<bool>, changed: Condvar }
impl WorkerWake {
    fn signal(&self) {
        let mut pending = self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *pending = true;
        self.changed.notify_one();
    }

    fn wait(&self, stop: &CancellationToken) {
        let mut pending = self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*pending && !stop.is_cancelled() {
            pending = self.changed.wait(pending).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *pending = false;
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Eq, PartialEq)]
enum PausePoint { Reserved, Checked }
#[cfg(test)]
struct ReservationPause { point: PausePoint, reached: oneshot::Sender<()>, resume: oneshot::Receiver<()> }
#[cfg(test)]
impl RealityCpuState {
    async fn pause_reservation(&self, point: PausePoint) {
        let gate = {
            let mut gate = self.reservation_pause.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if gate.as_ref().is_some_and(|gate| gate.point == point) { gate.take() } else { None }
        };
        if let Some(gate) = gate {
            let _ = gate.reached.send(());
            let _ = gate.resume.await;
        }
    }
}

enum PureJob {
    Authenticate { runtime: Arc<RealityServerRuntime>, parsed: ParsedClientHello,
        wire: OwnedClientWire, unix_time: Duration },
    Prepare { runtime: Arc<RealityServerRuntime>, authenticated: AuthenticatedRealityClient,
        wire: OwnedClientWire, lifetime: ConnectionLifetime },
    Build { prepared: PreparedAuthenticatedHandshake, shape: ServerHandshakeFlightShape,
        wire: OwnedClientWire },
    #[cfg(test)]
    Controlled { started: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>, panic: bool },
}

enum PureReply {
    Authenticated(Option<AuthenticatedRealityClient>, OwnedClientWire),
    Prepared(PreparedAuthenticatedHandshake, OwnedClientWire),
    Shaped(Box<ServerConnection>),
    #[cfg(test)]
    Controlled,
}

impl PureJob {
    fn execute(self) -> Result<PureReply, RuntimeError> {
        match self {
            Self::Authenticate { runtime, parsed, wire, unix_time } => {
                let authenticated = runtime.authenticate_at(&parsed, unix_time)?;
                Ok(PureReply::Authenticated(authenticated, wire))
            }
            Self::Prepare { runtime, authenticated, wire, lifetime } => {
                let prepared = runtime.prepare_authenticated(&authenticated, wire.as_slice(), &lifetime)?;
                let preview = prepared.preview_allocation();
                wire.state().preview(preview.wire_bytes, preview.wire_capacity);
                Ok(PureReply::Prepared(prepared, wire))
            }
            Self::Build { prepared, shape, wire } => {
                let encrypted_bytes = shape.encoded_record_lengths().sum();
                let connection = prepared.into_shaped_connection(shape, wire.as_slice())?;
                wire.state().shaped(encrypted_bytes);
                Ok(PureReply::Shaped(Box::new(connection)))
            }
            #[cfg(test)]
            Self::Controlled { started, release, panic } => {
                let _ = started.send(());
                assert!(!panic, "controlled pure CPU panic");
                release.recv().map_err(|_| unavailable("controlled CPU release dropped"))?;
                Ok(PureReply::Controlled)
            }
        }
    }
}

const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<PureJob>();
    assert_send::<PureReply>();
    assert_send::<RuntimeError>();
};

struct JobLease {
    state: Arc<RealityCpuState>,
    permit: Option<OwnedSemaphorePermit>,
    executing: bool,
}

impl JobLease {
    fn queued(state: &Arc<RealityCpuState>, permit: OwnedSemaphorePermit) -> Self {
        add_peak(&state.inflight, &state.inflight_peak);
        add_peak(&state.queued, &state.queue_peak);
        state.submitted.fetch_add(1, Ordering::AcqRel);
        Self { state: Arc::clone(state), permit: Some(permit), executing: false }
    }

    fn begin(&mut self) {
        self.executing = true;
        self.state.queued.fetch_sub(1, Ordering::AcqRel);
        add_peak(&self.state.active, &self.state.active_peak);
    }
}

impl Drop for JobLease {
    fn drop(&mut self) {
        if self.executing {
            self.state.active.fetch_sub(1, Ordering::AcqRel);
        } else {
            self.state.queued.fetch_sub(1, Ordering::AcqRel);
            self.state.skipped.fetch_add(1, Ordering::AcqRel);
        }
        self.state.finished.fetch_add(1, Ordering::AcqRel);
        self.state.inflight.fetch_sub(1, Ordering::AcqRel);
        // Gauge settlement precedes the actual permit return, including jobs
        // whose async caller disappeared while the pure operation ran.
        drop(self.permit.take());
    }
}

fn add_peak(current: &AtomicUsize, peak: &AtomicUsize) {
    let value = current.fetch_add(1, Ordering::AcqRel) + 1;
    peak.fetch_max(value, Ordering::AcqRel);
}

struct Job {
    operation: PureJob,
    budget: PhaseBudget,
    reply: oneshot::Sender<Result<PureReply, RuntimeError>>,
    lease: JobLease,
}

enum Command { Job(Box<Job>), Stop }

fn run_job(job: Job, state: &Arc<RealityCpuState>) {
    let Job { operation, budget, reply, mut lease } = job;
    let result = if reply.is_closed() || state.stop.is_cancelled() {
        drop(operation);
        Err(cancelled(&budget))
    } else if let Err(error) = budget.remaining_at(Instant::now()) {
        drop(operation);
        Err(error)
    } else {
        lease.begin();
        match catch_unwind(AssertUnwindSafe(|| operation.execute())) {
            Ok(Ok(output)) => match budget.remaining_at(Instant::now()) {
                Ok(_) => Ok(output),
                Err(error) => { drop(output); Err(error) }
            },
            Ok(Err(error)) => Err(error),
            Err(_) => {
                state.panics.fetch_add(1, Ordering::AcqRel);
                Err(unavailable("Reality pure CPU job panicked"))
            }
        }
    };
    if let Err(abandoned) = reply.send(result) {
        state.dropped_replies.fetch_add(1, Ordering::AcqRel);
        drop(abandoned);
    }
    drop(lease);
}

struct WorkerAlive(Arc<RealityCpuState>);
impl Drop for WorkerAlive {
    fn drop(&mut self) {
        self.0.worker_alive.fetch_sub(1, Ordering::AcqRel);
        if thread::panicking() { self.0.stop.cancel(); }
    }
}

fn worker(
    mut receiver: mpsc::Receiver<Command>,
    state: &Arc<RealityCpuState>,
    wake: &WorkerWake,
    started: &std::sync::mpsc::Sender<()>,
) {
    state.worker_alive.fetch_add(1, Ordering::AcqRel);
    let _alive = WorkerAlive(Arc::clone(state));
    let _ = started.send(());
    loop {
        if state.stop.is_cancelled() {
            {
                // Serializes close against the last stop check + publication.
                // No late Permit::send may retain a job in a receiverless queue.
                let _publication = state.publication.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                receiver.close();
            }
            while let Ok(command) = receiver.try_recv() {
                if let Command::Job(job) = command { run_job(*job, state); }
            }
            return;
        }
        match receiver.try_recv() {
            Ok(Command::Job(job)) => run_job(*job, state),
            // Stop must pass through the same locked close boundary as the
            // cancellation flag; an immediate implicit receiver drop could
            // race a publisher already holding the publication lock.
            Ok(Command::Stop) => {},
            Err(mpsc::error::TryRecvError::Disconnected) => return,
            Err(mpsc::error::TryRecvError::Empty) => wake.wait(&state.stop),
        }
    }
}

#[derive(Clone)]
pub struct RealityCpuHandle {
    senders: Arc<Vec<mpsc::Sender<Command>>>,
    slots: Arc<Semaphore>,
    state: Arc<RealityCpuState>,
    next_queue: Arc<AtomicUsize>,
    wakes: Arc<Vec<Arc<WorkerWake>>>,
}

impl RealityCpuHandle {
    async fn submit(&self, operation: PureJob, budget: &PhaseBudget) -> Result<PureReply, RuntimeError> {
        check(&self.state, budget)?;
        let slot = tokio::select! {
            biased;
            () = budget.cancellation().cancelled() => return Err(cancelled(budget)),
            () = self.state.stop.cancelled() => return Err(cancelled(budget)),
            () = tokio::time::sleep_until(budget.deadline().into()) => return Err(expired(budget)),
            slot = Arc::clone(&self.slots).acquire_owned() => if let Ok(slot) = slot { slot } else {
                check(&self.state, budget)?;
                return Err(unavailable("Reality CPU owner stopped"));
            },
        };
        let reservation = tokio::select! {
            biased;
            () = budget.cancellation().cancelled() => return Err(cancelled(budget)),
            () = self.state.stop.cancelled() => return Err(cancelled(budget)),
            () = tokio::time::sleep_until(budget.deadline().into()) => return Err(expired(budget)),
            reservation = reserve_on(&self.senders, &self.next_queue) => match reservation {
                Ok(reservation) => reservation,
                Err(error) => {
                    check(&self.state, budget)?;
                    return Err(error);
                }
            },
        };
        #[cfg(test)]
        self.state.pause_reservation(PausePoint::Reserved).await;
        check(&self.state, budget)?;
        #[cfg(test)]
        self.state.pause_reservation(PausePoint::Checked).await;
        let result = {
            let _publication = self.state.publication.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            check(&self.state, budget)?;
            let (reply, result) = oneshot::channel();
            reservation.send(Command::Job(Box::new(Job { operation, budget: budget.clone(), reply,
                lease: JobLease::queued(&self.state, slot) })));
            result
        };
        // Publish precedes notify. Notify holds the predicate lock, so a
        // signal between try_recv(empty) and wait cannot be lost.
        for wake in self.wakes.iter() { wake.signal(); }
        let result = tokio::select! {
            // A completed original error is preserved; a late success is
            // checked below against the unchanged absolute budget.
            biased;
            result = result => if let Ok(result) = result { result } else {
                check(&self.state, budget)?;
                return Err(unavailable("Reality CPU reply owner disappeared"));
            },
            () = budget.cancellation().cancelled() => return Err(cancelled(budget)),
            () = self.state.stop.cancelled() => return Err(cancelled(budget)),
            () = tokio::time::sleep_until(budget.deadline().into()) => return Err(expired(budget)),
        }?;
        check(&self.state, budget)?;
        Ok(result)
    }

    /// Authenticates one captured `ClientHello` on the bounded pure-CPU worker pool.
    ///
    /// # Errors
    /// Returns [`RuntimeError`] on cancellation, phase budget expiry, worker unavailability, or crypto failure.
    pub async fn authenticate(&self, runtime: Arc<RealityServerRuntime>, parsed: ParsedClientHello,
        wire: OwnedClientWire, unix_time: Duration, budget: &PhaseBudget)
        -> Result<(Option<AuthenticatedRealityClient>, OwnedClientWire), RuntimeError> {
        match self.submit(PureJob::Authenticate { runtime, parsed, wire, unix_time }, budget).await? {
            PureReply::Authenticated(authenticated, wire) => Ok((authenticated, wire)),
            _ => Err(unavailable("invalid Reality CPU authentication reply")),
        }
    }

    /// Prepares an authenticated Reality handshake preview on the pure-CPU worker pool.
    ///
    /// # Errors
    /// Returns [`RuntimeError`] on cancellation, phase budget expiry, worker unavailability, or preview failure.
    pub async fn prepare(&self, runtime: Arc<RealityServerRuntime>, authenticated: AuthenticatedRealityClient,
        wire: OwnedClientWire, lifetime: ConnectionLifetime, budget: &PhaseBudget)
        -> Result<(PreparedAuthenticatedHandshake, OwnedClientWire), RuntimeError> {
        match self.submit(PureJob::Prepare { runtime, authenticated, wire, lifetime }, budget).await? {
            PureReply::Prepared(prepared, wire) => Ok((prepared, wire)),
            _ => Err(unavailable("invalid Reality CPU preview reply")),
        }
    }

    /// Builds the shaped `ServerConnection` for an authenticated Reality session.
    ///
    /// # Errors
    /// Returns [`RuntimeError`] on cancellation, phase budget expiry, worker unavailability, or TLS build failure.
    pub async fn build(&self, prepared: PreparedAuthenticatedHandshake, shape: ServerHandshakeFlightShape,
        wire: OwnedClientWire, budget: &PhaseBudget) -> Result<ServerConnection, RuntimeError> {
        match self.submit(PureJob::Build { prepared, shape, wire }, budget).await? {
            PureReply::Shaped(connection) => Ok(*connection),
            _ => Err(unavailable("invalid Reality CPU shape reply")),
        }
    }
}

async fn reserve_on<'a>(senders: &'a [mpsc::Sender<Command>], next: &AtomicUsize)
    -> Result<mpsc::Permit<'a, Command>, RuntimeError> {
    let [first, second] = senders else {
        return Err(unavailable("Reality CPU queue configuration invalid"));
    };
    let index = next.fetch_add(1, Ordering::Relaxed) % CPU_WORKERS;
    let (preferred, fallback) = if index == 0 {
        (first, second)
    } else {
        (second, first)
    };
    tokio::select! {
        biased;
        permit = preferred.reserve() => permit.map_err(|_| unavailable("Reality CPU queue closed")),
        permit = fallback.reserve() => permit.map_err(|_| unavailable("Reality CPU queue closed")),
    }
}

fn check(state: &RealityCpuState, budget: &PhaseBudget) -> Result<(), RuntimeError> {
    budget.remaining_at(Instant::now())?;
    if state.stop.is_cancelled() { return Err(cancelled(budget)); }
    Ok(())
}

fn cancelled(budget: &PhaseBudget) -> RuntimeError {
    RuntimeError::Deadline(DeadlineError::Cancelled { phase: budget.phase() })
}

fn expired(budget: &PhaseBudget) -> RuntimeError {
    budget.remaining_at(Instant::now()).err()
        .unwrap_or_else(|| RuntimeError::Deadline(DeadlineError::PhaseExpired { phase: budget.phase() }))
}

fn unavailable(message: &'static str) -> RuntimeError {
    RuntimeError::Io { operation: "Reality pure CPU owner", source: io::Error::other(message) }
}

pub struct RealityCpuOwner {
    handle: RealityCpuHandle,
    workers: Vec<JoinHandle<()>>,
}

impl RealityCpuOwner {
    /// Starts the bounded Reality pure-CPU worker pool.
    ///
    /// # Errors
    /// Returns an I/O error if `capacity` is zero or if OS worker threads fail to spawn/start.
    pub fn start(capacity: usize, service_cancel: CancellationToken) -> io::Result<Self> {
        if capacity == 0 { return Err(io::Error::new(io::ErrorKind::InvalidInput, "Reality CPU capacity must be positive")); }
        let state = Arc::new(RealityCpuState::new(service_cancel));
        let capacities = [capacity.div_ceil(2).max(1), (capacity / 2).max(1)];
        let mut senders = Vec::with_capacity(CPU_WORKERS);
        let mut receivers = Vec::with_capacity(CPU_WORKERS);
        for slots in capacities {
            let (sender, receiver) = mpsc::channel(slots);
            senders.push(sender);
            receivers.push(receiver);
        }
        let mut owner = Self { handle: RealityCpuHandle { senders: Arc::new(senders),
            slots: Arc::new(Semaphore::new(capacity)), state: Arc::clone(&state),
            next_queue: Arc::new(AtomicUsize::new(0)),
            wakes: Arc::new((0..CPU_WORKERS).map(|_| Arc::new(WorkerWake::default())).collect()),
        }, workers: Vec::with_capacity(CPU_WORKERS) };
        let (started, notices) = std::sync::mpsc::channel();
        for (index, receiver) in receivers.into_iter().enumerate() {
            let state = Arc::clone(&state);
            let started = started.clone();
            let wake = Arc::clone(
                owner
                    .handle
                    .wakes
                    .get(index)
                    .ok_or_else(|| io::Error::other("Reality CPU wake slot missing"))?,
            );
            let worker = thread::Builder::new().name(format!("reality-pure-cpu-{index}"))
                .spawn(move || worker(receiver, &state, &wake, &started))?;
            owner.workers.push(worker);
        }
        drop(started);
        for _ in 0..CPU_WORKERS {
            notices.recv().map_err(|_| io::Error::other("Reality CPU worker did not start"))?;
        }
        Ok(owner)
    }

    #[must_use]
    pub fn handle(&self) -> RealityCpuHandle { self.handle.clone() }

    #[must_use]
    pub fn state(&self) -> Arc<RealityCpuState> { Arc::clone(&self.handle.state) }

    /// Stops admissions, signals all workers, joins them, and returns the final snapshot.
    ///
    /// # Errors
    /// Returns an I/O error if any CPU worker thread panicked.
    pub fn shutdown(mut self) -> io::Result<RealityCpuSnapshot> {
        self.stop_and_join()?;
        Ok(self.handle.state.snapshot())
    }

    fn stop_and_join(&mut self) -> io::Result<()> {
        if self.workers.is_empty() {
            return Ok(());
        }
        self.handle.state.stop.cancel();
        self.handle.slots.close();
        // A reserved mpsc slot may make an empty queue appear full. Stopping
        // therefore never depends on enqueuing a Stop message in that queue.
        for sender in self.handle.senders.iter() { let _ = sender.try_send(Command::Stop); }
        for wake in self.handle.wakes.iter() { wake.signal(); }
        let mut panicked = false;
        for worker in self.workers.drain(..) { panicked |= worker.join().is_err(); }
        if panicked { Err(io::Error::other("Reality CPU worker thread panicked")) } else { Ok(()) }
    }
}

impl Drop for RealityCpuOwner {
    fn drop(&mut self) { let _ = self.stop_and_join(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_reality_server_runtime::{FlightDeadlinePolicy, FlightPhase};

    fn budget() -> PhaseBudget {
        let policy = FlightDeadlinePolicy::new(Duration::from_secs(10), Duration::from_secs(1),
            Duration::from_secs(1), Duration::from_secs(1), Duration::from_secs(1),
            Duration::from_secs(1), Duration::from_millis(10)).unwrap();
        ConnectionLifetime::new_at(Instant::now(), policy, CancellationToken::new()).unwrap()
            .total_budget(FlightPhase::TargetDial)
    }

    #[tokio::test]
    async fn legacy_full_reserved_empty_queue_needs_second_stop_to_join() {
        // This is the preserved old blocking_recv + try_send(Stop) wait
        // algorithm, with no crypto and a bounded recovery instead of detach.
        let (sender, mut receiver) = mpsc::channel::<()>(1);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let (entered, entry) = oneshot::channel();
        let worker = thread::spawn(move || {
            let mut entered = Some(entered);
            loop {
                if worker_stop.load(Ordering::Acquire) { break; }
                if let Some(entered) = entered.take() { let _ = entered.send(()); }
                if receiver.blocking_recv().is_none() { break; }
            }
        });
        entry.await.unwrap();
        let reservation = sender.reserve().await.unwrap();
        let shutdown_sender = sender.clone();
        let (attempt, attempted) = oneshot::channel();
        let (joined, mut completion) = oneshot::channel();
        let shutdown = thread::spawn(move || {
            stop.store(true, Ordering::Release);
            let full = matches!(shutdown_sender.try_send(()), Err(mpsc::error::TrySendError::Full(())));
            let _ = attempt.send(full);
            let result = worker.join();
            let _ = joined.send(result.is_ok());
        });
        let full = attempted.await.unwrap();
        let early = tokio::time::timeout(Duration::from_millis(50), &mut completion).await;
        let stalled = early.is_err();
        // Always recover before assertions: dropping a reserved empty slot
        // alone supplies no receive wakeup; a second Stop does.
        drop(reservation);
        let rescue = sender.try_send(());
        let cleanup = match early {
            Ok(result) => Ok(result),
            Err(_) => tokio::time::timeout(Duration::from_secs(3), &mut completion).await,
        };
        shutdown.join().unwrap();
        assert!(full, "old Stop encountered a reserved but empty full queue");
        assert!(stalled, "old owner could not join before explicit recovery");
        assert!(rescue.is_ok());
        assert!(matches!(cleanup, Ok(Ok(true))));
        println!("legacy_reserved_empty_queue: stop_full=true join_before_recovery=false second_stop_recovered=true original_worker_joined=true");
    }

    async fn shutdown_with_reservation_pause(point: PausePoint) {
        let owner = RealityCpuOwner::start(1, CancellationToken::new()).unwrap();
        let state = owner.state();
        let handle = owner.handle();
        let (reached, notice) = oneshot::channel();
        let (resume, resumed) = oneshot::channel();
        *state.reservation_pause.lock().unwrap() = Some(ReservationPause { point, reached, resume: resumed });
        let submitter = handle.clone();
        let (started, _notice) = std::sync::mpsc::sync_channel(1);
        let (_release, released) = std::sync::mpsc::channel();
        let waiter = tokio::spawn(async move {
            submitter.submit(PureJob::Controlled { started, release: released, panic: false }, &budget()).await
        });
        notice.await.unwrap();
        let (joined, mut completion) = oneshot::channel();
        let shutdown = thread::spawn(move || { let _ = joined.send(owner.shutdown()); });
        let early = tokio::time::timeout(Duration::from_secs(1), &mut completion).await;
        let joined_while_paused = early.is_ok();
        // Cleanup runs even when the regression witness times out. It releases
        // the outstanding queue reservation before retrying all wake routes.
        let _ = resume.send(());
        let result = waiter.await;
        for sender in handle.senders.iter() { let _ = sender.try_send(Command::Stop); }
        for wake in handle.wakes.iter() { wake.signal(); }
        let final_result = match early {
            Ok(result) => Some(result),
            Err(_) => tokio::time::timeout(Duration::from_secs(3), &mut completion).await.ok(),
        };
        shutdown.join().unwrap();
        assert!(joined_while_paused, "real CPU owner must join while the submitter still retains reservation");
        assert!(matches!(result, Ok(Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. })))));
        assert!(matches!(final_result, Some(Ok(Ok(_)))));
        let final_state = state.snapshot();
        assert_eq!(final_state.worker_alive, 0);
        assert_eq!(final_state.queued, 0);
        assert_eq!(final_state.active, 0);
        assert_eq!(final_state.inflight, 0);
        assert_eq!(final_state.submitted, 0, "stop rejects all late publication even if handles survive");
    }

    #[tokio::test]
    async fn stop_joins_workers_with_reserved_empty_queue_and_waiter_paused() {
        shutdown_with_reservation_pause(PausePoint::Reserved).await;
    }

    #[tokio::test]
    async fn stop_rejects_check_before_stop_publish_after_stop_with_live_handle() {
        shutdown_with_reservation_pause(PausePoint::Checked).await;
    }

    #[tokio::test]
    async fn cancelled_waiter_keeps_real_job_slot_until_finish_and_join() {
        let owner = RealityCpuOwner::start(3, CancellationToken::new()).unwrap();
        let state = owner.state();
        let (started, entered) = std::sync::mpsc::sync_channel(3);
        let mut releases = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..3 {
            let (release, receiver) = std::sync::mpsc::channel();
            releases.push(release);
            let handle = owner.handle();
            let started = started.clone();
            tasks.push(tokio::spawn(async move {
                handle.submit(PureJob::Controlled { started, release: receiver, panic: false }, &budget()).await
            }));
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while state.snapshot().active != 2 || state.snapshot().queued != 1 { tokio::task::yield_now().await; }
        }).await.expect("two pure jobs must enter and third must queue");
        for _ in 0..2 {
            entered
                .recv_timeout(Duration::from_secs(3))
                .expect("two active pure jobs must signal entry");
        }
        assert!(
            entered.try_recv().is_err(),
            "third queued pure job must not enter before a worker is released"
        );
        tasks[0].abort();
        tokio::task::yield_now().await;
        let before = state.snapshot();
        assert_eq!(before.active, 2);
        assert_eq!(before.inflight, 3);
        for release in releases { let _ = release.send(()); }
        for task in tasks { let _ = task.await; }
        let final_state = owner.shutdown().unwrap();
        assert_eq!(final_state.worker_alive, 0);
        assert_eq!(final_state.inflight, 0);
        assert_eq!(final_state.active, 0);
        assert_eq!(final_state.queued, 0);
        assert_eq!(final_state.finished, final_state.submitted);
        assert!(final_state.dropped_replies >= 1);
        assert_eq!(final_state.inflight_peak, 3);
    }

    #[tokio::test]
    async fn pure_job_panic_has_typed_reply_and_worker_survives() {
        let owner = RealityCpuOwner::start(1, CancellationToken::new()).unwrap();
        let (started, _notice) = std::sync::mpsc::sync_channel(1);
        let (_release, receiver) = std::sync::mpsc::channel();
        let error = owner.handle().submit(PureJob::Controlled { started, release: receiver, panic: true }, &budget())
            .await.err().expect("controlled panic must return an error");
        assert!(matches!(error, RuntimeError::Io { .. }));
        assert_eq!(owner.state().snapshot().worker_alive, 2);
        let snapshot = owner.shutdown().unwrap();
        assert_eq!(snapshot.panics, 1);
        assert_eq!(snapshot.finished, 1);
        assert_eq!(snapshot.inflight, 0);
    }
}
