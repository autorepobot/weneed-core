// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One bounded pure-handshake executor; it never owns a socket or a relay.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use tokio::sync::{mpsc, oneshot};
use weneed_config_adapter::CoreConfigPlan;

use crate::{SocksHandshake, SocksHandshakeError, SocksHandshakeStep};

type AuthReply = io::Result<(
    SocksHandshake,
    Result<SocksHandshakeStep, SocksHandshakeError>,
)>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SocksAsyncAuthSnapshot {
    pub worker_alive: usize,
    pub queue_capacity: usize,
    pub queued: usize,
    pub queue_peak: usize,
    pub active: usize,
    pub active_peak: usize,
    pub submitted: usize,
    pub finished: usize,
    pub skipped: usize,
    pub dropped_replies: usize,
    pub panics: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SocksAsyncAuthReport {
    pub snapshot: SocksAsyncAuthSnapshot,
    pub join_duration: Duration,
    pub join_panicked: bool,
}

struct AuthState {
    stop: CancellationToken,
    capacity: usize,
    worker_alive: AtomicUsize,
    queued: AtomicUsize,
    queue_peak: AtomicUsize,
    active: AtomicUsize,
    active_peak: AtomicUsize,
    submitted: AtomicUsize,
    finished: AtomicUsize,
    skipped: AtomicUsize,
    dropped_replies: AtomicUsize,
    panics: AtomicUsize,
}

impl AuthState {
    fn snapshot(&self) -> SocksAsyncAuthSnapshot {
        SocksAsyncAuthSnapshot {
            worker_alive: self.worker_alive.load(Ordering::Acquire),
            queue_capacity: self.capacity,
            queued: self.queued.load(Ordering::Acquire),
            queue_peak: self.queue_peak.load(Ordering::Acquire),
            active: self.active.load(Ordering::Acquire),
            active_peak: self.active_peak.load(Ordering::Acquire),
            submitted: self.submitted.load(Ordering::Acquire),
            finished: self.finished.load(Ordering::Acquire),
            skipped: self.skipped.load(Ordering::Acquire),
            dropped_replies: self.dropped_replies.load(Ordering::Acquire),
            panics: self.panics.load(Ordering::Acquire),
        }
    }
}

struct AuthJobLease {
    state: Arc<AuthState>,
    executing: bool,
}

impl AuthJobLease {
    fn queued(state: &Arc<AuthState>) -> Self {
        state.submitted.fetch_add(1, Ordering::AcqRel);
        let queued = state.queued.fetch_add(1, Ordering::AcqRel) + 1;
        state.queue_peak.fetch_max(queued, Ordering::AcqRel);
        Self {
            state: Arc::clone(state),
            executing: false,
        }
    }

    fn begin(&mut self) {
        self.state.queued.fetch_sub(1, Ordering::AcqRel);
        let active = self.state.active.fetch_add(1, Ordering::AcqRel) + 1;
        self.state.active_peak.fetch_max(active, Ordering::AcqRel);
        self.executing = true;
    }
}

impl Drop for AuthJobLease {
    fn drop(&mut self) {
        if self.executing {
            self.state.active.fetch_sub(1, Ordering::AcqRel);
        } else {
            self.state.queued.fetch_sub(1, Ordering::AcqRel);
        }
        self.state.finished.fetch_add(1, Ordering::AcqRel);
    }
}

struct AuthJob {
    machine: SocksHandshake,
    deadline: Instant,
    cancellation: CancellationToken,
    reply: oneshot::Sender<AuthReply>,
    lease: AuthJobLease,
}

enum AuthCommand {
    Advance(AuthJob),
    Stop,
}

#[derive(Clone)]
pub struct SocksAsyncAuthHandle {
    sender: mpsc::Sender<AuthCommand>,
    state: Arc<AuthState>,
}

pub struct SocksAsyncAuthObserver(std::sync::Weak<AuthState>);
impl SocksAsyncAuthObserver {
    #[must_use]
    pub fn snapshot(&self) -> Option<SocksAsyncAuthSnapshot> {
        self.0.upgrade().map(|state| state.snapshot())
    }
}

impl SocksAsyncAuthHandle {
    #[must_use]
    pub fn observer(&self) -> SocksAsyncAuthObserver {
        SocksAsyncAuthObserver(Arc::downgrade(&self.state))
    }
    #[must_use]
    pub fn snapshot(&self) -> SocksAsyncAuthSnapshot {
        self.state.snapshot()
    }

    /// Submits a SOCKS handshake state machine step to the bounded auth executor thread.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if cancelled, the deadline expires, the executor is stopped, or the
    /// worker thread panics.
    pub async fn advance(
        &self,
        machine: SocksHandshake,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> AuthReply {
        check_auth_lifetime(&self.state, deadline, cancellation)?;
        let limit = tokio::time::Instant::from_std(deadline);
        let permit = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(auth_cancelled()),
            () = self.state.stop.cancelled() => return Err(auth_cancelled()),
            () = tokio::time::sleep_until(limit) => return Err(auth_deadline()),
            permit = self.sender.reserve() => permit.map_err(|_| auth_unavailable())?,
        };
        check_auth_lifetime(&self.state, deadline, cancellation)?;
        let (reply, result) = oneshot::channel();
        permit.send(AuthCommand::Advance(AuthJob {
            machine,
            deadline,
            cancellation: cancellation.clone(),
            reply,
            lease: AuthJobLease::queued(&self.state),
        }));
        // Dropping this waiter leaves the zeroizing machine in the worker's
        // bounded ownership. It is never retransmitted or reconstructed.
        tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(auth_cancelled()),
            () = self.state.stop.cancelled() => Err(auth_cancelled()),
            () = tokio::time::sleep_until(limit) => Err(auth_deadline()),
            result = result => result.map_err(|_| auth_unavailable())?,
        }
    }
}

/// Constructed and joined by the dedicated external Core native owner.
pub struct SocksAsyncAuthOwner {
    handle: SocksAsyncAuthHandle,
    worker: Option<JoinHandle<()>>,
}

impl SocksAsyncAuthOwner {
    /// Spawns the bounded SOCKS authentication worker thread for `inbound_index`.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if `capacity` is out of bounds (`1..=4096`), `inbound_index` does
    /// not name a SOCKS inbound, or spawning the OS worker thread fails.
    pub fn start(
        config: Arc<CoreConfigPlan>,
        inbound_index: usize,
        capacity: usize,
    ) -> io::Result<Self> {
        if capacity == 0
            || capacity > 4096
            || config
                .inbounds()
                .get(inbound_index)
                .and_then(|inbound| inbound.socks())
                .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid bounded SOCKS authentication owner",
            ));
        }
        let (sender, receiver) = mpsc::channel(capacity);
        let state = Arc::new(AuthState {
            stop: CancellationToken::new(),
            capacity,
            worker_alive: AtomicUsize::new(1),
            queued: AtomicUsize::new(0),
            queue_peak: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            active_peak: AtomicUsize::new(0),
            submitted: AtomicUsize::new(0),
            finished: AtomicUsize::new(0),
            skipped: AtomicUsize::new(0),
            dropped_replies: AtomicUsize::new(0),
            panics: AtomicUsize::new(0),
        });
        let owned_state = Arc::clone(&state);
        let worker = thread::Builder::new()
            .name("weneed-socks-auth".to_owned())
            .spawn(move || auth_worker(receiver, &config, inbound_index, &owned_state))?;
        Ok(Self {
            handle: SocksAsyncAuthHandle { sender, state },
            worker: Some(worker),
        })
    }

    #[must_use]
    pub fn handle(&self) -> SocksAsyncAuthHandle {
        self.handle.clone()
    }

    pub fn shutdown(&mut self) -> SocksAsyncAuthReport {
        let started = Instant::now();
        self.handle.state.stop.cancel();
        let mut join_panicked = false;
        if let Some(worker) = self.worker.take() {
            // This runs outside Tokio. A Stop command releases the owner even
            // when a caller retains another handle after frontend retirement.
            let _closed = self.handle.sender.blocking_send(AuthCommand::Stop);
            join_panicked = worker.join().is_err();
            self.handle.state.worker_alive.store(0, Ordering::Release);
        }
        SocksAsyncAuthReport {
            snapshot: self.handle.snapshot(),
            join_duration: started.elapsed(),
            join_panicked,
        }
    }
}

impl Drop for SocksAsyncAuthOwner {
    fn drop(&mut self) {
        let _report = self.shutdown();
    }
}

fn auth_worker(
    mut receiver: mpsc::Receiver<AuthCommand>,
    config: &CoreConfigPlan,
    inbound_index: usize,
    state: &Arc<AuthState>,
) {
    let Some(plan) = config
        .inbounds()
        .get(inbound_index)
        .and_then(|inbound| inbound.socks())
    else {
        drop(receiver);
        state.worker_alive.store(0, Ordering::Release);
        return;
    };
    while let Some(command) = receiver.blocking_recv() {
        let AuthCommand::Advance(mut job) = command else {
            break;
        };
        job.lease.begin();
        let result = match check_auth_lifetime(state, job.deadline, &job.cancellation) {
            Err(error) => {
                state.skipped.fetch_add(1, Ordering::AcqRel);
                Err(error)
            }
            Ok(()) if job.reply.is_closed() => {
                state.skipped.fetch_add(1, Ordering::AcqRel);
                Err(auth_cancelled())
            }
            Ok(()) => match catch_unwind(AssertUnwindSafe(|| job.machine.advance(plan))) {
                Ok(step) => Ok((job.machine, step)),
                Err(_payload) => {
                    state.panics.fetch_add(1, Ordering::AcqRel);
                    Err(io::Error::other("SOCKS authentication executor panicked"))
                }
            },
        };
        if job.reply.send(result).is_err() {
            state.dropped_replies.fetch_add(1, Ordering::AcqRel);
        }
        // job.lease returns active accounting; any unclaimed machine or
        // response is dropped/zeroized on this owner, including panic paths.
    }
    drop(receiver);
    state.worker_alive.store(0, Ordering::Release);
}

fn check_auth_lifetime(
    state: &AuthState,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> io::Result<()> {
    if state.stop.is_cancelled() || cancellation.is_cancelled() {
        return Err(auth_cancelled());
    }
    if Instant::now() >= deadline {
        return Err(auth_deadline());
    }
    Ok(())
}
fn auth_cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "SOCKS authentication cancelled")
}
fn auth_deadline() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "SOCKS authentication establishment deadline",
    )
}
fn auth_unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "SOCKS authentication executor unavailable",
    )
}
