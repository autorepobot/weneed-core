// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded host socket preparation. Only the caller registers or publishes a reply.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use weneed_reality_server_flight::CancellationToken;

use super::client::Dial;
use weneed_quic_transport::runtime::Counters;
use weneed_platform_net::platform_network::PreparedUdpSocket;
use crate::{PlatformNetworkError, PlatformNetworkPurpose};

const MAX_WORKERS: usize = 2;

pub(super) struct Workers {
    pub(super) queue: Arc<Queue>,
    threads: Vec<JoinHandle<()>>,
    counters: Arc<Counters>,
}

pub(super) struct Queue {
    slots: Arc<Semaphore>,
    state: Mutex<QueueState>,
    ready: Condvar,
}

#[derive(Default)]
struct QueueState {
    closed: bool,
    jobs: VecDeque<Job>,
    running: [Option<CancellationToken>; MAX_WORKERS],
}

type Prepare = Box<dyn FnOnce() -> Result<PreparedUdpSocket, PlatformNetworkError> + Send>;

struct Job {
    prepare: Prepare,
    reply: oneshot::Sender<Result<PreparedUdpSocket, PlatformNetworkError>>,
    cancel: CancellationToken,
    // In-flight jobs keep their slot after a cancelled caller quits waiting.
    _permit: OwnedSemaphorePermit,
}

impl Workers {
    pub(super) fn start(capacity: usize, counters: Arc<Counters>) -> io::Result<Self> {
        let mut workers = Self {
            queue: Arc::new(Queue {
                slots: Arc::new(Semaphore::new(capacity)),
                state: Mutex::default(),
                ready: Condvar::new(),
            }),
            threads: Vec::new(),
            counters,
        };
        for index in 0..capacity.min(MAX_WORKERS) {
            let queue = Arc::clone(&workers.queue);
            let counters = Arc::clone(&workers.counters);
            match thread::Builder::new()
                .name("weneed-quic-udp-prepare".to_owned())
                .spawn(move || worker(&queue, &counters, index))
            {
                Ok(handle) => {
                    workers.counters.record_worker_start();
                    workers.threads.push(handle);
                }
                Err(error) => {
                    // Startup has not published the queue to any caller.
                    workers.queue.close();
                    while let Some(handle) = workers.threads.pop() {
                        workers.join(handle);
                    }
                    return Err(error);
                }
            }
        }
        Ok(workers)
    }

    pub(super) fn close(&self) {
        self.queue.close();
    }

    pub(super) async fn join_with_budget(&mut self, deadline: Instant) {
        let mut budget = Some(deadline);
        while !self.threads.is_empty() {
            let now = Instant::now();
            if budget.is_some_and(|deadline| now >= deadline) {
                self.counters.record_worker_expiry();
                budget = None;
            }
            while let Some(index) = self.threads.iter().position(JoinHandle::is_finished) {
                let handle = self.threads.swap_remove(index);
                self.join(handle);
            }
            if self.threads.is_empty() {
                return;
            }
            // Match the Core host contract: a running synchronous callback
            // remains owned even when it takes longer than the stop budget.
            let next_poll = now + Duration::from_millis(1);
            tokio::time::sleep_until(budget.map_or(next_poll, |end| next_poll.min(end)).into())
                .await;
        }
    }

    fn join(&self, handle: JoinHandle<()>) {
        if handle.join().is_err() {
            self.counters.record_task_failure();
        }
        self.counters.record_worker_join();
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        self.close();
        // Explicit shutdown owns and waits for all workers. The emergency
        // unwind path must not block the async thread that released the registry.
        if tokio::runtime::Handle::try_current().is_ok()
            && self.threads.iter().any(|handle| !handle.is_finished())
        {
            let handles = std::mem::take(&mut self.threads);
            let counters = Arc::clone(&self.counters);
            if let Err(error) = thread::Builder::new()
                .name("quic-worker-reaper".to_owned())
                .spawn(move || {
                    for handle in handles {
                        if handle.join().is_err() {
                            counters.record_task_failure();
                        }
                        counters.record_worker_join();
                    }
                })
            {
                // The prepare queue is already closed; workers still exit.
                self.counters.record_task_failure();
                eprintln!("unable to start QUIC worker reaper: {error}");
            }
            return;
        }
        while let Some(handle) = self.threads.pop() {
            self.join(handle);
        }
    }
}

impl Queue {
    async fn submit(
        &self,
        prepare: Prepare,
        cancel: CancellationToken,
    ) -> Result<PreparedUdpSocket, PlatformNetworkError> {
        let slot = Arc::clone(&self.slots)
            .acquire_owned()
            .await
            .map_err(|_| PlatformNetworkError::Cancelled)?;
        let (reply, response) = oneshot::channel();
        {
            let mut state = self.lock();
            if state.closed {
                return Err(PlatformNetworkError::Cancelled);
            }
            state.jobs.push_back(Job {
                prepare,
                reply,
                cancel,
                _permit: slot,
            });
            self.ready.notify_one();
        }
        response
            .await
            .map_err(|_| PlatformNetworkError::Cancelled)?
    }

    pub(super) async fn prepare(
        &self,
        dial: &Dial<'_>,
        purpose: PlatformNetworkPurpose,
        shared: bool,
    ) -> Result<PreparedUdpSocket, PlatformNetworkError> {
        self.prepare_target(dial, dial.remote, purpose, shared).await
    }

    pub(super) async fn prepare_target(
        &self,
        dial: &Dial<'_>,
        remote: SocketAddr,
        purpose: PlatformNetworkPurpose,
        shared: bool,
    ) -> Result<PreparedUdpSocket, PlatformNetworkError> {
        self.prepare_parts(
            dial.platform.clone(),
            remote,
            dial.source,
            dial.deadline,
            dial.scope,
            purpose,
            shared,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal worker submission forwards platform, target, source, deadline, scope, purpose, and sharing mode"
    )]
    pub(super) async fn prepare_parts(
        &self,
        platform: crate::PlatformNetwork,
        remote: SocketAddr,
        source: Option<std::net::IpAddr>,
        deadline: Instant,
        scope: Option<crate::ResolverScope>,
        purpose: PlatformNetworkPurpose,
        shared: bool,
    ) -> Result<PreparedUdpSocket, PlatformNetworkError> {
        let stop = CancellationToken::new();
        let mut guard = CancelPending(Some(stop.clone()));
        let cancel = stop.clone();
        let prepared = self
            .submit(
                Box::new(move || {
                    #[cfg(feature = "transport-xhttp-h3")]
                    if shared {
                        return platform.prepare_shared_quic_udp(
                            purpose, remote, source, deadline, &stop, scope,
                        );
                    }
                    #[cfg(not(feature = "transport-xhttp-h3"))]
                    let _ = shared;
                    platform.prepare_quic_udp(purpose, remote, source, deadline, &stop, scope)
                }),
                cancel,
            )
            .await;
        // The prepared socket carries the token through Tokio registration.
        guard.0 = None;
        prepared
    }

    fn lock(&self) -> MutexGuard<'_, QueueState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        for running in state.running.iter().flatten() {
            running.cancel();
        }
        state.jobs.clear();
        self.slots.close();
        self.ready.notify_all();
    }

    fn next(&self, index: usize) -> Option<Job> {
        let mut state = self
            .ready
            .wait_while(self.lock(), |s| !s.closed && s.jobs.is_empty())
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let job = state.jobs.pop_front()?;
        if let Some(slot) = state.running.get_mut(index) {
            *slot = Some(job.cancel.clone());
        }
        Some(job)
    }
}

fn worker(queue: &Queue, counters: &Counters, index: usize) {
    while let Some(job) = queue.next(index) {
        if !job.reply.is_closed() {
            let result = catch_unwind(AssertUnwindSafe(job.prepare)).unwrap_or_else(|_| {
                counters.record_task_failure();
                Err(PlatformNetworkError::Finalize {
                    kind: io::ErrorKind::Other.into(),
                })
            });
            let _ = job.reply.send(result);
        }
        if let Some(slot) = queue.lock().running.get_mut(index) {
            *slot = None;
        }
    }
}

struct CancelPending(Option<CancellationToken>);

impl Drop for CancelPending {
    fn drop(&mut self) {
        if let Some(stop) = &self.0 {
            stop.cancel();
        }
    }
}
