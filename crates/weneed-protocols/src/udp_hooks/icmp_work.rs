// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A routed echo owns its admission through native work that can outlive the
//! async caller. Unrelated probes retain their own dispatch and timeout rules.
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use weneed_platform_net::connection_budget::icmp::IcmpBudget;
use weneed_reality_server_flight::CancellationToken;

type Reply = io::Result<Option<Vec<u8>>>;

pub(crate) struct Supervisor {
    endpoint: CancellationToken,
    parent: CancellationToken,
    retiring: CancellationToken,
    budget: Arc<IcmpBudget>,
}

impl Supervisor {
    pub(crate) fn new(
        endpoint: &CancellationToken,
        parent: &CancellationToken,
        retiring: &CancellationToken,
        budget: Arc<IcmpBudget>,
    ) -> Arc<Self> {
        Arc::new(Self {
            endpoint: endpoint.clone(),
            parent: parent.clone(),
            retiring: retiring.clone(),
            budget,
        })
    }

    pub(crate) fn scope<G, F>(
        self: &Arc<Self>,
        token: CancellationToken,
        owner: Arc<G>,
        work: F,
    ) -> impl Future<Output = F::Output> + use<G, F>
    where
        G: Send + Sync + 'static,
        F: Future,
    {
        CURRENT.scope(
            Admission {
                token,
                supervisor: Arc::clone(self),
                _owner: owner,
            },
            work,
        )
    }
}

#[derive(Clone)]
struct Admission {
    token: CancellationToken,
    supervisor: Arc<Supervisor>,
    _owner: Arc<dyn Send + Sync>,
}

tokio::task_local! {
    static CURRENT: Admission;
}

impl Admission {
    // Do not inherit a permit for a probe that happens to be polled in
    // the same task. Only clones of the admitted flow's token qualify.
    fn matching(token: &CancellationToken) -> Option<Self> {
        CURRENT
            .try_with(|active| active.token.same_authority(token).then(|| active.clone()))
            .ok()
            .flatten()
    }

    fn revoked(&self) -> bool {
        self.token.is_cancelled()
            || self.supervisor.endpoint.is_cancelled()
            || self.supervisor.parent.is_cancelled()
            || self.supervisor.retiring.is_cancelled()
    }

    async fn revoked_signal(&self) {
        tokio::select! {
            () = self.token.cancelled() => {}
            () = self.supervisor.endpoint.cancelled() => {}
            () = self.supervisor.parent.cancelled() => {}
            () = self.supervisor.retiring.cancelled() => {}
        }
    }
}

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "ICMP cancelled")
}

/// Recheck immediately before entering the platform implementation, including
/// after a namespace switch. Queue time consumes the original deadline.
pub struct SendWindow {
    admission: Admission,
    abandoned: AtomicBool,
    deadline: Instant,
}

impl SendWindow {
    /// Returns no duration after expiry.
    ///
    /// # Errors
    /// Returns an interruption when the flow or its submitter has retired.
    pub fn remaining(&self) -> io::Result<Option<Duration>> {
        if self.abandoned.load(Ordering::Acquire) || self.admission.revoked() {
            return Err(cancelled());
        }
        Ok(self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero()))
    }
}

struct Request<F> {
    // Drop captured native resources before returning the last permit.
    send: F,
    window: SendWindow,
}

struct Waiter<F> {
    request: Arc<Request<F>>,
    job: JoinHandle<Reply>,
}

impl<F> Drop for Waiter<F> {
    fn drop(&mut self) {
        // A queued job only has a Weak reference. Returning from cancellation
        // can therefore release the payload and permit even on a saturated
        // blocking pool. A job that entered the OS retains its strong owner.
        self.request.window.abandoned.store(true, Ordering::Release);
        self.job.abort();
    }
}

/// Execute a direct echo outside the async runtime's worker threads. Dropping
/// the wait never joins a native call on the cancellation or shutdown path.
///
/// # Errors
/// Propagates cancellation, worker failure and platform errors.
pub async fn blocking_echo<F>(token: &CancellationToken, deadline: Instant, send: F) -> Reply
where
    F: Fn(Option<&SendWindow>) -> Reply + Send + Sync + 'static,
{
    let Some(admission) = Admission::matching(token) else {
        let job = tokio::task::spawn_blocking(move || send(None));
        return tokio::select! {
            biased;
            () = token.cancelled() => Err(cancelled()),
            reply = job => reply.map_err(io::Error::other)?,
        };
    };
    // Do not build up abandoned jobs behind a blocked worker. Wait within
    // the existing deadline. A queued job keeps only its submission ticket
    // and a weak reference; the active work permit tracks the actual send.
    if admission.revoked() {
        return Err(cancelled());
    }
    let ticket = tokio::select! {
        biased;
        acquired = admission.supervisor.budget.reserve_submission() => acquired.map_err(io::Error::other)?,
        () = admission.revoked_signal() => return Err(cancelled()),
        () = tokio::time::sleep_until(deadline.into()) => return Ok(None),
    };
    let request = Arc::new(Request {
        send,
        window: SendWindow {
            admission,
            abandoned: AtomicBool::new(false),
            deadline,
        },
    });
    if request.window.remaining()?.is_none() {
        return Ok(None);
    }
    let queued = Arc::downgrade(&request);
    let job = tokio::task::spawn_blocking(move || {
        drop(ticket);
        let active = queued.upgrade().ok_or_else(cancelled)?;
        if active.window.remaining()?.is_none() {
            return Ok(None);
        }
        (active.send)(Some(&active.window))
    });
    let mut waiter = Waiter { request, job };
    tokio::select! {
        biased;
        () = waiter.request.window.admission.revoked_signal() => Err(cancelled()),
        () = tokio::time::sleep_until(deadline.into()) => Ok(None),
        reply = &mut waiter.job => {
            if waiter.request.window.remaining()?.is_none() {
                return Ok(None);
            }
            reply.map_err(io::Error::other)?
        }
    }
}

#[cfg(test)]
mod tests;
