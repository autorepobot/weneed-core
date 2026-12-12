// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded per-question singleflight coalescing with decoupled waiter deadlines,
//! dynamic worker deadline extension, active-waiter cancellation isolation, and
//! per-flight cache-write tracking.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use tokio::sync::watch;
use tokio::task::AbortHandle;
use weneed_reality_server_flight::CancellationToken;

use super::{CacheKey, LookupFailure, ParsedDnsResponse, health, lock_recover};

pub(super) type Answer = Result<(ParsedDnsResponse, Instant), LookupFailure>;

#[derive(Default)]
pub(super) struct Queries {
    active: Mutex<HashMap<CacheKey, Weak<Query>>>,
}

pub(super) struct Query {
    key: CacheKey,
    owner: Weak<Queries>,
    result: watch::Receiver<Option<Arc<Answer>>>,
    worker: AbortHandle,
    stop: watch::Sender<bool>,
    worker_deadline: watch::Sender<Instant>,
    background_refresh: AtomicBool,
    cache_writers: AtomicUsize,
    evidence: Arc<health::PathEvidence>,
}

/// Handle passed to the spawned upstream exchange so it respects dynamic deadline
/// extensions when a longer-deadline waiter joins mid-flight.
#[derive(Clone)]
pub(super) struct FlightDeadline {
    rx: watch::Receiver<Instant>,
}

impl FlightDeadline {
    #[must_use]
    pub(super) fn current(&self) -> Instant {
        *self.rx.borrow()
    }

    pub(super) async fn wait(&mut self) {
        loop {
            let target = *self.rx.borrow_and_update();
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(target.into()) => {
                    if *self.rx.borrow() <= target {
                        return;
                    }
                }
                changed = self.rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

/// RAII token tracking an individual cache-eligible waiter on a coalesced flight.
pub(super) struct CacheWriterPermit<'a> {
    query: &'a Query,
    committed: bool,
}

impl CacheWriterPermit<'_> {
    pub(super) fn keep_for_commit(mut self) -> bool {
        self.committed = true;
        true
    }
}

impl Drop for CacheWriterPermit<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self
                .query
                .cache_writers
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
        }
    }
}

impl Queries {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self {
            active: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn join_with_options<F, T>(
        self: &Arc<Self>,
        key: &CacheKey,
        caller_deadline: Instant,
        allow_cache_write: bool,
        background_refresh: bool,
        exchange: F,
    ) -> Arc<Query>
    where
        F: FnOnce(Arc<health::PathEvidence>, watch::Receiver<bool>, FlightDeadline) -> T,
        T: Future<Output = Answer> + Send + 'static,
    {
        let mut active = lock_recover(&self.active);
        let previous = active.get(key).and_then(Weak::upgrade);
        if let Some(query) = previous.as_ref()
            && query.result.borrow().is_none()
        {
            if allow_cache_write {
                query.cache_writers.fetch_add(1, Ordering::AcqRel);
            }
            if background_refresh {
                query.background_refresh.store(true, Ordering::Release);
            }
            query.extend_deadline(caller_deadline);
            return Arc::clone(query);
        }

        let (answer, result) = watch::channel(None);
        let (stop, stop_rx) = watch::channel(false);
        let (worker_deadline, deadline_rx) = watch::channel(caller_deadline);
        let evidence = Arc::new(health::PathEvidence::default());
        let flight_deadline = FlightDeadline { rx: deadline_rx };
        let exchange = exchange(Arc::clone(&evidence), stop_rx, flight_deadline);
        let worker = tokio::spawn(async move {
            let _ = answer.send_replace(Some(Arc::new(exchange.await)));
        });
        let query = Arc::new(Query {
            key: key.clone(),
            owner: Arc::downgrade(self),
            result,
            worker: worker.abort_handle(),
            stop,
            worker_deadline,
            background_refresh: AtomicBool::new(background_refresh),
            cache_writers: AtomicUsize::new(usize::from(allow_cache_write)),
            evidence,
        });
        active.insert(key.clone(), Arc::downgrade(&query));
        drop(active);
        drop(previous);
        query
    }
}

impl Query {
    pub(super) fn has_started(&self) -> bool {
        self.evidence.has_started()
    }

    pub(super) fn extend_deadline(&self, candidate: Instant) {
        self.worker_deadline.send_if_modified(|current| {
            if candidate > *current {
                *current = candidate;
                true
            } else {
                false
            }
        });
    }

    pub(super) fn register_cache_permit(&self, allow_cache_write: bool) -> Option<CacheWriterPermit<'_>> {
        allow_cache_write.then_some(CacheWriterPermit {
            query: self,
            committed: false,
        })
    }

    pub(super) fn any_active_cache_writer(&self) -> bool {
        self.cache_writers.load(Ordering::Acquire) > 0
    }

    pub(super) async fn answer(
        &self,
        deadline: Instant,
        mut cancellation: watch::Receiver<bool>,
        network_cancellation: &CancellationToken,
    ) -> Result<Arc<Answer>, LookupFailure> {
        if *cancellation.borrow() || network_cancellation.is_cancelled() {
            return Err(LookupFailure::Cancelled);
        }
        let mut result = self.result.clone();
        tokio::select! {
            biased;
            _ = cancellation.changed() => Err(LookupFailure::Cancelled),
            () = network_cancellation.cancelled() => Err(LookupFailure::Cancelled),
            () = tokio::time::sleep_until(deadline.into()) => Err(LookupFailure::DeadlineExceeded),
            answer = result.wait_for(Option::is_some) => answer
                .ok()
                .and_then(|guard| guard.as_ref().map(Arc::clone))
                .ok_or(LookupFailure::OwnerClosed),
        }
    }
}

impl Drop for Query {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            let mut active = lock_recover(&owner.active);
            if active
                .get(&self.key)
                .is_some_and(|current| std::ptr::eq(current.as_ptr(), self))
            {
                active.remove(&self.key);
            }
        }
        if !self.background_refresh.load(Ordering::Acquire) {
            let _ = self.stop.send(true);
            self.worker.abort();
        }
    }
}
