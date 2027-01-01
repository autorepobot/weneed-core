// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Track the deadline of a pending bind or write, but publish its session
//! policy and cached route only if the datagram might have been submitted.

use super::{
    AdaptiveUdpNatPool, BucketKey, LogicalDestKey, RouteCacheState, ServerUdpRoutePlan,
    SessionIdleState, UdpDispatchError, duration_ns, forwarding::Selection,
};
use crate::udp_hooks::destinations;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;
use weneed_reality_server_flight::CancellationToken;

pub(super) struct Timer {
    pub(super) clock: Arc<AtomicU64>,
    pub(super) idle: Option<Duration>,
    // Zero marks a live bucket. Cancellations cannot undo a sibling's commit.
    opening: usize,
}

impl SessionIdleState {
    pub(super) fn effective(&self) -> Option<Duration> {
        let mut live = self
            .bucket_idles
            .values()
            .filter(|timer| timer.opening == 0);
        let Some(first) = live.next() else {
            return self.last_effective_idle.unwrap_or(self.default_idle);
        };
        live.try_fold(first.idle?, |limit, timer| Some(limit.max(timer.idle?)))
    }

    pub(super) fn remaining(&self, now_ns: u64) -> Option<Duration> {
        self.bucket_idles
            .values()
            .filter_map(|timer| {
                let elapsed = now_ns.saturating_sub(timer.clock.load(Ordering::Acquire));
                Some(timer.idle?.saturating_sub(Duration::from_nanos(elapsed)))
            })
            .min()
    }

    pub(super) fn retire(&mut self, key: BucketKey, clock: &Arc<AtomicU64>) {
        if self
            .bucket_idles
            .get(&key)
            .is_some_and(|slot| Arc::ptr_eq(&slot.clock, clock))
        {
            self.bucket_idles.remove(&key);
        }
    }
}

struct CacheEntry {
    state: Arc<Mutex<RouteCacheState>>,
    epoch: u64,
    key: (LogicalDestKey, u64),
    plan: ServerUdpRoutePlan,
}

struct Publication {
    state: Arc<Mutex<SessionIdleState>>,
    key: BucketKey,
    clock: Arc<AtomicU64>,
    idle: Option<Duration>,
    cache: Option<CacheEntry>,
    cancel: CancellationToken,
    submitted: bool,
}

impl Drop for Publication {
    fn drop(&mut self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(timer) = state.bucket_idles.get_mut(&self.key) else {
            return;
        };
        if !Arc::ptr_eq(&timer.clock, &self.clock) {
            return;
        }
        if !self.submitted || self.cancel.is_cancelled() {
            if timer.opening > 1 {
                timer.opening -= 1;
            } else if timer.opening == 1 {
                state.bucket_idles.remove(&self.key);
            }
            return;
        }
        timer.opening = 0;
        timer.idle = self.idle;
        state.last_effective_idle = Some(self.idle);
        if let Some(entry) = self.cache.take() {
            let mut cache = entry
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !self.cancel.is_cancelled() && cache.epoch == entry.epoch {
                cache.remember(entry.key, Some(entry.plan));
            }
        }
    }
}

#[must_use]
pub(super) struct Admission {
    destination: destinations::Admission,
    policy: Option<Box<Publication>>,
}

impl From<destinations::Admission> for Admission {
    fn from(destination: destinations::Admission) -> Self {
        Self {
            destination,
            policy: None,
        }
    }
}

impl Admission {
    pub(super) fn pending(&self) -> bool {
        self.policy.is_some() || self.destination.pending()
    }

    pub(super) fn commit(mut self) {
        if let Some(policy) = &mut self.policy {
            policy.submitted = true;
        }
        self.destination.commit();
    }
}

impl AdaptiveUdpNatPool {
    pub(super) fn register_route(
        &self,
        key: BucketKey,
        idle: Option<Duration>,
        clock: Arc<AtomicU64>,
        selection: &Selection<'_>,
        destination: destinations::Admission,
    ) -> Result<Admission, UdpDispatchError> {
        let mut state = self
            .session_idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = state.last_effective_idle;
        if let Some(timer) = state.bucket_idles.get_mut(&key)
            && Arc::ptr_eq(&timer.clock, &clock)
        {
            if timer.opening != 0 {
                timer.opening = timer
                    .opening
                    .checked_add(1)
                    .ok_or(UdpDispatchError::MappingCapacity)?;
            } else if selection.uncached_epoch.is_none()
                && timer.idle == idle
                && previous == Some(idle)
            {
                return Ok(destination.into());
            }
        } else {
            // An empty cached bucket may be retried long after the last failed bind.
            clock.fetch_max(duration_ns(self.created_at.elapsed()), Ordering::Release);
            state.bucket_idles.insert(
                key,
                Timer {
                    clock: Arc::clone(&clock),
                    idle,
                    opening: 1,
                },
            );
        }
        drop(state);
        let cache = selection.uncached_epoch.map(|epoch| CacheEntry {
            state: Arc::clone(&self.route_cache),
            epoch,
            key: (selection.logical.clone(), key.generation.alias),
            plan: selection.plan.clone(),
        });
        Ok(Admission {
            destination,
            policy: Some(Box::new(Publication {
                state: Arc::clone(&self.session_idle),
                key,
                clock,
                idle,
                cache,
                cancel: self.cancel.clone(),
                submitted: false,
            })),
        })
    }
}
