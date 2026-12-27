// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Watch one concrete route bucket while its writer owns a datagram.
//! The pool's maximum idle is a separate lifetime for the whole session.

use super::{
    AdaptiveUdpNatPool, CancellationToken, DirectBucket, ProxyBucket, UdpDispatchError,
    UdpRouteBucket, duration_ns, proxy_bucket,
};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, MutexGuard};
use tokio::task::{JoinError, JoinSet};

// Retirements are uncommon and writer.close() has its own bounded grace.
// Cap concurrent cleanup even if many distinct routes expire together.
const MAX_RETIRING: usize = 16;

#[derive(Default)]
pub(super) struct Retiring(Mutex<JoinSet<()>>);

impl Retiring {
    fn record(pool: &AdaptiveUdpNatPool, result: &Result<(), JoinError>) {
        if result.is_err() {
            pool.counters
                .proxy_task_failures
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn reserve(
        &self,
        pool: &AdaptiveUdpNatPool,
    ) -> Result<MutexGuard<'_, JoinSet<()>>, UdpDispatchError> {
        let mut tasks = self.0.lock().await;
        while let Some(result) = tasks.try_join_next() {
            Self::record(pool, &result);
        }
        if tasks.len() >= MAX_RETIRING {
            // close() needs this lock to drain its tasks. Do not wait for
            // capacity past cancellation, even on another runtime.
            tokio::select! {
                biased;
                () = pool.cancelled() => {
                    return Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled));
                }
                Some(result) = tasks.join_next() => Self::record(pool, &result),
            }
        }
        Ok(tasks)
    }

    pub(super) async fn drain(&self, pool: &AdaptiveUdpNatPool) {
        let mut tasks = self.0.lock().await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !tasks.is_empty() {
            match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                Ok(Some(result)) => Self::record(pool, &result),
                Ok(None) => break,
                Err(_) => {
                    tasks.abort_all();
                    pool.counters
                        .proxy_close_timeouts
                        .fetch_add(1, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(super) enum Progress {
    Submitted,
    Idle,
}

pub(super) enum Slot<'a> {
    Direct(&'a Arc<DirectBucket>),
    Proxy(&'a Arc<ProxyBucket>),
}

impl Progress {
    // The pinned send must already be dropped. In particular a pending
    // direct bind may own the socket pool lock needed by close().
    pub(super) async fn finish(
        self,
        pool: &AdaptiveUdpNatPool,
        key: UdpRouteBucket,
        slot: Slot<'_>,
    ) -> Result<(), UdpDispatchError> {
        if self == Self::Submitted {
            return Ok(());
        }
        // Session idle may cancel this future at the very same deadline.
        // Transfer ownership without a suspension between removal and spawn.
        let mut tasks = pool.retiring.reserve(pool).await?;
        match slot {
            Slot::Direct(bucket) => {
                if detach(
                    pool,
                    &pool.direct_buckets,
                    key,
                    bucket,
                    bucket.bucket_last_active_handle(),
                )
                .await
                {
                    let bucket = Arc::clone(bucket);
                    tasks.spawn(async move { bucket.close().await });
                }
            }
            Slot::Proxy(bucket) => {
                if detach(
                    pool,
                    &pool.proxy_buckets,
                    key,
                    bucket,
                    bucket.bucket_last_active_handle(),
                )
                .await
                {
                    let bucket = Arc::clone(bucket);
                    tasks.spawn(async move {
                        proxy_bucket::close_associations(vec![bucket], None).await;
                    });
                }
            }
        }
        Err(UdpDispatchError::Dispatch(
            crate::TcpDispatchError::RouteDropped,
        ))
    }
}

// A packet can already be queued when an idle alarm fires. Remove the
// revoked generation before returning to the reader, even under backpressure.
// Concurrent eviction or a replacement must not lose its own activity clock.
async fn detach<T>(
    pool: &AdaptiveUdpNatPool,
    buckets: &tokio::sync::Mutex<HashMap<UdpRouteBucket, Arc<T>>>,
    key: UdpRouteBucket,
    expired: &Arc<T>,
    clock: Arc<AtomicU64>,
) -> bool {
    let mut slots = buckets.lock().await;
    if !slots
        .get(&key)
        .is_some_and(|current| Arc::ptr_eq(current, expired))
    {
        return false;
    }
    slots.remove(&key);
    {
        let mut idle = pool
            .session_idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if idle
            .bucket_idles
            .get(&key)
            .is_some_and(|(_, last)| Arc::ptr_eq(last, &clock))
        {
            idle.bucket_idles.remove(&key);
        }
    }
    pool.route_cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entries
        .retain(|_, plan| plan.as_ref().is_none_or(|route| route.bucket != key));
    true
}

pub(super) struct ActiveWrite<'a> {
    base: Instant,
    idle_ns: &'a AtomicU64,
    last_ns: &'a AtomicU64,
    cancel: &'a CancellationToken,
}

impl<'a> ActiveWrite<'a> {
    pub(super) const fn new(
        base: Instant,
        idle_ns: &'a AtomicU64,
        last_ns: &'a AtomicU64,
        cancel: &'a CancellationToken,
    ) -> Self {
        Self {
            base,
            idle_ns,
            last_ns,
            cancel,
        }
    }

    fn remaining(&self, now: u64) -> Option<Duration> {
        let idle = self.idle_ns.load(Ordering::Acquire);
        if idle == 0 {
            return None;
        }
        let last = self.last_ns.load(Ordering::Acquire);
        Some(Duration::from_nanos(
            idle.saturating_sub(now.saturating_sub(last)),
        ))
    }

    pub(super) async fn submit(
        self,
        drain: Option<&CancellationToken>,
        mut write: Pin<&mut impl Future<Output = Result<(), UdpDispatchError>>>,
    ) -> Result<Progress, UdpDispatchError> {
        let Some(drain) = drain else {
            return write.await.map(|()| Progress::Submitted);
        };
        loop {
            if drain.is_cancelled() {
                return write.await.map(|()| Progress::Submitted);
            }
            let Some(remaining) = self.remaining(duration_ns(self.base.elapsed())) else {
                return write.await.map(|()| Progress::Submitted);
            };
            if remaining.is_zero() {
                // Revoke the physical writer before dropping its receipt. A
                // later destination must never inherit this revoked handle.
                if drain.is_cancelled() {
                    return write.await.map(|()| Progress::Submitted);
                }
                self.cancel.cancel();
                weneed_transport_core::diag_observe::note_lifecycle_event(
                    "udp:bucket_idle",
                    || "abandoned a pending route write".to_owned(),
                );
                return Ok(Progress::Idle);
            }
            tokio::select! {
                biased;
                () = drain.cancelled() => return write.await.map(|()| Progress::Submitted),
                result = write.as_mut() => return result.map(|()| Progress::Submitted),
                // A reply from this bucket can renew its lease. A reply on
                // any other bucket must not move this clock.
                () = tokio::time::sleep(remaining) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
