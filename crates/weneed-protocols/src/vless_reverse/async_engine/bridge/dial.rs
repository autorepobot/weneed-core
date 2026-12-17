// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Supervise the number of established links separately from the number
//! of simultaneous dials. Reserve a worker before scheduling its task.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::OwnedSemaphorePermit;
use weneed_reality_server_flight::CancellationToken;

use super::{BridgePool, BridgeWorkerHandle};
use crate::vless_raw_state::RawSessionFacts;

struct Worker {
    pool: BridgePool,
    id: u64,
    cancel: CancellationToken,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel.cancel();
        let state = &self.pool.0;
        state
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
        state
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove_worker(self.id);
        state.drain_notify.notify_waiters();
        if !state.shutdown.is_cancelled() {
            state.dial_notify.notify_waiters();
        }
    }
}

impl Worker {
    fn reserve(pool: &BridgePool) -> Option<Self> {
        let state = &pool.0;
        let mut ledger = state
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.shutdown.is_cancelled() || ledger.deficit() == 0 {
            return None;
        }
        let id = ledger.register_connecting();
        let cancel = CancellationToken::new();
        state
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                id,
                BridgeWorkerHandle {
                    cancel: cancel.clone(),
                },
            );
        Some(Self {
            pool: pool.clone(),
            id,
            cancel,
        })
    }

    async fn dial(self, permit: OwnedSemaphorePermit) {
        let (endpoint, timeout) = {
            let current = self
                .pool
                .0
                .generation
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                Arc::clone(&current.endpoint),
                current
                    .targets
                    .establishment_timeout
                    .max(Duration::from_secs(10)),
            )
        };
        let facts = Arc::new(RawSessionFacts::new());
        let deadline = Instant::now() + timeout;
        let result = tokio::select! {
            biased;
            () = self.pool.0.shutdown.cancelled() => return,
            ready = endpoint.begin_reverse(deadline, &self.cancel, facts) => ready,
        };
        if let Ok(ready) = result {
            drop(permit);
            let work = self.pool.run_worker(self.id, self.cancel.clone(), ready.reader, ready.writer);
            #[cfg(feature = "transport-ws")]
            if let Some(maintenance) = ready.maintenance {
                tokio::select! {
                    () = work => {}
                    () = maintenance => {}
                }
            } else {
                work.await;
            }
            #[cfg(not(feature = "transport-ws"))]
            work.await;
            // A pooled carrier can cancel its driver on last endpoint drop.
            // Keep that owner for the full worker lifetime across handoff.
            drop(endpoint);
        } else {
            drop(endpoint);
            // Keep the failed slot reserved until its retry is due. A stop
            // interrupts the delay and releases both reservations immediately.
            self.wait_before_retry(self.pool.next_backoff_with_jitter())
                .await;
        }
    }

    async fn wait_before_retry(&self, delay_ms: u64) {
        tokio::select! {
            biased;
            () = self.pool.0.shutdown.cancelled() => {}
            () = self.cancel.cancelled() => {}
            () = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
        }
    }
}

impl BridgePool {
    pub(in crate::vless_reverse::async_engine) fn start_supervisor(&self) {
        let pool = self.clone();
        self.0.io_runtime.spawn_tracked(async move {
            loop {
                let notified = pool.0.dial_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if pool.0.shutdown.is_cancelled() {
                    break;
                }
                let deficit = pool
                    .0
                    .ledger
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .deficit();
                if deficit == 0 {
                    notified.await;
                    continue;
                }
                let Ok(permit) = Arc::clone(&pool.0.dial_semaphore).acquire_owned().await else {
                    break;
                };
                if let Some(worker) = Worker::reserve(&pool) {
                    pool.0.io_runtime.spawn_tracked(worker.dial(permit));
                }
            }
        });
    }

    fn next_backoff_with_jitter(&self) -> u64 {
        let base = self.reconnect_delay_ms();
        let max_ms = base.saturating_mul(16).clamp(1_000, 30_000);
        let cur = self
            .0
            .backoff_ms
            .load(Ordering::Acquire)
            .clamp(base, max_ms);
        self.0
            .backoff_ms
            .store(cur.saturating_mul(2).min(max_ms), Ordering::Release);
        let mut random = [0_u8; 1];
        if aws_lc_rs::rand::fill(&mut random).is_err() {
            return cur;
        }
        cur.saturating_add((cur / 4).saturating_mul(u64::from(random[0])) / 256)
    }

    fn reconnect_delay_ms(&self) -> u64 {
        self.0
            .plan
            .reconnect_interval_secs()
            .saturating_mul(1000)
            .clamp(100, 30_000)
    }

    pub(super) fn reset_backoff(&self) {
        self.0
            .backoff_ms
            .store(self.reconnect_delay_ms(), Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::test_bridge_pool;
    use super::*;
    use crate::vless_reverse::DrainTrigger;
    use crate::vless_reverse::async_engine::runtime::CloseBudget;

    #[test]
    fn stopping_a_pool_interrupts_an_in_progress_retry_and_drops_the_reservation() {
        let pool = test_bridge_pool(0);
        let worker = Worker::reserve(&pool).expect("reserve initial worker");
        assert!(Worker::reserve(&pool).is_none());
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        pool.0.io_runtime.spawn_tracked(async move {
            tx.send(()).expect("worker ready");
            worker.wait_before_retry(600_000).await;
        });
        let limit = Duration::from_secs(30);
        rx.recv_timeout(limit).expect("worker scheduled");
        let budget = CloseBudget {
            start: Instant::now(),
            limit,
            trigger: DrainTrigger::Shutdown {
                shutdown_drain_secs: 0,
            },
        };
        pool.begin_shutdown();
        let closed = pool.finish_shutdown(budget);
        assert!(closed.clean(), "{closed:?}");
        assert_eq!((closed.started, closed.finished), (1, 1));
        assert_eq!(
            pool.0.ledger.lock().expect("worker ledger").all_ids(),
            [] as [u64; 0]
        );
        assert!(pool.0.workers.lock().expect("worker registry").is_empty());
        assert!(Worker::reserve(&pool).is_none());
    }
}
