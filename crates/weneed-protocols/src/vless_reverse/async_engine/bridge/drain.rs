// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A runtime drain can outlive its last read. Supervise the complete IO
//! pair, including a writer blocked on the last queued frame.
use super::{BridgePool, CancellationToken, wait_optional_deadline};

impl BridgePool {
    async fn drain_expired(&self, worker: u64) {
        if self.0.drain_timeout_secs == 0 {
            return std::future::pending().await;
        }
        loop {
            let changed = self.0.drain_notify.wake.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.is_worker_draining(worker) {
                wait_optional_deadline(self.runtime_drain_deadline(worker)).await;
                return;
            }
            changed.await;
        }
    }

    pub(super) async fn supervise_io(
        &self,
        worker: u64,
        cancel: &CancellationToken,
        work: impl Future<Output = ()>,
    ) {
        tokio::pin!(work);
        tokio::select! {
            biased;
            () = &mut work => {}
            () = self.drain_expired(worker) => {
                cancel.cancel();
                work.await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{WorkerWriteHalf, run_bridge_write_loop, tests::test_bridge_pool};
    use super::*;
    use crate::vless_reverse::async_engine::payload::end_frame;
    use std::time::{Duration, Instant};
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn stalled_last_frame_is_cancelled_after_reader_finishes() {
        let pool = test_bridge_pool(1);
        let worker = pool.0.ledger.lock().expect("ledger").register_active();
        let cancel = CancellationToken::new();
        let (writer, mut peer) = tokio::io::duplex(1);
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(end_frame(7, 0)).expect("queue END");
        drop(tx);
        let work = run_bridge_write_loop(
            WorkerWriteHalf::Plain {
                io: Box::pin(writer),
                carrier_write_budget: None,
            },
            rx,
            cancel.clone(),
        );
        let io = pool.supervise_io(worker, &cancel, work);
        tokio::pin!(io);
        tokio::time::timeout(Duration::from_secs(20), async {
            use tokio::io::AsyncReadExt;
            tokio::select! {
                biased;
                () = &mut io => panic!("writer exited without sending END"),
                byte = peer.read_u8() => { byte.expect("first frame byte"); }
            }
            {
                let mut ledger = pool.0.ledger.lock().expect("ledger");
                ledger.begin_drain(worker);
                let now = Instant::now();
                ledger.workers[0].drain_started_at =
                    Some(now.checked_sub(Duration::from_secs(2)).unwrap_or(now));
            }
            pool.0.drain_notify.notify_waiters();
            io.await;
            assert!(cancel.is_cancelled());
        })
        .await
        .expect("expired drain must interrupt the final write");
    }
}
