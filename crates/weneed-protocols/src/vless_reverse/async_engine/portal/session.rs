// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ordered response and tunnel IO form one operation. A carrier that needs
//! maintenance can supply its driver without retaining the original frontend.
use super::{PortalPool, ReverseIoRuntime, Substreams};
use std::pin::Pin;
use std::sync::Arc;
use weneed_reality_server_flight::CancellationToken;
pub(crate) type WorkerFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Constructed synchronously with worker publication. The runtime may drop
/// its future before the first poll (or while supervising the carrier).
pub(super) struct Registration {
    pub pool: PortalPool,
    pub id: u64,
    pub cancel: CancellationToken,
    pub streams: Arc<Substreams>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.cancel.cancel();
        let inner = &self.pool.0;
        // Match the publication order and exclude a concurrent claim before
        // detaching the final substreams. Wake their waiters outside the locks.
        {
            let mut ledger = inner
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inner
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.id);
            ledger.remove_worker(self.id);
        }
        self.streams.disconnect();
        inner.drain_notify.notify_waiters();
        inner.active_notify.notify_waiters();
    }
}

pub(crate) struct PortalSession {
    owner: Arc<ReverseIoRuntime>,
    work: WorkerFuture,
}

impl PortalSession {
    pub(super) fn new(
        owner: Arc<ReverseIoRuntime>,
        work: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        Self {
            owner,
            work: Box::pin(work),
        }
    }

    pub(crate) fn dispatch(self, carrier: Option<&mut Option<Self>>) {
        if let Some(transfer) = carrier {
            *transfer = Some(self);
        } else {
            self.owner.spawn_tracked(self.work);
        }
    }

    #[cfg(any(
        feature = "transport-ws",
        feature = "transport-grpc",
        feature = "transport-legacy-http"
    ))]
    pub(crate) fn supervise<F: Future<Output = ()> + Send + 'static>(
        self,
        driver: impl FnOnce(WorkerFuture) -> F,
    ) {
        self.owner.spawn_tracked(driver(self.work));
    }
}
