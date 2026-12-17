// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ordered response and tunnel IO form one operation. A carrier that needs
//! maintenance can supply its driver without retaining the original frontend.
use super::ReverseIoRuntime;
use std::pin::Pin;
use std::sync::Arc;
pub(crate) type WorkerFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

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
