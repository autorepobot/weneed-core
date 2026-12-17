// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A transport generation owns every TCP detour from the dial through the
//! final relay. The caller may release its future on another runtime.

use std::future::Future;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use tokio::task::JoinSet;

use crate::PlatformNetworkError;

#[derive(Default)]
struct Active {
    workers: JoinSet<()>,
    failed: bool,
}

pub(crate) struct Relays {
    owner: OnceLock<Handle>,
    active: Mutex<Option<Active>>,
    finished: OnceLock<bool>,
}

impl Relays {
    pub(crate) fn new() -> Self {
        Self {
            owner: OnceLock::new(),
            active: Mutex::new(Some(Active::default())),
            finished: OnceLock::new(),
        }
    }

    pub(super) fn bind(&self, runtime: &Handle) -> std::io::Result<()> {
        if self.owner.get_or_init(|| runtime.clone()).id() != runtime.id() {
            return Err(std::io::Error::other("detour runtime already bound"));
        }
        Ok(())
    }

    pub(crate) fn spawn(
        &self,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), PlatformNetworkError> {
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard.as_mut().ok_or(PlatformNetworkError::Cancelled)?;
        while let Some(result) = active.workers.try_join_next() {
            active.failed |= result.is_err();
        }
        // Standalone dispatchers can be used without starting a host. Their
        // owner still tracks and retires the work on the calling runtime.
        if let Some(runtime) = self.owner.get() {
            active.workers.spawn_on(task, runtime);
        } else {
            let runtime = Handle::try_current().map_err(|_| PlatformNetworkError::Cancelled)?;
            active.workers.spawn_on(task, &runtime);
        }
        Ok(())
    }

    pub(crate) async fn finish(&self, started: Instant, limit: Duration) -> bool {
        // Close admission before moving the handles to the single shutdown
        // owner. No lock spans an await, even for nested detours.
        let active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let Some(mut active) = active else {
            return self.finished.get().copied().unwrap_or(false);
        };
        while !active.workers.is_empty() {
            let remaining = limit.saturating_sub(started.elapsed());
            match tokio::time::timeout(remaining, active.workers.join_next()).await {
                Ok(Some(result)) => active.failed |= result.is_err(),
                Ok(None) => break,
                Err(_) => {
                    // Abort, then reap; dropping a JoinSet alone does not prove
                    // that a relay released its socket or transport leases.
                    active.workers.shutdown().await;
                    return *self.finished.get_or_init(|| false);
                }
            }
        }
        *self.finished.get_or_init(|| !active.failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn timeout_reaps_aborted_relays_before_returning() {
        let relays = Relays::new();
        let (done, mut ended) = tokio::sync::oneshot::channel::<()>();
        let (ready, started) = tokio::sync::oneshot::channel();
        relays.spawn(async move {
            let _done = done;
            ready.send(()).expect("signal relay is running");
            std::future::pending::<()>().await;
        }).expect("register relay");
        started.await.expect("relay started");
        assert!(!relays.finish(Instant::now(), Duration::ZERO).await);
        assert!(matches!(ended.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Closed)));

    }
}
