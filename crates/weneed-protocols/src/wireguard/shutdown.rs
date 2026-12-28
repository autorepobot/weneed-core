// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One monotonic budget for endpoint workers, the device and its stack.
//! Keep task handles in their owner until joined so a cancelled drain can resume.

use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
#[cfg(feature = "experimental-vless-raw-async")]
use tokio::task::JoinSet;

pub(super) struct Shutdown {
    started: Instant,
    limit: Duration,
    clean: bool,
}

impl Shutdown {
    pub(super) fn new(limit: Duration) -> Self {
        Self {
            started: Instant::now(),
            limit,
            clean: true,
        }
    }

    pub(super) fn clean(&self) -> bool {
        self.clean
    }

    fn remaining(&self) -> Duration {
        self.limit.saturating_sub(self.started.elapsed())
    }

    pub(super) async fn join(&mut self, slot: &mut Option<JoinHandle<()>>) {
        if let Some(task) = slot {
            if let Ok(result) = tokio::time::timeout(self.remaining(), &mut *task).await {
                self.clean &= result.is_ok();
            } else {
                self.clean = false;
                task.abort();
                drop(task.await);
            }
            *slot = None;
        }
    }

    pub(super) async fn stop_helpers(&mut self, tasks: &mut Vec<JoinHandle<()>>) {
        for task in &*tasks {
            task.abort();
        }
        while let Some(task) = tasks.last_mut() {
            if let Err(error) = task.await {
                self.clean &= error.is_cancelled();
            }
            tasks.pop();
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) async fn drain(&mut self, tasks: &mut JoinSet<bool>) {
        let result = tokio::time::timeout(self.remaining(), async {
            while let Some(joined) = tasks.join_next().await {
                self.clean &= matches!(joined, Ok(true));
            }
        })
        .await;
        if result.is_err() {
            self.clean = false;
            tasks.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn interrupted_drain_keeps_the_actor_joinable() {
        let (release, released) = tokio::sync::oneshot::channel();
        let mut slot = Some(tokio::spawn(async {
            released.await.expect("release actor");
        }));
        let mut shutdown = Shutdown::new(Duration::from_secs(30));
        let joined = tokio::select! {
            biased;
            () = shutdown.join(&mut slot) => true,
            () = std::future::ready(()) => false,
        };
        assert!(!joined, "actor ended without release");
        assert!(slot.is_some());
        release.send(()).expect("actor still waiting");
        shutdown.join(&mut slot).await;
        assert!(slot.is_none());
        assert!(shutdown.clean());
    }

    #[tokio::test]
    async fn exhausted_budget_aborts_and_joins_instead_of_detaching() {
        let released = std::sync::Arc::new(());
        let held = std::sync::Arc::clone(&released);
        let mut slot = Some(tokio::spawn(async move {
            std::future::pending::<()>().await;
            drop(held);
        }));
        let mut shutdown = Shutdown::new(Duration::ZERO);
        shutdown.join(&mut slot).await;
        assert!(!shutdown.clean());
        assert!(slot.is_none());
        assert_eq!(std::sync::Arc::strong_count(&released), 1);
    }
}
