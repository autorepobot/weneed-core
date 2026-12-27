// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Use one verdict for opportunistic collection and explicit shutdown.
//! A cancellation is expected only if we requested the abort for that task.

use std::collections::HashMap;
use std::io;
use std::time::Instant;
use tokio::task::{AbortHandle, Id, JoinError, JoinSet};

#[derive(Default)]
pub(super) struct UdpDrivers {
    tasks: JoinSet<io::Result<()>>,
    // A present handle means the task has not been forcibly stopped by us.
    owners: HashMap<Id, Option<AbortHandle>>,
    failed: bool,
}

impl UdpDrivers {
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.tasks.len()
    }

    fn collect(&mut self, outcome: Result<(Id, io::Result<()>), JoinError>) {
        match outcome {
            Ok((id, result)) => {
                self.failed |= self.owners.remove(&id).is_none() || result.is_err();
            }
            Err(error) => {
                let requested = matches!(self.owners.remove(&error.id()), Some(None));
                self.failed |= !requested || !error.is_cancelled();
            }
        }
    }

    fn collect_ready(&mut self) {
        while let Some(result) = self.tasks.try_join_next_with_id() {
            self.collect(result);
        }
    }

    pub(super) fn spawn(&mut self, worker: impl Future<Output = io::Result<()>> + Send + 'static) {
        self.collect_ready();
        let task = self.tasks.spawn(worker);
        self.owners.insert(task.id(), Some(task));
    }

    fn abort_remaining(&mut self) {
        self.collect_ready();
        for owner in self.owners.values_mut() {
            if let Some(handle) = owner
                && !handle.is_finished()
            {
                handle.abort();
                *owner = None;
            }
        }
    }

    pub(super) async fn join(&mut self, deadline: Instant) -> bool {
        while !self.tasks.is_empty() {
            match tokio::time::timeout_at(deadline.into(), self.tasks.join_next_with_id()).await {
                Ok(Some(result)) => self.collect(result),
                Ok(None) => break,
                Err(_) => {
                    // Keep unfinished handles for a later poll on a live runtime.
                    self.abort_remaining();
                    return false;
                }
            }
        }
        !self.failed && self.owners.is_empty()
    }
}
