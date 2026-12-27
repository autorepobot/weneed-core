// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Retain unfinished joins across cancellation, timeouts and subsequent shutdowns.

use std::time::Instant;
use tokio::task::JoinHandle;

pub(super) struct ClientWorkers {
    handles: Vec<JoinHandle<()>>,
    aborting: bool,
    failed: bool,
}

impl ClientWorkers {
    pub(super) const fn new(handles: Vec<JoinHandle<()>>) -> Self {
        Self {
            handles,
            aborting: false,
            failed: false,
        }
    }

    pub(super) fn push(&mut self, task: JoinHandle<()>) {
        self.handles.push(task);
    }

    fn abort_remaining(&mut self) {
        self.aborting = true;
        for task in &self.handles {
            task.abort();
        }
    }

    pub(super) async fn join(&mut self, deadline: Option<Instant>) -> bool {
        while let Some(task) = self.handles.last_mut() {
            // Never remove a pending handle, even when the joining caller goes
            // away. Abort is only a request and may need another runtime poll.
            let result = if let Some(limit) = deadline {
                let Ok(result) = tokio::time::timeout_at(limit.into(), task).await else {
                    self.abort_remaining();
                    return false;
                };
                result
            } else {
                task.await
            };
            if let Err(err) = result {
                self.failed |= !self.aborting || !err.is_cancelled();
            }
            self.handles.pop();
        }
        !self.failed
    }

    #[cfg(test)]
    pub(super) fn count(&self) -> usize {
        self.handles.len()
    }
}

impl Drop for ClientWorkers {
    fn drop(&mut self) {
        self.abort_remaining();
    }
}
