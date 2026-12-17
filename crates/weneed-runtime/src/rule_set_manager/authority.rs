// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! File checks and network fetches can outlive the configuration that
//! initiated them. Only publication is serialized with generation handoff.

use std::sync::Arc;
use tokio::sync::{Mutex, MutexGuard, OwnedMutexGuard, TryLockError};
use weneed_reality_server_flight::CancellationToken;

#[derive(Clone)]
pub(crate) struct UpdateLease {
    writer: Arc<Mutex<()>>,
    stop: CancellationToken,
}

pub(crate) struct PausedUpdates {
    _writer: OwnedMutexGuard<()>,
    stop: CancellationToken,
}

impl UpdateLease {
    pub(super) fn new() -> Self {
        Self {
            writer: Arc::new(Mutex::new(())),
            stop: CancellationToken::new(),
        }
    }

    pub(super) fn worker_stop(&self) -> CancellationToken {
        self.stop.clone()
    }

    pub(super) async fn publish(&self) -> MutexGuard<'_, ()> {
        self.writer.lock().await
    }

    // The host never waits for disk I/O under its reload lock. If a
    // publication already began, callers can retry without a partial switch.
    pub(crate) fn suspend(&self) -> Result<PausedUpdates, TryLockError> {
        Ok(PausedUpdates {
            _writer: Arc::clone(&self.writer).try_lock_owned()?,
            stop: self.stop.clone(),
        })
    }
}

impl PausedUpdates {
    // An aborted handoff drops the permit without cancellation and the
    // original generation can apply its pending result.
    pub(crate) fn retire(self) {
        self.stop.cancel();
    }
}
