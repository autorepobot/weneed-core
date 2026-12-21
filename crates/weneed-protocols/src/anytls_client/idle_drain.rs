// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Release idle carriers while their owner's network lease is still valid.
//! This signal cannot open a stream, stop an active borrower, or join a task.

use super::{AnyTlsClient, AnyTlsClientInner, IdleClose, Kind, Phase, WriterOwner, observed};
use std::sync::Weak;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// A weak, generation-local handle. The pool owner retains final shutdown.
#[derive(Default)]
pub struct IdleDrain {
    clients: Vec<Weak<AnyTlsClientInner>>,
}

impl IdleDrain {
    pub(crate) fn new<'a>(clients: impl Iterator<Item = &'a AnyTlsClient>) -> Self {
        Self {
            clients: clients
                .map(|client| std::sync::Arc::downgrade(&client.inner))
                .collect(),
        }
    }

    /// Retire current idle sessions and those returned during the drain.
    pub fn begin(&self) {
        for client in self.clients.iter().filter_map(Weak::upgrade) {
            client.draining.store(true, Ordering::Release);
            let sessions = client
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .values()
                .cloned()
                .collect::<Vec<_>>();
            for session in sessions {
                // A newly published connection still belongs to its first dial.
                let claimed = {
                    let mut state = session.state();
                    state.idle_close == IdleClose::Eligible && state.claim_idle_close()
                };
                if claimed {
                    session.poison(Phase::Shutdown, Kind::Cancelled);
                }
            }
        }
    }

    /// Called only inside the host's existing monotonic drain deadline.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.clients.iter().filter_map(Weak::upgrade).any(|client| {
            !client
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        })
    }
}

impl WriterOwner {
    /// An idle claim excludes new borrows under the same admission lock.
    /// Finish the existing transport without reopening it or waiting for
    /// a peer alert. An aborted or partially submitted write never gets here.
    pub(super) async fn retire_idle(&mut self) {
        if !self.settings_sent
            || self.admission.is_some()
            || self.session.state().idle_close != IdleClose::Claimed
        {
            return;
        }
        let reason = self.session.failure(Phase::Shutdown);
        if !matches!(
            (reason.phase, reason.kind),
            (Phase::Shutdown, Kind::Cancelled)
        ) {
            return;
        }
        let close = observed(self.writer.shutdown(), &self.session.counters.shutdowns);
        let result = tokio::time::timeout(Duration::from_millis(250), close).await;
        match result {
            Ok(Ok(())) => return,
            // Revocation supersedes an idle drain. The transport enforced
            // that boundary without submitting another byte.
            Ok(Err(error))
                if error.get_ref().is_some_and(|cause| {
                    cause.is::<crate::vless_raw_state::NetworkPathLeaseInvalidated>()
                }) =>
            {
                return;
            }
            Ok(Err(_)) | Err(_) => {}
        }
        if let Some(client) = self.session.client.upgrade() {
            client
                .idle_shutdown_failures
                .fetch_add(1, Ordering::Release);
        }
    }
}
