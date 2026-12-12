// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{SocksSessionError, SocksSessionTermination};
use std::io;
use std::net::SocketAddr;
use std::sync::{Condvar, Mutex};
use std::time::Instant;

#[derive(Clone, Copy, Debug)]
pub struct SyncSessionCompletion {
    pub inbound_index: usize,
    pub accepted_sequence: usize,
    pub peer: SocketAddr,
    pub completed_at: Instant,
    pub terminal: Option<Result<SocksSessionTermination, SocksSessionError>>,
    pub panicked: bool,
}

#[derive(Default)]
struct State {
    first: Option<SyncSessionCompletion>,
    overflow: bool,
}

// One bounded observed C1 session per prepared Core. No global lookup,
// credentials, dispatcher replacement, polling loop or extra thread.
#[derive(Default)]
pub struct SyncSessionCompletionProbe {
    state: Mutex<State>,
    changed: Condvar,
}
impl SyncSessionCompletionProbe {
    pub fn record(&self, completion: SyncSessionCompletion) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.first.is_some() {
            state.overflow = true;
        } else {
            state.first = Some(completion);
        }
        self.changed.notify_all();
    }
    /// Waits for the completion event matching `peer` before `deadline`.
    ///
    /// # Errors
    ///
    /// Returns an error if multiple completions overflow the probe, a different peer completes,
    /// or the completion arrives after `deadline`.
    pub fn wait_peer(
        &self,
        peer: SocketAddr,
        deadline: Instant,
    ) -> io::Result<SyncSessionCompletion> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if state.overflow {
                return Err(io::Error::other("Sync completion probe overflow"));
            }
            if let Some(completed) = state.first {
                if completed.peer != peer {
                    return Err(io::Error::other("Sync completion peer mismatch"));
                }
                if completed.completed_at > deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Sync completion arrived after original IO deadline",
                    ));
                }
                return Ok(completed);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "original Sync completion was not published",
                ));
            }
            state = self
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }
}
