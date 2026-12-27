// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The connection owner can opt in to sending the last streaming response
//! and closing the write direction in one operation. Only the outer owner
//! observes the peer afterwards.

use super::{CancellationToken, H1ServerConnectionEnd};
use std::io;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use tokio::time::Instant;

#[cfg(test)]
#[path = "../unit_tests/xhttp_h1_submission.rs"]
mod tests;

pub struct H1StreamShutdown {
    budget: Duration,
    result: Option<io::Result<Instant>>,
}

impl H1StreamShutdown {
    #[must_use]
    pub const fn new(budget: Duration) -> Self {
        Self { budget, result: None }
    }

    /// None leaves shutdown to the caller. A submitted end carries the
    /// original deadline for observing the peer or the first local error.
    #[must_use]
    pub fn into_result(self) -> Option<io::Result<Instant>> {
        self.result
    }

    pub(super) async fn submit(
        &mut self,
        io: &mut (dyn AsyncWrite + Unpin + Send),
        lifetime: impl Into<super::lifetime::BodyLifetime>,
        forced: &CancellationToken,
    ) -> Result<(), H1ServerConnectionEnd> {
        if self.result.is_some() {
            return Err(H1ServerConnectionEnd::Io);
        }
        // A concurrent response abort can drop this future while the
        // writer is pending. Never retry a partially submitted terminal.
        self.result = Some(Err(io::ErrorKind::Interrupted.into()));
        let now = Instant::now();
        let (limit, limit_end) = match lifetime.into() {
            super::lifetime::BodyLifetime::Connection(at) => (Instant::from_std(at), H1ServerConnectionEnd::MaxLifetime),
            super::lifetime::BodyLifetime::Session { write_limit } => (
                now.checked_add(write_limit).ok_or(H1ServerConnectionEnd::StreamingAborted)?,
                H1ServerConnectionEnd::StreamingAborted,
            ),
        };
        let deadline = now.checked_add(self.budget).map_or(limit, |at| at.min(limit));
        let result = tokio::select! {
            biased;
            () = forced.cancelled() => return Err(H1ServerConnectionEnd::Cancelled),
            () = tokio::time::sleep_until(deadline) => {
                self.result = Some(Err(io::ErrorKind::TimedOut.into()));
                return Err(if deadline == limit { limit_end } else { H1ServerConnectionEnd::Io });
            }
            shutdown = io.shutdown() => shutdown,
        };
        let outcome = result.as_ref().copied().map_err(|_| H1ServerConnectionEnd::Io);
        self.result = Some(result.map(|()| deadline));
        outcome
    }
}
