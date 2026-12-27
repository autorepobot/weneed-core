// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The receiver of a logical request owns its end signal. A successful
//! upload write only reaches an intermediate buffer, and a completed
//! downlink is not evidence that the request has been consumed.

use crate::CancellationToken;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::time::Instant;

#[derive(Debug, Default)]
struct Consumption {
    consumed: AtomicU64,
    protocol_terminal: AtomicBool,
    trailing: AtomicBool,
    ended_at: OnceLock<Instant>,
    ended: CancellationToken,
}

/// One signal per application, shared with the HTTP request owner. Neither
/// observing it nor dropping a clone ever cancels the opposite direction.
#[derive(Clone, Debug, Default)]
pub struct UploadBoundary(Arc<Consumption>);

impl UploadBoundary {
    /// The inner protocol has positively identified its request terminal.
    /// A cancellation or reader drop alone must not trigger a suffix wait.
    pub fn protocol_finished(&self) {
        self.0.protocol_terminal.store(true, Ordering::Release);
        self.finish();
    }

    pub(crate) fn protocol_end(&self) -> Option<Instant> {
        self.ended_at()
            .filter(|_| self.0.protocol_terminal.load(Ordering::Acquire))
    }

    /// Count only bytes actually returned to the application protocol.
    pub fn consumed(&self, count: usize) {
        self.0.consumed.fetch_add(count as u64, Ordering::Relaxed);
    }

    /// Publish the first protocol terminal or loss of the final reader.
    pub fn finish(&self) {
        self.0.ended_at.get_or_init(Instant::now);
        self.0.ended.cancel();
    }

    /// Bytes followed a terminal within the same application read.
    pub fn reject_trailing(&self) {
        self.0.trailing.store(true, Ordering::Release);
        self.protocol_finished();
    }

    #[must_use]
    pub fn ended_at(&self) -> Option<Instant> {
        self.0.ended_at.get().copied()
    }

    pub async fn ended(&self) {
        self.0.ended.cancelled().await;
    }

    pub(crate) fn discarded(&self, submitted: u64) -> bool {
        self.ended_at().is_some()
            && (self.0.trailing.load(Ordering::Acquire)
                || self.0.consumed.load(Ordering::Acquire) != submitted)
    }
}
