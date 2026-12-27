// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The receiver of a logical request owns its end signal. A successful
//! upload write only reaches an intermediate buffer, and a completed
//! downlink is not evidence that the request has been consumed.

use crate::CancellationToken;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use tokio::time::Instant;

#[cfg(test)]
#[path = "unit_tests/xhttp_response_end.rs"]
mod xhttp_response_end;

#[derive(Debug, Default)]
struct Consumption {
    consumed: AtomicU64,
    protocol_terminal: AtomicBool,
    trailing: AtomicBool,
    packets: OnceLock<Weak<dyn PacketReceipt>>,
    packet_idle: OnceLock<std::time::Duration>,
    ended_at: OnceLock<Instant>,
    ended: CancellationToken,
    response: ResponseEnd,
}

/// The transport's admission lock defines the order of an arriving POST
/// and the parser's terminal. The receipt must not keep the session alive.
pub(crate) trait PacketReceipt: Send + Sync {
    fn admitted_bytes(&self) -> u64;
}

/// The handler may drop its writer before returning the application error.
/// A real half-close can release the download independently. Only a framed
/// stream-one request that has already ended needs its HTTP suffix checked.
#[derive(Debug, Default)]
struct ResponseEnd {
    queued: AtomicBool,
    application: OnceLock<CancellationToken>,
    request: OnceLock<CancellationToken>,
    submitted: OnceLock<u64>,
    failed: AtomicBool,
    aborted: CancellationToken,
}

/// One signal per application, shared with the HTTP request owner. Neither
/// observing it nor dropping a clone ever cancels the opposite direction.
#[derive(Clone, Debug, Default)]
pub struct UploadBoundary(Arc<Consumption>);

impl UploadBoundary {
    pub(crate) fn track_packets(&self, receipt: Weak<dyn PacketReceipt>) {
        self.0.packets.get_or_init(|| receipt);
    }

    pub(crate) fn arm_packet_idle(&self, duration: std::time::Duration) {
        self.0.packet_idle.get_or_init(|| duration);
    }

    /// Published only after the GET has finished and the packet inbox has
    /// armed its own deadline. A streaming POST never owns this timer.
    #[must_use]
    pub fn packet_upload_idle(&self) -> Option<std::time::Duration> {
        self.0.packet_idle.get().copied()
    }

    pub(crate) fn no_more_submissions(&self) -> bool {
        self.0.protocol_terminal.load(Ordering::Acquire) || self.ended_at().is_some()
    }

    /// Arm before publishing into the dispatcher. A transport stop can
    /// race the receiver dropping its queue or an unpolled spawned task.
    pub fn enqueue_application(&self) {
        self.0.response.queued.store(true, Ordering::Release);
    }

    pub fn accept_queued(&self) {
        self.0.response.queued.store(false, Ordering::Release);
    }

    pub fn reject_queued(&self) {
        if self.0.response.queued.load(Ordering::Acquire) {
            self.abort_response();
        }
    }

    /// Installed before handing the stream to an asynchronous application.
    pub fn track_application(&self) {
        self.0
            .response
            .application
            .get_or_init(CancellationToken::new);
        self.accept_queued();
    }

    /// Publish explicit write shutdown or the final application outcome.
    pub fn release_download(&self) {
        if let Some(gate) = self.0.response.application.get() {
            gate.cancel();
        }
    }

    pub fn reject_response(&self) {
        self.0.response.failed.store(true, Ordering::Release);
        self.release_download();
        self.request_checked();
    }

    /// Transport loss must wake the handler even after request EOF. A parser
    /// rejecting a suffix can still deliver its already decoded prefix.
    pub(crate) fn abort_response(&self) {
        self.reject_response();
        self.0.response.aborted.cancel();
    }

    /// A session-local notification. Neither protocol EOF nor a normal
    /// application completion can interrupt the other half with this token.
    #[must_use]
    pub fn response_aborted(&self) -> &CancellationToken {
        &self.0.response.aborted
    }

    pub(crate) fn response_failed(&self) -> bool {
        self.0.response.failed.load(Ordering::Acquire)
            || self.0.trailing.load(Ordering::Acquire)
            || self.protocol_end().is_some()
                && self
                    .0
                    .response
                    .submitted
                    .get()
                    .is_some_and(|&n| self.discarded(n))
    }

    /// Install the request gate before either direction is first polled.
    /// The body may already be queued when the decoder identifies its EOF.
    pub(crate) fn duplex_request<E>(
        &self,
        body: impl Future<Output = Result<u64, E>>,
    ) -> impl Future<Output = Result<u64, E>> {
        self.request_body(body, true)
    }

    pub(crate) fn request_body<E>(
        &self,
        body: impl Future<Output = Result<u64, E>>,
        shared_response: bool,
    ) -> impl Future<Output = Result<u64, E>> {
        if shared_response {
            self.0.response.request.get_or_init(CancellationToken::new);
        }
        async move {
            let result = body.await;
            if let Ok(submitted) = &result {
                self.0.response.submitted.get_or_init(|| *submitted);
                self.request_checked();
            } else {
                self.reject_response();
            }
            result
        }
    }

    fn request_checked(&self) {
        if let Some(gate) = self.0.response.request.get() {
            gate.cancel();
        }
    }

    pub(crate) async fn before_download_end(&self) {
        if let Some(gate) = self.0.response.application.get()
            && !self.response_failed()
        {
            gate.cancelled().await;
        }
        self.check_response_suffix().await;
    }

    /// The handler publishes its outcome before cancelling the session.
    /// An unresolved application cannot be awaited by a cancelled body
    /// owner: the handler can itself be awaiting the next write receipt.
    pub(crate) async fn cancelled_download(&self, stopping: bool) {
        if self.0.response.application.get().is_some_and(|gate| !gate.is_cancelled()) {
            if stopping {
                self.release_download();
            } else {
                self.abort_response();
            }
        }
        self.check_response_suffix().await;
    }

    async fn check_response_suffix(&self) {
        if self.protocol_end().is_some()
            && !self.response_failed()
            && let Some(gate) = self.0.response.request.get()
        {
            gate.cancelled().await;
        }
    }

    /// The inner protocol has positively identified its request terminal.
    /// A cancellation or reader drop alone must not trigger a suffix wait.
    pub fn protocol_finished(&self) {
        // Close admission first, then synchronize with the last POST that
        // may already have passed its check. No session lock spans a wake.
        self.0.protocol_terminal.store(true, Ordering::Release);
        if let Some(packets) = self.0.packets.get()
            && packets.upgrade().is_none_or(|receipt| {
                receipt.admitted_bytes() != self.0.consumed.load(Ordering::Acquire)
            })
        {
            self.0.trailing.store(true, Ordering::Release);
        }
        self.finish();
        if self.has_trailing_data() {
            self.reject_response();
        }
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
    pub fn has_trailing_data(&self) -> bool {
        self.0.trailing.load(Ordering::Acquire)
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
