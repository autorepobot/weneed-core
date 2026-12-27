// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The receiver of a logical request owns its end signal. A successful
//! upload write only reaches an intermediate buffer, and a completed
//! downlink is not evidence that the request has been consumed.

use crate::CancellationToken;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use tokio::time::Instant;

/// A request with no remaining application bytes may still owe its HTTP
/// delimiter. Waiting for that delimiter never renews a business deadline.
pub const UPLOAD_SUFFIX_LIMIT: std::time::Duration = std::time::Duration::from_secs(1);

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
    datagrams: OnceLock<DatagramEnd>,
    application: OnceLock<ApplicationProgress>,
    reader_eof: AtomicBool,
    request: OnceLock<CancellationToken>,
    submitted: OnceLock<u64>,
    failed: AtomicBool,
    aborted: CancellationToken,
}

/// A server may finish its GET while the independent POST is still in use.
/// Releasing the download must never publish a verdict about that POST.
#[derive(Debug, Default)]
struct ApplicationProgress {
    download: CancellationToken,
    verdict: CancellationToken,
}

#[derive(Debug)]
enum DatagramEnd {
    /// A framed terminal may precede the last datagram in the decoder.
    Framed(CancellationToken),
    /// The datagram parser reached HTTP EOF between complete packets.
    Transport,
}

/// One signal per application, shared with the HTTP request owner. Neither
/// observing it nor dropping a clone ever cancels the opposite direction.
#[derive(Clone, Debug, Default)]
pub struct UploadBoundary(Arc<Consumption>);

impl UploadBoundary {
    /// A datagram association may remain idle after a valid terminal.
    /// HTTP/1 has no request stream reset on a dedicated connection.
    pub fn track_datagrams(&self) {
        self.0.response.datagrams.get_or_init(|| {
            DatagramEnd::Framed(CancellationToken::new())
        });
    }

    /// Signal transport-delimited datagrams only after a successful read of
    /// the next length prefix returned EOF with no partial prefix or body.
    /// A framed protocol still requires its own authenticated terminal.
    pub fn transport_datagrams_drained(&self) {
        let response = &self.0.response;
        if response.request.get().is_none() {
            return;
        }
        let end = response.datagrams.get_or_init(|| DatagramEnd::Transport);
        if matches!(end, DatagramEnd::Transport) {
            self.finish();
        }
    }

    /// A single decoder call can queue payloads and a terminal together.
    /// Only the receiver of the last payload can release the peer watcher.
    pub fn datagrams_consumed(&self) {
        if let Some(DatagramEnd::Framed(receipt)) = self.0.response.datagrams.get() {
            receipt.cancel();
        }
    }

    pub(crate) async fn datagram_terminal(&self) -> bool {
        self.ended().await;
        let Some(end) = self.0.response.datagrams.get() else { return false };
        if let DatagramEnd::Framed(drained) = end {
            if self.protocol_end().is_none() || self.response_failed() {
                return false;
            }
            drained.cancelled().await;
        }
        !self.response_failed()
    }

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

    /// Only a continuous request can prove its end with a final HTTP read.
    #[must_use]
    pub fn expects_stream_end(&self) -> bool {
        self.0.packets.get().is_none() && !self.no_more_submissions() && !self.response_failed()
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
            .get_or_init(ApplicationProgress::default);
        self.accept_queued();
    }

    /// Publish explicit write shutdown or the final application outcome.
    pub fn release_download(&self) {
        if let Some(gate) = self.0.response.application.get() {
            gate.download.cancel();
        }
    }

    /// Only the application owner may confirm successful processing.
    pub fn complete_application(&self) {
        self.publish_verdict();
    }

    fn publish_verdict(&self) {
        if let Some(gate) = self.0.response.application.get() {
            gate.verdict.cancel();
            gate.download.cancel();
        }
    }

    pub fn reject_response(&self) {
        self.0.response.failed.store(true, Ordering::Release);
        self.publish_verdict();
        self.request_checked();
    }

    /// Transport loss must wake the handler even after request EOF. A parser
    /// rejecting a suffix can still deliver its already decoded prefix.
    pub(crate) fn abort_response(&self) {
        self.reject_response();
        self.withdraw_download();
    }

    /// The peer no longer accepts replies. An independent, complete POST
    /// can still be acknowledged after validating its HTTP framing.
    pub(crate) fn withdraw_download(&self) {
        self.0.response.aborted.cancel();
    }

    /// A session-local notification. Neither protocol EOF nor successful
    /// GET completion can interrupt the other half with this token.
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

    /// Record an HTTP end actually observed by the request owner. A
    /// cancelled receive loop can return a byte count without seeing FIN.
    pub(crate) fn record_request_end(&self, submitted: u64) {
        self.0.response.submitted.get_or_init(|| submitted);
    }

    /// A legacy consumer outside the Core supervisor must actually take
    /// the upload through its end. A registry claim alone is insufficient.
    pub(crate) fn reader_reached_end(&self) {
        self.0.response.reader_eof.store(true, Ordering::Release);
    }

    /// A withdrawn GET cannot acknowledge an independent POST. Require
    /// both the HTTP end and delivery to the tracked request consumer.
    pub(crate) fn unconfirmed_after_withdrawal(&self, submitted: u64) -> bool {
        let response = &self.0.response;
        response.aborted.is_cancelled() && !self.response_failed()
            && (response.submitted.get().copied() != Some(submitted)
                || self.0.consumed.load(Ordering::Acquire) != submitted)
    }

    /// Called by the split POST owner only after both body pumps have
    /// released the application. A GET reset unblocks those pumps before
    /// the relay knows whether authentication and target admission succeeded.
    pub(crate) async fn confirm_post(&self, submitted: u64, stop: &CancellationToken) -> bool {
        let response = &self.0.response;
        if self.response_failed() || response.queued.load(Ordering::Acquire) {
            return false;
        }
        let Some(gate) = response.application.get() else {
            // A lost GET or process stop can also wake a POST which has no
            // matching application at all. Do not turn zero == zero into
            // proof that a handler accepted the upload.
            return !stop.is_cancelled()
                && submitted != 0
                && response.submitted.get().copied() == Some(submitted)
                && !self.unconfirmed_after_withdrawal(submitted)
                && (response.reader_eof.load(Ordering::Acquire)
                    || self.0.consumed.load(Ordering::Acquire) == submitted);
        };
        if !gate.verdict.is_cancelled() {
            tokio::select! {
                biased;
                () = gate.verdict.cancelled() => {}
                () = stop.cancelled() => return false,
                () = tokio::time::sleep(std::time::Duration::from_secs(5)) => return false,
            }
        }
        !self.response_failed()
            && response.submitted.get().copied() == Some(submitted)
            && self.0.consumed.load(Ordering::Acquire) == submitted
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
                self.record_request_end(*submitted);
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
            gate.download.cancelled().await;
        }
        self.check_response_suffix().await;
    }

    /// The handler publishes its outcome before cancelling the session.
    /// An unresolved application cannot be awaited by a cancelled body
    /// owner: the handler can itself be awaiting the next write receipt.
    pub(crate) async fn cancelled_download(&self, stopping: bool) {
        if self.0.response.application.get().is_some_and(|gate| !gate.download.is_cancelled()) {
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
