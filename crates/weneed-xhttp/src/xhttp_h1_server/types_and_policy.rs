// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Bytes, CancellationToken, DEFAULT_DRAIN_TIMEOUT, DEFAULT_FORCE_ABORT_TIMEOUT,
    DEFAULT_IDLE_TIMEOUT, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_LIFETIME,
    DEFAULT_MAX_REQUESTS_PER_CONNECTION, DEFAULT_REPORT_THRESHOLD, DEFAULT_REQUEST_TIMEOUT,
    Duration, Error, Future, H1CodecLimits, H1Header, H1RequestHead, Instant, SocketAddr, fmt,
    mpsc, std_mpsc,
};
#[cfg(any(
    feature = "transport-xhttp",
    all(any(test, feature = "test-support"), feature = "experimental-h1-async")
))]
use super::Arc;
#[cfg(feature = "transport-xhttp")]
use super::io;

/// Fixed timeout budgets for one bounded H1 server endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H1ServerTimeouts {
    pub(super) idle: Duration,
    pub(super) request: Duration,
    pub(super) max_lifetime: Duration,
    pub(super) drain: Duration,
    pub(super) force_abort: Duration,
    pub(super) report_threshold: Duration,
}

impl H1ServerTimeouts {
    /// # Errors
    ///
    /// Rejects every zero-valued timeout instead of creating a disabled or
    /// unbounded execution budget.
    pub const fn new(
        idle: Duration,
        request: Duration,
        max_lifetime: Duration,
        drain: Duration,
        force_abort: Duration,
        report_threshold: Duration,
    ) -> Result<Self, H1ServerTimeoutsError> {
        if idle.is_zero() {
            return Err(H1ServerTimeoutsError::ZeroIdle);
        }
        if request.is_zero() {
            return Err(H1ServerTimeoutsError::ZeroRequest);
        }
        if max_lifetime.is_zero() {
            return Err(H1ServerTimeoutsError::ZeroMaxLifetime);
        }
        if drain.is_zero() {
            return Err(H1ServerTimeoutsError::ZeroDrain);
        }
        if force_abort.is_zero() {
            return Err(H1ServerTimeoutsError::ZeroForceAbort);
        }
        if report_threshold.is_zero() {
            return Err(H1ServerTimeoutsError::ZeroReportThreshold);
        }
        Ok(Self {
            idle,
            request,
            max_lifetime,
            drain,
            force_abort,
            report_threshold,
        })
    }

    #[must_use]
    pub const fn idle(self) -> Duration {
        self.idle
    }

    #[must_use]
    pub const fn request(self) -> Duration {
        self.request
    }

    #[must_use]
    pub const fn max_lifetime(self) -> Duration {
        self.max_lifetime
    }

    #[must_use]
    pub const fn drain(self) -> Duration {
        self.drain
    }

    #[must_use]
    pub const fn force_abort(self) -> Duration {
        self.force_abort
    }

    #[must_use]
    pub const fn report_threshold(self) -> Duration {
        self.report_threshold
    }
}

impl Default for H1ServerTimeouts {
    fn default() -> Self {
        Self {
            idle: DEFAULT_IDLE_TIMEOUT,
            request: DEFAULT_REQUEST_TIMEOUT,
            max_lifetime: DEFAULT_MAX_LIFETIME,
            drain: DEFAULT_DRAIN_TIMEOUT,
            force_abort: DEFAULT_FORCE_ABORT_TIMEOUT,
            report_threshold: DEFAULT_REPORT_THRESHOLD,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1ServerTimeoutsError {
    ZeroIdle,
    ZeroRequest,
    ZeroMaxLifetime,
    ZeroDrain,
    ZeroForceAbort,
    ZeroReportThreshold,
}

impl fmt::Display for H1ServerTimeoutsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ZeroIdle => "H1 server idle timeout must be non-zero",
            Self::ZeroRequest => "H1 server request timeout must be non-zero",
            Self::ZeroMaxLifetime => "H1 server maximum connection lifetime must be non-zero",
            Self::ZeroDrain => "H1 server graceful drain timeout must be non-zero",
            Self::ZeroForceAbort => "H1 server forced-abort timeout must be non-zero",
            Self::ZeroReportThreshold => "H1 server reporting threshold must be non-zero",
        })
    }
}

impl Error for H1ServerTimeoutsError {}

/// Bounded endpoint and connection policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H1ServerPolicy {
    pub(super) max_connections: usize,
    pub(super) total_request_limit: Option<usize>,
    pub(super) timeouts: H1ServerTimeouts,
    pub(super) codec: H1CodecLimits,
    pub(super) watch_streaming_peer: bool,
    pub(super) application_lifetime: bool,
    #[cfg(feature = "transport-xhttp")]
    pub(super) tls_datagram_end: bool,
}

impl H1ServerPolicy {
    /// # Errors
    ///
    /// Rejects zero admission or per-connection request limits.
    pub const fn new(
        max_connections: usize,
        max_requests_per_connection: usize,
        timeouts: H1ServerTimeouts,
        codec: H1CodecLimits,
    ) -> Result<Self, H1ServerPolicyError> {
        if max_connections == 0 {
            return Err(H1ServerPolicyError::ZeroConnections);
        }
        if max_requests_per_connection == 0 {
            return Err(H1ServerPolicyError::ZeroRequestsPerConnection);
        }
        Ok(Self {
            max_connections,
            total_request_limit: Some(max_requests_per_connection),
            timeouts,
            codec,
            watch_streaming_peer: false,
            application_lifetime: false,
            #[cfg(feature = "transport-xhttp")]
            tls_datagram_end: false,
        })
    }

    #[must_use]
    pub const fn max_connections(self) -> usize {
        self.max_connections
    }

    #[must_use]
    pub const fn max_requests_per_connection(self) -> usize {
        match self.total_request_limit {
            Some(limit) => limit,
            None => usize::MAX,
        }
    }

    pub(super) fn request_limit_reached(self, requests: usize) -> bool {
        self.total_request_limit.is_some_and(|limit| requests >= limit)
    }

    #[must_use]
    pub const fn timeouts(self) -> H1ServerTimeouts {
        self.timeouts
    }

    #[must_use]
    pub const fn codec(self) -> H1CodecLimits {
        self.codec
    }

    #[must_use]
    pub const fn watch_streaming_peer(mut self) -> Self {
        self.watch_streaming_peer = true;
        self
    }

    /// Use connection age to retire HTTP reuse, leaving a successfully
    /// dispatched tunnel under its application and transport supervisors.
    #[cfg(feature = "transport-xhttp")]
    #[must_use]
    pub const fn with_application_lifetime(mut self) -> Self {
        self.application_lifetime = true;
        self
    }

    /// The TLS endpoint reports authenticated closure separately from a
    /// truncated record. Plain stream EOF never provides this evidence.
    #[cfg(feature = "transport-xhttp")]
    #[must_use]
    pub const fn with_tls_datagram_end(mut self, enabled: bool) -> Self {
        self.tls_datagram_end = enabled;
        self
    }

    #[cfg(feature = "transport-xhttp")]
    #[must_use]
    pub const fn without_total_request_limit(mut self) -> Self {
        self.total_request_limit = None;
        self
    }
}

impl Default for H1ServerPolicy {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            total_request_limit: Some(DEFAULT_MAX_REQUESTS_PER_CONNECTION),
            timeouts: H1ServerTimeouts::default(),
            codec: H1CodecLimits::default(),
            watch_streaming_peer: false,
            application_lifetime: false,
            #[cfg(feature = "transport-xhttp")]
            tls_datagram_end: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1ServerPolicyError {
    ZeroConnections,
    ZeroRequestsPerConnection,
}

impl fmt::Display for H1ServerPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ZeroConnections => "H1 server connection limit must be non-zero",
            Self::ZeroRequestsPerConnection => {
                "H1 server per-connection request limit must be non-zero"
            }
        })
    }
}

impl Error for H1ServerPolicyError {}

/// Fully framed request passed to one H1-specific application handler.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H1ServerRequest {
    pub(super) head: H1RequestHead,
    pub(super) body: Vec<u8>,
    pub(super) peer: Option<SocketAddr>,
    pub(super) endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
}

impl H1ServerRequest {
    #[must_use]
    pub const fn head(&self) -> &H1RequestHead {
        &self.head
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    #[must_use]
    pub const fn peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    #[must_use]
    pub const fn endpoint(&self) -> Option<&weneed_stream_transport::proxy_protocol::InboundEndpointContext> {
        self.endpoint.as_ref()
    }

    #[must_use]
    pub fn into_body(self) -> Vec<u8> {
        self.body
    }
}

#[derive(Debug)]
pub enum H1ServerStreamEvent {
    Data(Bytes),
    ConfirmedData {
        bytes: Bytes,
        completed: std_mpsc::SyncSender<bool>,
    },
    /// The H1 writer requests the next event only after the preceding chunk
    /// has been written and flushed. This FIFO barrier confirms the complete
    /// candidate preface/Hello/replay without changing ordinary data writes.
    FlushBarrier(tokio::sync::oneshot::Sender<()>),
    Ready,
    Finish,
}

pub(super) struct H1ServerResponseChunk {
    pub(super) bytes: Bytes,
    pub(super) completed: Option<std_mpsc::SyncSender<bool>>,
}

impl H1ServerResponseChunk {
    pub(super) fn unconfirmed(bytes: Bytes) -> Self {
        Self {
            bytes,
            completed: None,
        }
    }

    /// Used only to serialize H3 endpoint responses under `experimental-h3`.
    #[cfg(feature = "experimental-h3")]
    pub(super) fn into_parts(mut self) -> (Bytes, Option<std_mpsc::SyncSender<bool>>) {
        (std::mem::take(&mut self.bytes), self.completed.take())
    }

    pub(super) fn confirmed(bytes: Bytes, completed: std_mpsc::SyncSender<bool>) -> Self {
        Self {
            bytes,
            completed: Some(completed),
        }
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(super) fn complete(&mut self) {
        if let Some(completed) = self.completed.take() {
            let _ = completed.send(true);
        }
    }
}

impl Drop for H1ServerResponseChunk {
    fn drop(&mut self) {
        if let Some(completed) = self.completed.take() {
            let _ = completed.send(false);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum H1ServerResponseStreamError {
    Aborted,
    DuplicateReady,
}

/// The pairing owner has to decide whether to reject the independent
/// upload before dropping the channel or waking its response task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StreamEnd {
    BeforeReady,
    Interrupted,
    Flushed,
}

/// One bounded chunked response body. Creation and event production stay
/// crate-private so applications cannot bypass the endpoint's framing owner.
pub struct H1ServerResponseStream {
    pub(super) events: mpsc::Receiver<H1ServerStreamEvent>,
    pub(super) ready: bool,
    pub(super) ready_callback: Option<Box<dyn FnOnce(bool) + Send + 'static>>,
    close_callback: Option<Box<dyn FnOnce(StreamEnd) + Send + 'static>>,
    end_check: Option<std::pin::Pin<Box<dyn Future<Output = bool> + Send>>>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) aborted: Option<CancellationToken>,
    finishing: bool,
}

impl H1ServerResponseStream {
    #[must_use]
    pub fn channel(
        capacity: usize,
    ) -> (mpsc::Sender<H1ServerStreamEvent>, H1ServerResponseStream) {
        let (events, receiver) = mpsc::channel(capacity);
        (
            events,
            H1ServerResponseStream {
                events: receiver,
                ready: false,
                ready_callback: None,
                close_callback: None,
                end_check: None,
                #[cfg(feature = "transport-xhttp")]
                aborted: None,
                finishing: false,
            },
        )
    }

    pub fn set_ready_callback(&mut self, callback: impl FnOnce(bool) + Send + 'static) {
        self.ready_callback = Some(Box::new(callback));
    }

    #[cfg(feature = "transport-xhttp")]
    pub fn after_ready(&mut self, callback: impl FnOnce() + Send + 'static) {
        let original = self.ready_callback.take();
        self.set_ready_callback(move |committed| {
            if let Some(original) = original {
                original(committed);
            }
            if committed {
                callback();
            }
        });
    }

    pub fn set_close_callback(&mut self, callback: impl FnOnce() + Send + 'static) {
        self.set_response_end_callback(move |_| callback());
    }

    pub(crate) fn check_before_end(&mut self, check: impl Future<Output = bool> + Send + 'static) {
        self.end_check = Some(Box::pin(check));
    }

    #[cfg(feature = "transport-xhttp")]
    pub(crate) fn abort_on(&mut self, rejected: CancellationToken) {
        self.aborted = Some(rejected);
    }

    pub(crate) fn set_response_end_callback(&mut self, callback: impl FnOnce(StreamEnd) + Send + 'static) {
        self.close_callback = Some(Box::new(callback));
    }

    pub(super) fn response_flushed(&mut self) {
        if let Some(callback) = self.close_callback.take() {
            callback(StreamEnd::Flushed);
        }
    }

    /// Consumes the next stream event for the H3 endpoint. Data yields
    /// bytes and an optional acknowledgement channel. End of stream yields `None`.
    /// Ready and Finish follow the same rules as `next_chunk`.
    ///
    /// # Errors
    ///
    /// Returns an error variant if validation, state transition, or transport execution fails.
    #[cfg(feature = "experimental-h3")]
    pub async fn next_event(
        &mut self,
    ) -> Result<Option<(Bytes, Option<std_mpsc::SyncSender<bool>>)>, &'static str> {
        match self.next_chunk().await {
            Ok(Some(chunk)) => Ok(Some(chunk.into_parts())),
            Ok(None) => Ok(None),
            Err(H1ServerResponseStreamError::Aborted) => Err("response stream aborted"),
            Err(H1ServerResponseStreamError::DuplicateReady) => {
                Err("response stream produced a duplicate ready event")
            }
        }
    }

    pub(super) async fn next_chunk(
        &mut self,
    ) -> Result<Option<H1ServerResponseChunk>, H1ServerResponseStreamError> {
        loop {
            // Retain the event and its future if the peer watcher wins a poll.
            if self.finishing {
                let accepted = match self.end_check.as_mut() {
                    Some(check) => check.await,
                    None => true,
                };
                self.end_check = None;
                if !accepted {
                    self.finishing = false;
                    self.events.close();
                    return Err(H1ServerResponseStreamError::Aborted);
                }
                return Ok(None);
            }
            match self.events.recv().await {
                Some(H1ServerStreamEvent::Data(bytes)) => {
                    return Ok(Some(H1ServerResponseChunk::unconfirmed(bytes)));
                }
                Some(H1ServerStreamEvent::ConfirmedData { bytes, completed }) => {
                    return Ok(Some(H1ServerResponseChunk::confirmed(bytes, completed)));
                }
                Some(H1ServerStreamEvent::FlushBarrier(completed)) => {
                    let _ = completed.send(());
                }
                Some(H1ServerStreamEvent::Ready) if !self.ready => {
                    self.ready = true;
                    if let Some(callback) = self.ready_callback.take() {
                        callback(true);
                    }
                }
                Some(H1ServerStreamEvent::Ready) => {
                    return Err(H1ServerResponseStreamError::DuplicateReady);
                }
                Some(H1ServerStreamEvent::Finish) if self.ready => self.finishing = true,
                Some(H1ServerStreamEvent::Finish) | None => {
                    return Err(H1ServerResponseStreamError::Aborted);
                }
            }
        }
    }
}

impl fmt::Debug for H1ServerResponseStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("H1ServerResponseStream")
            .field("ready", &self.ready)
            .field("closed", &self.events.is_closed())
            .finish_non_exhaustive()
    }
}

impl Drop for H1ServerResponseStream {
    fn drop(&mut self) {
        // Publish withdrawal before closing the queue. A writer returning
        // from a cancelled handler must not fail a separate, valid POST.
        if let Some(callback) = self.close_callback.take() {
            callback(if self.ready { StreamEnd::Interrupted } else { StreamEnd::BeforeReady });
        }
        self.events.close();
        while let Ok(event) = self.events.try_recv() {
            if let H1ServerStreamEvent::ConfirmedData { completed, .. } = event {
                let _ = completed.send(false);
            }
        }
        if let Some(callback) = self.ready_callback.take() {
            callback(false);
        }
    }
}

#[derive(Debug)]
pub(super) enum H1ServerResponseBody {
    Finite(Vec<u8>),
    Streaming(H1ServerResponseStream),
}

/// Finite or explicitly bounded-streaming response returned by an H1
/// application. Wire validation remains at the endpoint boundary so the
/// endpoint's exact codec limits are authoritative.
#[derive(Debug)]
pub struct H1ServerResponse {
    pub(super) status: u16,
    pub(super) headers: Vec<H1Header>,
    pub(super) body: H1ServerResponseBody,
    pub(super) close: bool,
}

impl H1ServerResponse {
    #[must_use]
    pub fn new(status: u16, headers: Vec<H1Header>, body: Vec<u8>, close: bool) -> Self {
        Self {
            status,
            headers,
            body: H1ServerResponseBody::Finite(body),
            close,
        }
    }

    #[must_use]
    pub fn streaming(
        status: u16,
        headers: Vec<H1Header>,
        body: H1ServerResponseStream,
    ) -> Self {
        Self {
            status,
            headers,
            body: H1ServerResponseBody::Streaming(body),
            close: true,
        }
    }

    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    #[must_use]
    pub fn headers(&self) -> &[H1Header] {
        &self.headers
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        match &self.body {
            H1ServerResponseBody::Finite(body) => body,
            H1ServerResponseBody::Streaming(_) => &[],
        }
    }

    #[must_use]
    pub const fn close(&self) -> bool {
        self.close
    }

    #[must_use]
    pub const fn is_streaming(&self) -> bool {
        matches!(self.body, H1ServerResponseBody::Streaming(_))
    }
}

/// One H1-specific finite request handler. No H2 stream/responder type crosses
/// this seam and no background work is implied.
pub trait H1ServerHandler: Send + Sync + 'static {
    type Future: Future<Output = H1ServerResponse> + Send + 'static;

    fn handle(&self, request: H1ServerRequest) -> Self::Future;

    #[cfg(feature = "transport-xhttp")]
    #[doc(hidden)]
    fn open_duplex(&self, _head: &H1RequestHead) -> Option<H1DuplexResponse> {
        None
    }

    #[cfg(feature = "transport-xhttp")]
    #[doc(hidden)]
    fn open_duplex_from(&self, head: &H1RequestHead, _peer: Option<SocketAddr>) -> Option<H1DuplexResponse> {
        self.open_duplex(head)
    }

    #[cfg(feature = "transport-xhttp")]
    #[doc(hidden)]
    fn open_duplex_from_endpoint(
        &self,
        head: &H1RequestHead,
        peer: Option<SocketAddr>,
        _endpoint: Option<&weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    ) -> Option<H1DuplexResponse> {
        self.open_duplex_from(head, peer)
    }

    #[cfg(feature = "transport-xhttp")]
    #[doc(hidden)]
    fn open_duplex_from_endpoint_with_record_budget(
        &self,
        head: &H1RequestHead,
        peer: Option<SocketAddr>,
        endpoint: Option<&weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
        _effective_max_plaintext: Option<usize>,
    ) -> Option<H1DuplexResponse> {
        self.open_duplex_from_endpoint(head, peer, endpoint)
    }

    /// Supplies the same deadline and forced-cancellation authority used by
    /// the connection owner. H1 admission may recheck them before committing;
    /// handlers without such a commit barrier retain their existing behavior.
    fn handle_with_lifetime(
        &self,
        request: H1ServerRequest,
        _deadline: Instant,
        _forced: CancellationToken,
    ) -> Self::Future {
        self.handle(request)
    }

    /// Like [`Self::handle_with_lifetime`], also exposing the outer TLS record
    /// plaintext budget for aligning streaming chunked responses.
    fn handle_with_lifetime_and_record_budget(
        &self,
        request: H1ServerRequest,
        deadline: Instant,
        forced: CancellationToken,
        _effective_max_plaintext: Option<usize>,
    ) -> Self::Future {
        self.handle_with_lifetime(request, deadline, forced)
    }

    /// Closes handler-owned application admission after every connection task
    /// has reached a terminal state and before the endpoint runtime stops.
    fn shutdown(&self) {}
}

#[cfg(feature = "transport-xhttp")]
#[doc(hidden)]
pub enum H1DuplexResponse {
    Accepted {
        headers: Vec<H1Header>,
        connection: tokio::io::DuplexStream,
        upload_owner: H1UploadOwner,
    },
    Rejected(H1ServerResponse),
}

#[cfg(feature = "transport-xhttp")]
#[doc(hidden)]
pub struct H1UploadOwner {
    pub boundary: crate::upload_boundary::UploadBoundary,
    pub upload_finished: Option<Arc<std::sync::atomic::AtomicBool>>,
    pub on_first_payload: Option<Box<dyn FnOnce() + Send>>,
    pub response_owner: Option<std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
}

impl<F, Fut> H1ServerHandler for F
where
    F: Fn(H1ServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = H1ServerResponse> + Send + 'static,
{
    type Future = Fut;

    fn handle(&self, request: H1ServerRequest) -> Self::Future {
        self(request)
    }
}

