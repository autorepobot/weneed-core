// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::future::Future;
use std::io::{self, IoSlice};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::Reason;
use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::{JoinError, JoinSet};
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};
use weneed_config_adapter::XhttpPlan;

use crate::xhttp_mtls_auth::{XhttpMtlsRequestAuth, scope_xhttp_mtls_auth};
use crate::{
    XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError, XhttpH2LegacyRequest,
    XhttpH2RequestEnvelope, XhttpH2RequestEnvelopeBuildError,
};
use weneed_tls_certs::tls_client_auth::{
    ClientAuthStatus, ClientCertificateAdmission, mtls_drain_timeout,
};

#[path = "xhttp_h2_connection/normal_close.rs"]
mod normal_close;

const DEFAULT_MAX_CONCURRENT_STREAMS: NonZeroU32 = NonZeroU32::MIN.saturating_add(249);
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_FIRST_SETTINGS_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CANCELLATION_POLL_INTERVAL: Duration = Duration::from_millis(20);
const DEFAULT_H2_HEADER_TABLE_SIZE: u32 = 4_096;
const DEFAULT_H2_MAX_READ_FRAME_SIZE: u32 = 1 << 20;
const MIN_ALIGNED_H2_DATA_FRAME_BYTES: usize = 256;

/// Computes the aligned HTTP/2 `DATA` payload budget shared by the encoder and
/// downlink producer, disabling alignment for plaintext or tiny outer record
/// limits below `MIN_ALIGNED_H2_DATA_FRAME_BYTES + 9`.
const fn aligned_h2_data_frame_bytes(effective_max_plaintext: Option<usize>) -> Option<usize> {
    let Some(limit) = effective_max_plaintext else {
        return None;
    };
    let Some(payload) = limit.checked_sub(H2_FRAME_HEADER_BYTES) else {
        return None;
    };
    if payload < MIN_ALIGNED_H2_DATA_FRAME_BYTES {
        return None;
    }
    Some(payload)
}
/// Per-stream receive window advertised through `SETTINGS_INITIAL_WINDOW_SIZE`.
pub const DEFAULT_H2_STREAM_RECEIVE_WINDOW_SIZE: u32 = 1 << 20;
/// Connection-level receive window raised through the handshake `WINDOW_UPDATE`.
///
/// It must stay strictly larger than the per-stream window so that one stream
/// whose body is not yet consumed cannot exhaust the shared connection credit
/// and starve sibling streams. It is also the hard per-connection bound on
/// received-but-unreleased request body bytes, independent of the number of
/// concurrent streams.
pub const DEFAULT_H2_CONNECTION_RECEIVE_WINDOW_SIZE: u32 = 4 << 20;
const _: () = assert!(
    DEFAULT_H2_CONNECTION_RECEIVE_WINDOW_SIZE > DEFAULT_H2_STREAM_RECEIVE_WINDOW_SIZE
);

/// Applies the default XHTTP HTTP/2 server stream and connection receive windows.
pub fn configure_default_server_receive_windows(
    builder: &mut h2::server::Builder,
) -> &mut h2::server::Builder {
    builder
        .initial_window_size(DEFAULT_H2_STREAM_RECEIVE_WINDOW_SIZE)
        .initial_connection_window_size(DEFAULT_H2_CONNECTION_RECEIVE_WINDOW_SIZE)
}
const DEFAULT_SERVER_MAX_HEADER_BYTES: u32 = 8_192;
const H2_HEADER_FIELD_OVERHEAD: u32 = 32;
const TYPICAL_H2_HEADER_COUNT: u32 = 10;
const MAX_RECORDED_FAILURE_BYTES: usize = 4_096;

trait H2ServerIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> H2ServerIo for T {}

type BoxedH2ServerIo = Box<dyn H2ServerIo>;

type H2HandshakeIo = BoxedH2ServerIo;

type DynLegacyHandler = Arc<
    dyn Fn(
            XhttpH2LegacyRequest,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'static>>
        + Send
        + Sync
        + 'static,
>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpH2ApplicationDispatchError {
    Full,
    Closed,
}

/// Internal execution limits for one accepted XHTTP H2 connection.
///
/// These limits are local resource guards, not public JSON or wire extensions.
/// The stream limit is advertised through ordinary HTTP/2 SETTINGS and does
/// not alter XHTTP request semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XhttpH2ConnectionPolicy {
    max_concurrent_streams: NonZeroU32,
    handshake_timeout: Duration,
    first_settings_timeout: Duration,
    shutdown_timeout: Duration,
    cancellation_poll_interval: Duration,
}

impl XhttpH2ConnectionPolicy {
    /// Builds a validated connection policy.
    ///
    /// # Errors
    ///
    /// Returns an error for zero or monotonic-clock-unrepresentable timeouts.
    pub fn new(
        max_concurrent_streams: NonZeroU32,
        handshake_timeout: Duration,
        first_settings_timeout: Duration,
        shutdown_timeout: Duration,
        cancellation_poll_interval: Duration,
    ) -> Result<Self, XhttpH2ConnectionPolicyError> {
        validate_duration(
            handshake_timeout,
            XhttpH2ConnectionPolicyError::ZeroHandshakeTimeout,
            XhttpH2ConnectionPolicyError::HandshakeTimeoutOutOfRange,
        )?;
        validate_duration(
            first_settings_timeout,
            XhttpH2ConnectionPolicyError::ZeroFirstSettingsTimeout,
            XhttpH2ConnectionPolicyError::FirstSettingsTimeoutOutOfRange,
        )?;
        validate_duration(
            shutdown_timeout,
            XhttpH2ConnectionPolicyError::ZeroShutdownTimeout,
            XhttpH2ConnectionPolicyError::ShutdownTimeoutOutOfRange,
        )?;
        validate_duration(
            cancellation_poll_interval,
            XhttpH2ConnectionPolicyError::ZeroCancellationPollInterval,
            XhttpH2ConnectionPolicyError::CancellationPollIntervalOutOfRange,
        )?;
        Ok(Self {
            max_concurrent_streams,
            handshake_timeout,
            first_settings_timeout,
            shutdown_timeout,
            cancellation_poll_interval,
        })
    }

    #[must_use]
    pub const fn max_concurrent_streams(self) -> u32 {
        self.max_concurrent_streams.get()
    }

    #[must_use]
    pub const fn handshake_timeout(self) -> Duration {
        self.handshake_timeout
    }

    #[must_use]
    pub const fn first_settings_timeout(self) -> Duration {
        self.first_settings_timeout
    }

    #[must_use]
    pub const fn shutdown_timeout(self) -> Duration {
        self.shutdown_timeout
    }

    #[must_use]
    pub const fn cancellation_poll_interval(self) -> Duration {
        self.cancellation_poll_interval
    }
}

impl Default for XhttpH2ConnectionPolicy {
    fn default() -> Self {
        Self {
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            first_settings_timeout: DEFAULT_FIRST_SETTINGS_TIMEOUT,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            cancellation_poll_interval: DEFAULT_CANCELLATION_POLL_INTERVAL,
        }
    }
}

/// Diagnostic-only override channel for the frozen default H2
/// per-connection stream limit (250, aligned with the Go ecosystem
/// default). When `WENEED_H2_DIAG_MAX_CONCURRENT_STREAMS` is unset or
/// unparseable, the frozen default is used bit-for-bit. Set only by the
/// bounded wall-position scan diagnostics (user-approved 2026-09-19);
/// formal cohorts never set it.
fn diagnostic_default_policy() -> XhttpH2ConnectionPolicy {
    let Ok(raw) = std::env::var("WENEED_H2_DIAG_MAX_CONCURRENT_STREAMS") else {
        return XhttpH2ConnectionPolicy::default();
    };
    let Some(streams) = raw.trim().parse::<u32>().ok().and_then(NonZeroU32::new) else {
        return XhttpH2ConnectionPolicy::default();
    };
    XhttpH2ConnectionPolicy::new(
        streams,
        DEFAULT_HANDSHAKE_TIMEOUT,
        DEFAULT_FIRST_SETTINGS_TIMEOUT,
        DEFAULT_SHUTDOWN_TIMEOUT,
        DEFAULT_CANCELLATION_POLL_INTERVAL,
    )
    .unwrap_or_else(|_| XhttpH2ConnectionPolicy::default())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpH2ConnectionPolicyError {
    ZeroHandshakeTimeout,
    HandshakeTimeoutOutOfRange,
    ZeroFirstSettingsTimeout,
    FirstSettingsTimeoutOutOfRange,
    ZeroShutdownTimeout,
    ShutdownTimeoutOutOfRange,
    ZeroCancellationPollInterval,
    CancellationPollIntervalOutOfRange,
}

impl fmt::Display for XhttpH2ConnectionPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroHandshakeTimeout => {
                formatter.write_str("XHTTP H2 handshake timeout must be non-zero")
            }
            Self::HandshakeTimeoutOutOfRange => {
                formatter.write_str("XHTTP H2 handshake timeout exceeds the monotonic clock range")
            }
            Self::ZeroFirstSettingsTimeout => {
                formatter.write_str("XHTTP H2 first SETTINGS timeout must be non-zero")
            }
            Self::FirstSettingsTimeoutOutOfRange => formatter
                .write_str("XHTTP H2 first SETTINGS timeout exceeds the monotonic clock range"),
            Self::ZeroShutdownTimeout => {
                formatter.write_str("XHTTP H2 shutdown timeout must be non-zero")
            }
            Self::ShutdownTimeoutOutOfRange => {
                formatter.write_str("XHTTP H2 shutdown timeout exceeds the monotonic clock range")
            }
            Self::ZeroCancellationPollInterval => {
                formatter.write_str("XHTTP H2 cancellation poll interval must be non-zero")
            }
            Self::CancellationPollIntervalOutOfRange => formatter
                .write_str("XHTTP H2 cancellation poll interval exceeds the monotonic clock range"),
        }
    }
}

impl Error for XhttpH2ConnectionPolicyError {}

/// Build failure for an accepted-connection XHTTP H2 service.
#[derive(Debug)]
pub enum XhttpH2ConnectionServiceBuildError {
    Envelope(XhttpH2RequestEnvelopeBuildError),
}

impl fmt::Display for XhttpH2ConnectionServiceBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Envelope(error) => {
                write!(formatter, "failed to build XHTTP H2 envelope: {error}")
            }
        }
    }
}

impl Error for XhttpH2ConnectionServiceBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Envelope(error) => Some(error),
        }
    }
}

impl From<XhttpH2RequestEnvelopeBuildError> for XhttpH2ConnectionServiceBuildError {
    fn from(error: XhttpH2RequestEnvelopeBuildError) -> Self {
        Self::Envelope(error)
    }
}

/// Request and shutdown accounting for one physical H2 connection.
///
/// Application tasks are deliberately absent from this report: successful
/// handoff transfers their lifetime to the receiver of the caller-provided
/// channel, outside this physical H2 parent.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XhttpH2ConnectionReport {
    packet_admission_rejections: usize,
    packet_budget_rejections: usize,
    byte_budget_rejections: usize,
    first_packet_admission_rejection: Option<crate::PacketAdmissionRejection>,
    last_packet_admission_rejection: Option<crate::PacketAdmissionRejection>,
    #[cfg(any(test, feature = "test-support"))]
    test_reset_trace: Option<crate::h2_legacy_reset_test_proof::ConnectionTrace>,
    accepted_requests: usize,
    completed_requests: usize,
    legacy_requests: usize,
    handled_requests: usize,
    route_failures: usize,
    legacy_failures: usize,
    request_panics: usize,
    requests_aborted: usize,
    graceful_shutdowns: usize,
    drain_timeouts: usize,
    last_request_failure: Option<Box<str>>,
    last_shutdown_failure: Option<Box<str>>,
}

macro_rules! report_getter {
    ($name:ident, $field:ident) => {
        #[must_use]
        pub const fn $name(&self) -> usize {
            self.$field
        }
    };
}

impl XhttpH2ConnectionReport {
    fn into_connection_result(
        self,
        result: Result<(), ConnectionLoopFailure>,
    ) -> Result<Self, XhttpH2ConnectionError> {
        match result {
            Ok(()) => Ok(self),
            Err(ConnectionLoopFailure::FirstSettingsTimedOut) => Err(XhttpH2ConnectionError::FirstSettingsTimedOut),
            Err(ConnectionLoopFailure::NormalCloseTimedOut { started, deadline }) => Err(XhttpH2ConnectionError::NormalCloseTimedOut { started, deadline, report: Box::new(self) }),
            Err(ConnectionLoopFailure::Connection(source)) => Err(XhttpH2ConnectionError::Connection {
                source, report: Box::new(self),
            }),
        }
    }

    #[must_use]
    pub fn packet_admission_rejections(&self) -> usize {
        self.packet_admission_rejections
    }
    #[must_use]
    pub fn packet_budget_rejections(&self) -> usize {
        self.packet_budget_rejections
    }
    #[must_use]
    pub fn byte_budget_rejections(&self) -> usize {
        self.byte_budget_rejections
    }
    #[must_use]
    pub fn first_packet_admission_rejection(&self) -> Option<&crate::PacketAdmissionRejection> {
        self.first_packet_admission_rejection.as_ref()
    }
    #[must_use]
    pub fn last_packet_admission_rejection(&self) -> Option<&crate::PacketAdmissionRejection> {
        self.last_packet_admission_rejection.as_ref()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn test_reset_trace(
        &self,
    ) -> Option<&crate::h2_legacy_reset_test_proof::ConnectionTrace> {
        self.test_reset_trace.as_ref()
    }
    report_getter!(accepted_requests, accepted_requests);
    report_getter!(completed_requests, completed_requests);
    report_getter!(legacy_requests, legacy_requests);
    report_getter!(handled_requests, handled_requests);
    report_getter!(route_failures, route_failures);
    report_getter!(legacy_failures, legacy_failures);
    report_getter!(request_panics, request_panics);
    report_getter!(requests_aborted, requests_aborted);
    report_getter!(graceful_shutdowns, graceful_shutdowns);
    report_getter!(drain_timeouts, drain_timeouts);

    #[must_use]
    pub fn last_request_failure(&self) -> Option<&str> {
        self.last_request_failure.as_deref()
    }

    #[must_use]
    pub fn last_shutdown_failure(&self) -> Option<&str> {
        self.last_shutdown_failure.as_deref()
    }

    fn record(&mut self, completion: RequestCompletion) {
        self.completed_requests += 1;
        match completion {
            RequestCompletion::Legacy => self.legacy_requests += 1,
            RequestCompletion::Handled => self.handled_requests += 1,
            RequestCompletion::PacketAdmissionRejected(fact, response_failure) => {
                if let Some(failure) = response_failure {
                    self.route_failures += 1;
                    self.record_request_failure(failure);
                } else {
                    self.handled_requests += 1;
                }
                self.packet_admission_rejections += 1;
                self.packet_budget_rejections += usize::from(matches!(
                    fact.packet_error,
                    Some(crate::PacketUpServerError::Inbox(
                        weneed_transport_core::PacketInboxError::PacketBudgetExceeded
                    ))
                ));
                self.byte_budget_rejections += usize::from(matches!(
                    fact.packet_error,
                    Some(crate::PacketUpServerError::Inbox(
                        weneed_transport_core::PacketInboxError::ByteBudgetExceeded
                    ))
                ));
                if self
                    .first_packet_admission_rejection
                    .as_ref()
                    .is_none_or(|old| fact.observed_at < old.observed_at)
                {
                    self.first_packet_admission_rejection = Some(fact.clone());
                }
                if self
                    .last_packet_admission_rejection
                    .as_ref()
                    .is_none_or(|old| fact.observed_at > old.observed_at)
                {
                    self.last_packet_admission_rejection = Some(fact);
                }
            }
            RequestCompletion::RouteFailure(error) => {
                self.route_failures += 1;
                self.record_request_failure(error);
            }
            RequestCompletion::LegacyFailure(error) => {
                self.legacy_requests += 1;
                self.legacy_failures += 1;
                self.record_request_failure(error);
            }
        }
    }

    fn record_join(&mut self, result: Result<RequestCompletion, JoinError>) {
        match result {
            Ok(completion) => self.record(completion),
            Err(error) if error.is_cancelled() => self.requests_aborted += 1,
            Err(error) => {
                self.request_panics += 1;
                self.record_request_failure(format!("XHTTP H2 request task failed: {error}"));
            }
        }
    }

    fn record_request_failure(&mut self, error: String) {
        self.last_request_failure = Some(bounded_failure(error));
    }

    fn record_shutdown_failure(&mut self, error: String) {
        self.last_shutdown_failure = Some(bounded_failure(error));
    }
}

/// Physical-H2 failure after applying all bounded request-task cleanup.
#[derive(Debug)]
pub enum XhttpH2ConnectionError {
    CancelledDuringHandshake,
    HandshakeTimedOut,
    FirstSettingsTimedOut,
    Handshake(h2::Error),
    NormalCloseTimedOut { started: Instant, deadline: Instant, report: Box<XhttpH2ConnectionReport> },
    Connection {
        source: h2::Error,
        report: Box<XhttpH2ConnectionReport>,
    },
}

impl XhttpH2ConnectionError {
    #[must_use]
    pub fn report(&self) -> Option<&XhttpH2ConnectionReport> {
        match self {
            Self::Connection { report, .. } | Self::NormalCloseTimedOut { report, .. } => Some(report),
            Self::CancelledDuringHandshake
            | Self::HandshakeTimedOut
            | Self::FirstSettingsTimedOut
            | Self::Handshake(_) => None,
        }
    }

    /// Returns true only for an error whose variant itself proves that the
    /// connection cancellation token ended the operation.
    #[must_use]
    pub const fn is_cancellation(&self) -> bool {
        matches!(self, Self::CancelledDuringHandshake)
    }
}

impl fmt::Display for XhttpH2ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CancelledDuringHandshake => {
                formatter.write_str("XHTTP H2 connection cancelled during handshake")
            }
            Self::HandshakeTimedOut => formatter.write_str("XHTTP H2 handshake timed out"),
            Self::FirstSettingsTimedOut => {
                formatter.write_str("XHTTP H2 first SETTINGS frame timed out")
            }
            Self::NormalCloseTimedOut { .. } => formatter.write_str("XHTTP H2 normal peer close timed out"),
            Self::Handshake(error) => write!(formatter, "XHTTP H2 handshake failed: {error}"),
            Self::Connection { source, .. } => {
                write!(formatter, "XHTTP H2 connection failed: {source}")
            }
        }
    }
}

impl Error for XhttpH2ConnectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Handshake(error) => Some(error),
            Self::Connection { source, .. } => Some(source),
            Self::CancelledDuringHandshake
            | Self::HandshakeTimedOut
            | Self::FirstSettingsTimedOut | Self::NormalCloseTimedOut { .. } => None,
        }
    }
}

const H2_CLIENT_PREFACE_BYTES: usize = 24;
const H2_FRAME_HEADER_BYTES: usize = 9;
const H2_SETTINGS_FRAME_TYPE: u8 = 4;

struct FirstSettingsIo<IO> {
    inner: IO,
    preface_remaining: usize,
    frame_header: [u8; H2_FRAME_HEADER_BYTES],
    frame_header_length: usize,
    first_frame_payload_remaining: Option<usize>,
    first_frame_is_settings: bool,
    first_settings: Option<oneshot::Sender<()>>,
}

impl<IO> FirstSettingsIo<IO> {
    fn new(inner: IO) -> (Self, oneshot::Receiver<()>) {
        let (first_settings, receiver) = oneshot::channel();
        (
            Self {
                inner,
                preface_remaining: H2_CLIENT_PREFACE_BYTES,
                frame_header: [0; H2_FRAME_HEADER_BYTES],
                frame_header_length: 0,
                first_frame_payload_remaining: None,
                first_frame_is_settings: false,
                first_settings: Some(first_settings),
            },
            receiver,
        )
    }

    fn observe_read(&mut self, mut bytes: &[u8]) {
        if self.first_settings.is_none() {
            return;
        }
        if self.preface_remaining != 0 {
            let consumed = self.preface_remaining.min(bytes.len());
            self.preface_remaining -= consumed;
            bytes = bytes.get(consumed..).unwrap_or(&[]);
            if self.preface_remaining != 0 {
                return;
            }
        }

        while !bytes.is_empty() {
            if let Some(remaining) = self.first_frame_payload_remaining.as_mut() {
                let consumed = (*remaining).min(bytes.len());
                *remaining -= consumed;
                bytes = bytes.get(consumed..).unwrap_or(&[]);
                if *remaining == 0 {
                    if self.first_frame_is_settings {
                        self.signal_first_settings();
                    }
                    return;
                }
                continue;
            }

            let missing = H2_FRAME_HEADER_BYTES - self.frame_header_length;
            let consumed = missing.min(bytes.len());
            if let (Some(dst), Some(src)) = (
                self.frame_header
                    .get_mut(self.frame_header_length..self.frame_header_length + consumed),
                bytes.get(..consumed),
            ) {
                dst.copy_from_slice(src);
            }
            self.frame_header_length += consumed;
            bytes = bytes.get(consumed..).unwrap_or(&[]);
            if self.frame_header_length != H2_FRAME_HEADER_BYTES {
                return;
            }

            let payload_length = usize::from(self.frame_header[0]) << 16
                | usize::from(self.frame_header[1]) << 8
                | usize::from(self.frame_header[2]);
            let stream_id = u32::from_be_bytes([
                self.frame_header[5],
                self.frame_header[6],
                self.frame_header[7],
                self.frame_header[8],
            ]) & 0x7fff_ffff;
            self.first_frame_is_settings =
                self.frame_header[3] == H2_SETTINGS_FRAME_TYPE && stream_id == 0;
            self.first_frame_payload_remaining = Some(payload_length);
            if payload_length == 0 {
                if self.first_frame_is_settings {
                    self.signal_first_settings();
                }
                return;
            }
        }
    }

    fn signal_first_settings(&mut self) {
        if let Some(first_settings) = self.first_settings.take() {
            let _ = first_settings.send(());
        }
    }
}

impl<IO> AsyncRead for FirstSettingsIo<IO>
where
    IO: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let filled_before = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(context, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.observe_read(buffer.filled().get(filled_before..).unwrap_or(&[]));
        }
        result
    }
}

impl<IO> AsyncWrite for FirstSettingsIo<IO>
where
    IO: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<Result<usize, io::Error>> {
        Pin::new(&mut self.inner).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

impl<IO: weneed_platform_net::RecordPlaintextBudget> weneed_platform_net::RecordPlaintextBudget
    for FirstSettingsIo<IO>
{
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.inner.effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.inner.preferred_write_chunk()
    }
}

/// Public request/connection composition for one already-authenticated H2 IO.
///
/// Legacy requests stay connection-local and are passed intact to `legacy`.
/// Enhanced application sessions are sent through a bounded Tokio channel;
/// the receiver must own and drive each session independently of the physical H2
/// connection. This separation is required for reliable GET/parent recovery.
#[derive(Clone)]
pub struct XhttpH2ConnectionService {
    #[cfg(any(test, feature = "test-support"))]
    soak_tcp: Option<crate::h2_legacy_reset_test_proof::TcpTuple>,
    envelope: XhttpH2RequestEnvelope,
    policy: XhttpH2ConnectionPolicy,
    max_header_list_size: u32,
    cancellation: CancellationToken,
    normal_peer_close: bool,
}

impl XhttpH2ConnectionService {

    pub fn packet_backpressure_observer(
        &self,
    ) -> Arc<crate::xhttp_h2_packet_backpressure::H2PacketBackpressureObserver> {
        self.envelope.packet_backpressure_observer()
    }

    /// Validates every fallible configuration-derived value used by
    /// [`Self::spawn_with_policy`] without creating a registry, runtime, thread,
    /// socket, or other persistent resource.
    ///
    /// # Errors
    ///
    /// Returns the same typed configuration failure as service construction.
    pub fn validate_config(
        plan: &XhttpPlan,
    ) -> Result<(), XhttpH2ConnectionServiceBuildError> {
        XhttpH2RequestEnvelope::validate_config(plan)?;
        Ok(())
    }

    pub fn application_registry(&self) -> crate::XhttpSessionRegistry {
        self.envelope.application_registry()
    }

    /// Builds a connection service with default local resource limits.
    ///
    /// # Errors
    ///
    /// Returns a validated-envelope construction failure.
    pub fn spawn(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
    ) -> Result<Self, XhttpH2ConnectionServiceBuildError> {
        Self::spawn_with_policy(plan, cancellation, diagnostic_default_policy())
    }

    /// Builds a connection service with explicit local resource limits.
    ///
    /// # Errors
    ///
    /// Returns a validated-envelope construction failure.
    pub fn spawn_with_policy(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
        policy: XhttpH2ConnectionPolicy,
    ) -> Result<Self, XhttpH2ConnectionServiceBuildError> {
        let envelope = XhttpH2RequestEnvelope::spawn(plan, cancellation.clone())?;
        Ok(Self::from_envelope(plan, cancellation, policy, envelope))
    }

    #[cfg(feature = "transport-xhttp")]
    /// # Errors
    ///
    /// Returns `XhttpH2ConnectionServiceBuildError` if validation, state transition, or transport execution fails.
    pub fn spawn_listener(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
        policy: XhttpH2ConnectionPolicy,
        registry_policy: crate::XhttpSessionRegistryPolicy,
    ) -> Result<Self, XhttpH2ConnectionServiceBuildError> {
        let envelope =
            XhttpH2RequestEnvelope::spawn_listener(plan, cancellation.clone(), registry_policy)?;
        Ok(Self::from_envelope(plan, cancellation, policy, envelope).with_normal_peer_close())
    }

    #[cfg(feature = "transport-xhttp")]
    pub fn envelope(&self) -> &XhttpH2RequestEnvelope {
        &self.envelope
    }

    #[cfg(feature = "transport-xhttp")]
    #[must_use]
    pub fn with_trusted_proxies(
        mut self,
        trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
        unix_error_log: Option<(Arc<weneed_platform_net::log_runtime::LogRuntime>, Box<str>)>,
    ) -> Self {
        self.envelope = self.envelope.with_trusted_proxies(trusted_proxies, unix_error_log);
        self
    }

    fn from_envelope(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
        policy: XhttpH2ConnectionPolicy,
        envelope: XhttpH2RequestEnvelope,
    ) -> Self {
        Self {
            #[cfg(any(test, feature = "test-support"))]
            soak_tcp: None,
            envelope,
            policy,
            max_header_list_size: protocol_header_limit(plan),
            cancellation,
            normal_peer_close: false,
        }
    }

    #[must_use]
    pub fn with_normal_peer_close(mut self) -> Self {
        self.normal_peer_close = true;
        self
    }

    #[must_use]
    pub const fn policy(&self) -> XhttpH2ConnectionPolicy {
        self.policy
    }

    /// Serves one already-authenticated physical H2 connection.
    ///
    /// `legacy` owns stream requests (`stream-one`, `stream-up`, `stream-down`)
    /// for this physical connection; `packet-up` requests are admitted directly
    /// by the shared session registry.
    ///
    /// Request-level route, legacy, and panic failures are isolated
    /// and returned in the report. Only H2 handshake/connection failures are
    /// method errors.
    ///
    /// # Errors
    ///
    /// Returns a handshake, timeout, cancellation, or physical-H2 failure.
    pub async fn serve<IO, L, LF, LE>(
        &self,
        io: IO,
        legacy: L,
    ) -> Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        L: Fn(XhttpH2LegacyRequest) -> LF + Send + Sync + 'static,
        LF: Future<Output = Result<(), LE>> + Send + 'static,
        LE: fmt::Display + Send + 'static,
    {
        self.serve_scoped(io, legacy, None, None, None, None).await
    }

    /// # Errors
    ///
    /// Returns `XhttpH2ConnectionError` if validation, state transition, or transport execution fails.
    pub async fn serve_with_connection_cancellation<IO, L, LF, LE>(
        &self,
        io: IO,
        legacy: L,
        connection_cancellation: CancellationToken,
        connection_cancellation_poll: Duration,
        peer: Option<SocketAddr>,
    ) -> Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        L: Fn(XhttpH2LegacyRequest) -> LF + Send + Sync + 'static,
        LF: Future<Output = Result<(), LE>> + Send + 'static,
        LE: fmt::Display + Send + 'static,
    {
        let endpoint = peer.map(|addr| {
            let local = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
            weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(local, addr)
        });
        self.serve_with_connection_cancellation_and_endpoint(
            io,
            legacy,
            connection_cancellation,
            connection_cancellation_poll,
            endpoint,
        )
        .await
    }

    /// # Errors
    ///
    /// Returns `XhttpH2ConnectionError` if validation, state transition, or transport execution fails.
    pub async fn serve_with_connection_cancellation_and_endpoint<IO, L, LF, LE>(
        &self,
        io: IO,
        legacy: L,
        connection_cancellation: CancellationToken,
        connection_cancellation_poll: Duration,
        endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    ) -> Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        L: Fn(XhttpH2LegacyRequest) -> LF + Send + Sync + 'static,
        LF: Future<Output = Result<(), LE>> + Send + 'static,
        LE: fmt::Display + Send + 'static,
    {
        self.serve_with_connection_cancellation_endpoint_and_mtls(
            io,
            legacy,
            (connection_cancellation, connection_cancellation_poll),
            endpoint,
            None,
        )
        .await
    }

    /// # Errors
    ///
    /// Returns `XhttpH2ConnectionError` if validation, state transition, or transport execution fails.
    pub async fn serve_with_connection_cancellation_endpoint_and_mtls<IO, L, LF, LE>(
        &self,
        io: IO,
        legacy: L,
        connection_cancellation: (CancellationToken, Duration),
        endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
        mtls_admission: Option<ClientCertificateAdmission>,
    ) -> Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        L: Fn(XhttpH2LegacyRequest) -> LF + Send + Sync + 'static,
        LF: Future<Output = Result<(), LE>> + Send + 'static,
        LE: fmt::Display + Send + 'static,
    {
        self.serve_scoped(
            io,
            legacy,
            Some(connection_cancellation),
            endpoint,
            mtls_admission,
            None,
        )
        .await
    }

    /// Serves one physical H2 connection while optionally capping outgoing H2 frame
    /// payloads to fit inside an outer TLS record plaintext budget.
    ///
    /// # Errors
    ///
    /// Returns a handshake, timeout, cancellation, or physical-H2 failure.
    pub async fn serve_with_connection_cancellation_endpoint_mtls_and_budget<IO, L, LF, LE>(
        &self,
        io: IO,
        legacy: L,
        connection_cancellation: (CancellationToken, Duration),
        endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
        mtls_admission: Option<ClientCertificateAdmission>,
        effective_max_plaintext: Option<usize>,
    ) -> Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        L: Fn(XhttpH2LegacyRequest) -> LF + Send + Sync + 'static,
        LF: Future<Output = Result<(), LE>> + Send + 'static,
        LE: fmt::Display + Send + 'static,
    {
        self.serve_scoped(
            io,
            legacy,
            Some(connection_cancellation),
            endpoint,
            mtls_admission,
            effective_max_plaintext,
        )
        .await
    }

    fn observe_graceful_shutdown(report: &XhttpH2ConnectionReport, inflight: usize) {
        weneed_transport_core::diag_observe::note_lifecycle_event("server:graceful_shutdown", || format!(
            "accepted={};completed={};route_failures={};legacy_failures={};inflight_requests={}",
            report.accepted_requests, report.completed_requests,
            report.route_failures, report.legacy_failures, inflight,
        ));
    }
    fn observe_accept_error(
        source: &h2::Error, report: &XhttpH2ConnectionReport,
        #[cfg(any(test, feature = "test-support"))] tcp: Option<crate::h2_legacy_reset_test_proof::TcpTuple>,
    ) {
        #[cfg(any(test, feature = "test-support"))]
        observe_test_connection_error(source, tcp, report);
        weneed_transport_core::diag_observe::note_lifecycle_event("server:accept_error", || format!(
            "{}|accepted={};route_failures={};legacy_failures={}",
            diag_detail_of_h2_error(source), report.accepted_requests,
            report.route_failures, report.legacy_failures,
        ));
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep H2 connection accept, first-SETTINGS timeout, mTLS invalidation, and normal close drain in one select loop"
    )]
    #[allow(
        clippy::too_many_arguments,
        reason = "Connection loop retains explicit routes, report, cancellation, and aligned H2 frame budget"
    )]
    async fn serve_connection_loop(
        &self,
        connection: &mut h2::server::Connection<FirstSettingsIo<H2HandshakeIo>, Bytes>,
        requests: &mut JoinSet<RequestCompletion>,
        state: ConnectionLoopRefs<'_>,
        routes: ConnectionRouteRefs<'_>,
        (mut cancellation, mut first_settings): ConnectionWaiters<'_>,
        mtls_admission: Option<ClientCertificateAdmission>,
        aligned_data_frame: Option<usize>,
    ) -> Result<(), ConnectionLoopFailure> {
        let (report, awaiting_first_settings) = state;
        let (envelope, legacy) = routes;
        let mut normal_close = normal_close::Budget::default();
        // Stack-owned and never polled while the connection remains active.
        let normal_timer = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(normal_timer);
        let mtls_monitoring = mtls_admission
            .as_ref()
            .is_some_and(ClientCertificateAdmission::needs_monitoring);
        let mut mtls_draining = false;
        let mtls_drain_cap = mtls_drain_timeout(None);
        let mtls_drain_timer = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(mtls_drain_timer);
        let mtls_wait_admission = mtls_admission.clone();
        let mtls_wait = async move {
            match mtls_wait_admission {
                Some(adm) if adm.needs_monitoring() => adm.wait_invalidated().await,
                _ => std::future::pending::<ClientAuthStatus>().await,
            }
        };
        tokio::pin!(mtls_wait);
        loop {
            tokio::select! {
                biased;
                () = &mut cancellation => {
                    if connection.peer_close_started_at().is_some() {
                        normal_close.observe(connection.peer_close_started_at(), normal_timer.as_mut(), self.policy.shutdown_timeout());
                        return normal_close::drain(connection, requests, (envelope, legacy), report,
                            &mut normal_close, normal_timer.as_mut(), self.policy.shutdown_timeout(), aligned_data_frame).await;
                    }
                    connection.disable_peer_close_wait_before_start();
                    report.graceful_shutdowns += 1;
                    Self::observe_graceful_shutdown(report, requests.len());
                    connection.graceful_shutdown();
                    drain_connection(
                        connection,
                        requests,
                        envelope,
                        legacy,
                        report,
                        self.policy.shutdown_timeout(),
                        aligned_data_frame,
                    ).await;
                    return Ok(());
                }
                mtls_status = &mut mtls_wait, if mtls_monitoring && !mtls_draining => {
                    mtls_draining = true;
                    connection.disable_peer_close_wait_before_start();
                    report.graceful_shutdowns += 1;
                    Self::observe_graceful_shutdown(report, requests.len());
                    connection.graceful_shutdown();
                    let explicitly_revoked = matches!(
                        mtls_status,
                        ClientAuthStatus::GenerationRotated { still_verified: false }
                    );
                    if explicitly_revoked {
                        requests.abort_all();
                        while let Some(res) = requests.join_next().await {
                            report.record_join(res);
                        }
                        let _ = timeout(
                            Duration::from_millis(200),
                            std::future::poll_fn(|cx| connection.poll_closed(cx)),
                        )
                        .await;
                        return Ok(());
                    }
                    if requests.is_empty() {
                        let _ = timeout(
                            Duration::from_millis(200),
                            std::future::poll_fn(|cx| connection.poll_closed(cx)),
                        )
                        .await;
                        return Ok(());
                    }
                    mtls_drain_timer.as_mut().reset(TokioInstant::now() + mtls_drain_cap);
                }
                () = &mut mtls_drain_timer, if mtls_draining => {
                    requests.abort_all();
                    while let Some(res) = requests.join_next().await {
                        report.record_join(res);
                    }
                    return Ok(());
                }
                first_settings_result = &mut first_settings, if *awaiting_first_settings => {
                    if first_settings_result.is_err() {
                        weneed_transport_core::diag_observe::note_lifecycle_event(
                            "server:abrupt_settings_timeout",
                            || format!("accepted={}", report.accepted_requests),
                        );
                        connection.abrupt_shutdown(Reason::SETTINGS_TIMEOUT);
                        drain_request_tasks(
                            requests,
                            report,
                            self.policy.shutdown_timeout(),
                        ).await;
                        return Err(ConnectionLoopFailure::FirstSettingsTimedOut);
                    }
                    *awaiting_first_settings = false;
                }
                accepted = normal_close.accept(connection, normal_timer.as_mut(), self.policy.shutdown_timeout()) => match accepted {
                    Err(normal_close::Failure::TimedOut) => return Err(normal_close::timeout(requests, report, &normal_close).await),
                    Ok(Some((request, mut respond))) => {
                        if mtls_draining
                            || mtls_admission
                                .as_ref()
                                .is_some_and(|adm| !adm.allows_request())
                        {
                            // Reject post-invalidation / racing stream at stream level (403 Forbidden)
                            // without tearing down already-admitted draining streams on this connection.
                            let mut response = http::Response::new(());
                            *response.status_mut() = http::StatusCode::FORBIDDEN;
                            response.headers_mut().insert(
                                http::header::CACHE_CONTROL,
                                http::HeaderValue::from_static("no-store"),
                            );
                            let _ = respond.send_response(response, true);
                            if !mtls_draining {
                                mtls_draining = true;
                                connection.disable_peer_close_wait_before_start();
                                report.graceful_shutdowns += 1;
                                Self::observe_graceful_shutdown(report, requests.len());
                                connection.graceful_shutdown();
                                if mtls_admission
                                    .as_ref()
                                    .is_some_and(ClientCertificateAdmission::is_explicitly_revoked)
                                {
                                    requests.abort_all();
                                    while let Some(res) = requests.join_next().await {
                                        report.record_join(res);
                                    }
                                    return Ok(());
                                }
                                if requests.is_empty() {
                                    let _ = timeout(Duration::from_millis(200), connection.accept()).await;
                                    return Ok(());
                                }
                                mtls_drain_timer
                                    .as_mut()
                                    .reset(TokioInstant::now() + mtls_drain_cap);
                            }
                            continue;
                        }
                        report.accepted_requests += 1;
                        let req_mtls = mtls_admission
                            .as_ref()
                            .filter(|adm| adm.has_client_auth_policy())
                            .map(|adm| XhttpMtlsRequestAuth::from_admission(adm).with_inflight_permit());
                        spawn_request(
                            requests,
                            (*envelope).clone(),
                            Arc::clone(legacy),
                            (request, respond),
                            req_mtls,
                            aligned_data_frame,
                            #[cfg(any(test, feature = "test-support"))]
                            report.test_reset_trace.clone(),
                        );
                    }
                    Err(normal_close::Failure::Connection(source)) => {
                        Self::observe_accept_error(&source, report,
                            #[cfg(any(test, feature = "test-support"))] self.soak_tcp,
                        );
                        if normal_close.started() {
                            let _ = normal_close::join_requests(requests, report, normal_timer.as_mut(), &normal_close).await;
                        } else {
                            drain_request_tasks(requests, report, self.policy.shutdown_timeout()).await;
                        }
                        return Err(ConnectionLoopFailure::Connection(source));

                    }
                    Ok(None) => {
                        if normal_close.started() {
                            return normal_close::join_requests(requests, report, normal_timer.as_mut(), &normal_close).await;
                        }
                        drain_request_tasks(
                            requests,
                            report,
                            self.policy.shutdown_timeout(),
                        ).await;
                        return Ok(());
                    }
                },
                completed = requests.join_next(), if !requests.is_empty() => {
                    if let Some(result) = completed {
                        report.record_join(result);
                    }
                    if mtls_draining && requests.is_empty() {
                        let _ = timeout(
                            Duration::from_millis(200),
                            std::future::poll_fn(|cx| connection.poll_closed(cx)),
                        )
                        .await;
                        return Ok(());
                    }
                }
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn initialize_connection_trace(&self, report: &mut XhttpH2ConnectionReport) {
        report.test_reset_trace = Some(
            crate::h2_legacy_reset_test_proof::ConnectionTrace::new()
                .with_soak_tcp(self.soak_tcp),
        );
    }

    async fn serve_scoped<IO, L, LF, LE>(
        &self,
        io: IO,
        legacy: L,
        connection_cancellation: Option<(CancellationToken, Duration)>,
        endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
        mtls_admission: Option<ClientCertificateAdmission>,
        effective_max_plaintext: Option<usize>,
    ) -> Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        L: Fn(XhttpH2LegacyRequest) -> LF + Send + Sync + 'static,
        LF: Future<Output = Result<(), LE>> + Send + 'static,
        LE: fmt::Display + Send + 'static,
    {
        let io: BoxedH2ServerIo = Box::new(io);
        let legacy: DynLegacyHandler = Arc::new(move |request| {
            let fut = legacy(request);
            Box::pin(async move { fut.await.map_err(|error| format!("{error}")) })
        });
        self.serve_scoped_dyn(
            io,
            legacy,
            connection_cancellation,
            endpoint,
            mtls_admission,
            effective_max_plaintext,
        )
        .await
    }

    async fn serve_scoped_dyn(
        &self,
        io: BoxedH2ServerIo,
        legacy: DynLegacyHandler,
        connection_cancellation: Option<(CancellationToken, Duration)>,
        endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
        mtls_admission: Option<ClientCertificateAdmission>,
        effective_max_plaintext: Option<usize>,
    ) -> Result<XhttpH2ConnectionReport, XhttpH2ConnectionError> {
        let envelope = self.envelope.with_packet_connection_endpoint(
            connection_cancellation
                .as_ref()
                .map(|(token, _)| token.clone()),
            endpoint,
        );
        let (mut connection, first_settings) = handshake_h2(
            io,
            self.policy,
            self.max_header_list_size,
            self.cancellation.clone(),
            connection_cancellation.clone(),
            effective_max_plaintext,
        )
        .await?;
        if self.normal_peer_close { connection.enable_peer_close_wait(); }
        let mut cancellation = Box::pin(wait_for_any_cancellation(
            self.cancellation.clone(),
            self.policy.cancellation_poll_interval(),
            connection_cancellation,
        ));
        let mut first_settings = Box::pin(timeout(
            self.policy.first_settings_timeout(),
            first_settings,
        ));
        let mut awaiting_first_settings = true;

        let mut requests = JoinSet::new();
        let mut report = XhttpH2ConnectionReport::default();
        #[cfg(any(test, feature = "test-support"))]
        self.initialize_connection_trace(&mut report);
        let aligned_data_frame = aligned_h2_data_frame_bytes(effective_max_plaintext);
        let result = self.serve_connection_loop(
            &mut connection,
            &mut requests,
            (&mut report, &mut awaiting_first_settings),
            (&envelope, &legacy),
            (&mut cancellation, &mut first_settings),
            mtls_admission,
            aligned_data_frame,
        ).await;
        report.into_connection_result(result)
    }
}

type FirstSettingsFuture<'a> = &'a mut (dyn Future<
    Output = Result<Result<(), oneshot::error::RecvError>, tokio::time::error::Elapsed>,
> + Unpin
         + Send);
type ConnectionWaiters<'a> = (
    &'a mut (dyn Future<Output = ()> + Unpin + Send),
    FirstSettingsFuture<'a>,
);
type ConnectionLoopRefs<'a> = (
    &'a mut XhttpH2ConnectionReport,
    &'a mut bool,
);
type ConnectionRouteRefs<'a> = (
    &'a XhttpH2RequestEnvelope,
    &'a DynLegacyHandler,
);
/// Extension inserted into accepted HTTP/2 requests carrying the local
/// aligned `DATA` payload budget (`effective_max_plaintext - 9`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XhttpH2AlignedDataFrame(pub usize);

enum ConnectionLoopFailure {
    FirstSettingsTimedOut,
    NormalCloseTimedOut { started: Instant, deadline: Instant },
    Connection(h2::Error),
}

/// Observation only: classifies one server-side h2 connection
/// error into a bounded kind + wire reason string. Pure read.
fn diag_detail_of_h2_error(error: &h2::Error) -> String {
    let kind = if error.is_io() {
        "io"
    } else if error.is_go_away() {
        "go_away"
    } else if error.is_reset() {
        "rst"
    } else {
        "other"
    };
    let reason = error
        .reason()
        .map_or_else(|| "none".to_string(), |reason| format!("{reason:?}"));
    format!("kind={kind};reason={reason}")
}

#[cfg(any(test, feature = "test-support"))]
fn observe_test_connection_error(
    error: &h2::Error,
    tcp: Option<crate::h2_legacy_reset_test_proof::TcpTuple>,
    report: &XhttpH2ConnectionReport,
) {
    if !weneed_transport_core::diag_observe::enabled() {
        return;
    }
    weneed_transport_core::diag_observe::note_lifecycle_event("server:accept_error_source", || {
        let detail: String = format!("{error:?}").chars().take(512).collect();
        let io = error.get_io().map(|source| (source.kind(), source.raw_os_error()));
        format!(
            "tcp={tcp:?}|io={io:?}|error={detail}|accepted={}|completed={}|route_failures={}|legacy_failures={}",
            report.accepted_requests,
            report.completed_requests,
            report.route_failures,
            report.legacy_failures,
        )
    });
}

async fn handshake_h2(
    io: H2HandshakeIo,
    policy: XhttpH2ConnectionPolicy,
    max_header_list_size: u32,
    cancellation: CancellationToken,
    connection_cancellation: Option<(CancellationToken, Duration)>,
    effective_max_plaintext: Option<usize>,
) -> Result<
    (
        h2::server::Connection<FirstSettingsIo<H2HandshakeIo>, Bytes>,
        oneshot::Receiver<()>,
    ),
    XhttpH2ConnectionError,
> {
    let mut builder = h2::server::Builder::new();
    builder.header_table_size(DEFAULT_H2_HEADER_TABLE_SIZE);
    builder.max_concurrent_streams(policy.max_concurrent_streams());
    configure_default_server_receive_windows(&mut builder);
    builder.max_frame_size(DEFAULT_H2_MAX_READ_FRAME_SIZE);
    builder.max_header_list_size(max_header_list_size);
    builder.enable_connect_protocol();
    if let Some(cap) = aligned_h2_data_frame_bytes(effective_max_plaintext)
        .and_then(|v| u32::try_from(v).ok())
    {
        builder.max_send_frame_size(cap);
    }
    let (io, first_settings) = FirstSettingsIo::new(io);
    let handshake = builder.handshake(io);
    let mut cancellation = Box::pin(wait_for_any_cancellation(
        cancellation,
        policy.cancellation_poll_interval(),
        connection_cancellation,
    ));
    let connection = tokio::select! {
        biased;
        () = &mut cancellation => return Err(XhttpH2ConnectionError::CancelledDuringHandshake),
        result = timeout(policy.handshake_timeout(), handshake) => match result {
            Ok(Ok(connection)) => connection,
            Ok(Err(error)) => return Err(XhttpH2ConnectionError::Handshake(error)),
            Err(_) => return Err(XhttpH2ConnectionError::HandshakeTimedOut),
        },
    };
    Ok((connection, first_settings))
}

impl fmt::Debug for XhttpH2ConnectionService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH2ConnectionService")
            .field("policy", &self.policy)
            .field("max_header_list_size", &self.max_header_list_size)
            .field("cancelled", &self.cancellation.is_cancelled())
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-support"))]
fn record_completed_request(
    trace: &crate::h2_legacy_reset_test_proof::RequestTrace,
    completed: &RequestCompletion,
) {
    use crate::h2_legacy_reset_test_proof::CompletionKind as Kind;
    // Existing Legacy-specific facts keep their original producer.
    match completed {
        RequestCompletion::Legacy => trace.finished(false),
        RequestCompletion::LegacyFailure(_) => trace.finished(true),
        _ => (),
    }
    let (kind, detail) = match completed {
        RequestCompletion::Legacy => (Kind::Legacy, None),
        RequestCompletion::Handled => (Kind::Handled, None),
        RequestCompletion::PacketAdmissionRejected(_, failure) => (
            Kind::PacketAdmissionRejected {
                response_failed: failure.is_some(),
            },
            failure.as_deref(),
        ),
        RequestCompletion::RouteFailure(error) => {
            (Kind::RouteFailure, Some(error.as_str()))
        }
        RequestCompletion::LegacyFailure(error) => {
            (Kind::LegacyFailure, Some(error.as_str()))
        }
    };
    trace.finished_request(kind, detail);
}

fn spawn_request(
    requests: &mut JoinSet<RequestCompletion>,
    envelope: XhttpH2RequestEnvelope,
    legacy: DynLegacyHandler,
    (mut request, respond): (
        http::Request<h2::RecvStream>,
        h2::server::SendResponse<Bytes>,
    ),
    mtls_auth: Option<XhttpMtlsRequestAuth>,
    aligned_data_frame: Option<usize>,
    #[cfg(any(test, feature = "test-support"))] trace: Option<crate::h2_legacy_reset_test_proof::ConnectionTrace>,
) {
    if let Some(cap) = aligned_data_frame {
        request.extensions_mut().insert(XhttpH2AlignedDataFrame(cap));
    }
    #[cfg(any(test, feature = "test-support"))]
    let request_trace = trace.map(|trace| {
        let observed = trace.request(
            request.body().stream_id().as_u32(),
            request.method().as_str(),
        );
        observed.http_path(request.uri().path());
        request.extensions_mut().insert(Arc::clone(&observed));
        observed
    });
    requests.spawn(async move {
        let operation = async move {
            let route_fut = async move {
                match envelope.route_h2(request, respond).await {
                    Ok(XhttpH2ApplicationRoute::Legacy(request)) => match legacy(request).await {
                        Ok(()) => RequestCompletion::Legacy,
                        Err(error) => RequestCompletion::LegacyFailure(error),
                    },
                    Ok(XhttpH2ApplicationRoute::Handled(mut request)) => {
                        let packet_rejection = request.take_packet_rejection();
                        packet_rejection.map_or(RequestCompletion::Handled, |fact| {
                            RequestCompletion::PacketAdmissionRejected(fact, None)
                        })
                    }
                    Err(error) => {
                        if let Some(rejection) = error.packet_rejection() {
                            RequestCompletion::PacketAdmissionRejected(
                                rejection.clone(),
                                Some(format_route_failure(&error)),
                            )
                        } else {
                            RequestCompletion::RouteFailure(format_route_failure(&error))
                        }
                    }
                }
            };
            if let Some(auth) = mtls_auth {
                scope_xhttp_mtls_auth(auth, Box::pin(route_fut)).await
            } else {
                Box::pin(route_fut).await
            }
        };
        let completed = operation.await;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(trace) = request_trace {
            record_completed_request(&trace, &completed);
        }
        completed
    });
}

async fn drain_connection(
    connection: &mut h2::server::Connection<FirstSettingsIo<H2HandshakeIo>, Bytes>,
    requests: &mut JoinSet<RequestCompletion>,
    envelope: &XhttpH2RequestEnvelope,
    legacy: &DynLegacyHandler,
    report: &mut XhttpH2ConnectionReport,
    shutdown_timeout: Duration,
    aligned_data_frame: Option<usize>,
) {
    let deadline = TokioInstant::now() + shutdown_timeout;
    let mut connection_closed = false;
    loop {
        if connection_closed && requests.is_empty() {
            return;
        }
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => {
                report.drain_timeouts += 1;
                if !connection_closed {
                    weneed_transport_core::diag_observe::note_lifecycle_event(
                        "server:drain_timeout",
                        || format!(
                            "accepted={};completed={};route_failures={};legacy_failures={}",
                            report.accepted_requests,
                            report.completed_requests,
                            report.route_failures,
                            report.legacy_failures
                        ),
                    );
                    connection.abrupt_shutdown(Reason::CANCEL);
                }
                abort_request_tasks(requests, report).await;
                return;
            }
            accepted = connection.accept(), if !connection_closed => match accepted {
                Some(Ok((request, respond))) => {
                    report.accepted_requests += 1;
                    spawn_request(
                        requests,
                        envelope.clone(),
                        Arc::clone(legacy),
                        (request, respond),
                        None,
                        aligned_data_frame,
                        #[cfg(any(test, feature = "test-support"))]
                        report.test_reset_trace.clone(),
                    );
                }
                Some(Err(error)) => {
                    report.record_shutdown_failure(format!("XHTTP H2 shutdown failed: {error}"));
                    connection_closed = true;
                }
                None => connection_closed = true,
            },
            completed = requests.join_next(), if !requests.is_empty() => {
                if let Some(result) = completed {
                    report.record_join(result);
                }
            }
        }
    }
}

async fn drain_request_tasks(
    requests: &mut JoinSet<RequestCompletion>,
    report: &mut XhttpH2ConnectionReport,
    shutdown_timeout: Duration,
) {
    let deadline = TokioInstant::now() + shutdown_timeout;
    while !requests.is_empty() {
        match timeout_at(deadline, requests.join_next()).await {
            Ok(Some(result)) => report.record_join(result),
            Ok(None) => return,
            Err(_) => {
                report.drain_timeouts += 1;
                abort_request_tasks(requests, report).await;
                return;
            }
        }
    }
}

async fn abort_request_tasks(
    requests: &mut JoinSet<RequestCompletion>,
    report: &mut XhttpH2ConnectionReport,
) {
    requests.abort_all();
    while let Some(result) = requests.join_next().await {
        report.record_join(result);
    }
}

async fn wait_for_any_cancellation(
    cancellation: CancellationToken,
    _poll_interval: Duration,
    connection_cancellation: Option<(CancellationToken, Duration)>,
) {
    // Keep the interval-bearing policy/API shape for compatibility with the
    // other connection adapters, but do not create one periodic timer per H2
    // connection now that both tokens provide wake-driven notification.
    if let Some((connection_cancellation, _connection_poll_interval)) = connection_cancellation {
        tokio::select! {
            () = cancellation.cancelled() => {}
            () = connection_cancellation.cancelled() => {}
        }
    } else {
        cancellation.cancelled().await;
    }
}

fn validate_duration(
    duration: Duration,
    zero: XhttpH2ConnectionPolicyError,
    out_of_range: XhttpH2ConnectionPolicyError,
) -> Result<(), XhttpH2ConnectionPolicyError> {
    if duration.is_zero() {
        return Err(zero);
    }
    if Instant::now().checked_add(duration).is_none() {
        return Err(out_of_range);
    }
    Ok(())
}

#[must_use]
pub fn protocol_header_limit(plan: &XhttpPlan) -> u32 {
    if let Some(limits) = plan.native_header_limits() {
        return limits.protocol;
    }
    let configured = u32::try_from(plan.server_max_header_bytes()).unwrap_or(0);
    let max_header_bytes = if configured == 0 {
        DEFAULT_SERVER_MAX_HEADER_BYTES
    } else {
        configured
    };
    max_header_bytes.saturating_add(H2_HEADER_FIELD_OVERHEAD * TYPICAL_H2_HEADER_COUNT)
}

fn bounded_failure(mut error: String) -> Box<str> {
    if error.len() > MAX_RECORDED_FAILURE_BYTES {
        let mut boundary = MAX_RECORDED_FAILURE_BYTES;
        while !error.is_char_boundary(boundary) {
            boundary -= 1;
        }
        error.truncate(boundary);
    }
    error.into_boxed_str()
}

fn format_route_failure(error: &XhttpH2ApplicationRouterError) -> String {
    format!("XHTTP H2 request routing failed: {error}")
}

#[derive(Debug)]
enum RequestCompletion {
    PacketAdmissionRejected(crate::PacketAdmissionRejection, Option<String>),
    Legacy,
    Handled,
    RouteFailure(String),
    LegacyFailure(String),
}

#[cfg(test)]
mod tests;
