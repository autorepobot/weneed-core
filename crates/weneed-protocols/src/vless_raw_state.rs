// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Raw-session facts retain metadata only, never socket or payload ownership.
use std::io;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Instant;

use crate::PlatformNetworkError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessRawSecurity {
    Plain,
    Reality,
    Tls,
}

/// Typed cancellation produced when the physical path lease governing raw IO
/// is revoked. Its identity, not the display text, is the cancellation proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NetworkPathLeaseInvalidated;

impl std::fmt::Display for NetworkPathLeaseInvalidated {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("network path lease invalidated")
    }
}

impl std::error::Error for NetworkPathLeaseInvalidated {}

/// Inspect typed IO wrappers without discarding the immediate payload of
/// an `io::Error`. Bound the walk even for a cyclic custom error source.
pub(crate) fn io_error_chain(
    error: &io::Error,
) -> impl Iterator<Item = &(dyn std::error::Error + 'static)> {
    let root: &(dyn std::error::Error + 'static) = error;
    std::iter::successors(Some(root), |&source| {
        source
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .map(|inner| inner as &(dyn std::error::Error + 'static))
            .or_else(|| {
                source
                    .downcast_ref::<Arc<io::Error>>()
                    .map(|inner| inner.as_ref() as &(dyn std::error::Error + 'static))
            })
            .or_else(|| source.source())
    })
    .take(16)
}

/// Body wiring selected by the validated outbound configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessRawBodyMode {
    Plain,
    Vision,
    Encrypted,
    VisionEncrypted,
    Vmess,
}

/// Observed VLESS Encryption handshake flight shape.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessRawEncryptionHandshake {
    ZeroRtt,
    OneRtt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessRawPhase {
    Connect,
    Authentication,
    /// VLESS Encryption client handshake (flight write, gap sleeps, server
    /// prefix read) before the VLESS request header.
    EncryptionHandshake,
    RequestHeader,
    ResponseHeader,
    Read,
    Write,
    Shutdown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessRawFailureKind {
    Grpc(crate::GrpcFailureKind),
    #[cfg(feature = "transport-xhttp-h3")]
    XhttpH3Status(u16),
    Io(io::ErrorKind),
    Platform(PlatformNetworkError),
    Cancelled,
    Deadline,
    /// The local outbound forbids this relay before any wire request is sent.
    RelayDisabled,
    Authentication,
    RealityConnection,
    Tls,
    TlsCertificate,
    TlsAlert(u8),
    TlsDecryption,
    TlsProtocol,
    TlsMissingCloseNotify,
    TlsTruncatedRecord,
    HandshakeEof,
    HandshakeStalled,
    ProtocolVersion,
    VerificationPending,
    WebPkiFallback,
    /// VLESS Encryption handshake crypto/record-state failure.
    EncryptionHandshake,
    VlessVersion(u8),
    MalformedVless,
    /// Trojan request address or precomputed authentication data is invalid.
    MalformedTrojan,
    MalformedVmess,
    /// The negotiated `VMess` frame counter cannot advance safely.
    VmessNonceExhausted,
    UnexpectedAddons,
    Internal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessRawFailure {
    pub protocol: Option<&'static str>,
    pub phase: VlessRawPhase,
    pub kind: VlessRawFailureKind,
    pub raw_os_error: Option<i32>,
    pub observed_at: Instant,
}
impl std::fmt::Display for VlessRawFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = self.protocol.unwrap_or("outbound");
        write!(formatter, "{label} {:?}: {:?}", self.phase, self.kind)
    }
}
impl std::error::Error for VlessRawFailure {}

impl VlessRawFailure {
    #[must_use]
    pub fn new(phase: VlessRawPhase, kind: VlessRawFailureKind) -> Self {
        Self {
            protocol: None,
            phase,
            kind,
            raw_os_error: None,
            observed_at: Instant::now(),
        }
    }

    #[must_use]
    pub const fn with_protocol(mut self, protocol: &'static str) -> Self {
        self.protocol = Some(protocol);
        self
    }

    #[must_use]
    pub const fn with_protocol_if_unset(mut self, protocol: &'static str) -> Self {
        if self.protocol.is_none() {
            self.protocol = Some(protocol);
        }
        self
    }
    #[cfg(feature = "transport-grpc")]
    fn from_grpc_source(phase: VlessRawPhase, grpc: &crate::grpc_transport::GrpcIoError) -> Self {
        if matches!(grpc, crate::grpc_transport::GrpcIoError::PathLeaseInvalidated) {
            return Self::new(phase, VlessRawFailureKind::Cancelled);
        }
        let mut failure = Self::new(phase, VlessRawFailureKind::Grpc(grpc.category()));
        if let crate::grpc_transport::GrpcIoError::H2(error) = grpc {
            failure.raw_os_error = error.get_io().and_then(io::Error::raw_os_error);
        }
        failure
    }

    #[must_use]
    pub fn io(phase: VlessRawPhase, error: &io::Error) -> Self {
        for source in io_error_chain(error) {
            if let Some(failure) = source.downcast_ref::<Self>() {
                return *failure;
            }
            if matches!(
                source.downcast_ref::<weneed_vmess_wire::VmessError>(),
                Some(weneed_vmess_wire::VmessError::NonceExhausted)
            ) {
                return Self::new(phase, VlessRawFailureKind::VmessNonceExhausted);
            }
            if source.is::<NetworkPathLeaseInvalidated>() {
                return Self::new(phase, VlessRawFailureKind::Cancelled);
            }
            if source.is::<crate::raw_server_async_session::RawAsyncServerCancelled>() {
                return Self::new(phase, VlessRawFailureKind::Cancelled);
            }
            #[cfg(feature = "transport-ws")]
            if source.is::<crate::ws_transport::WsCancelled>() {
                return Self::new(phase, VlessRawFailureKind::Cancelled);
            }
            if let Some(error) = source.downcast_ref::<PlatformNetworkError>() {
                return Self::new(phase, VlessRawFailureKind::Platform(*error));
            }
            if let Some(error) = source.downcast_ref::<crate::NetworkAdmissionError>() {
                return Self::new(
                    phase,
                    VlessRawFailureKind::Platform(PlatformNetworkError::NetworkAdmission(
                        *error,
                    )),
                );
            }
            #[cfg(feature = "transport-grpc")]
            if let Some(grpc) = source.downcast_ref::<crate::grpc_transport::GrpcIoError>() {
                return Self::from_grpc_source(phase, grpc);
            }
            #[cfg(feature = "transport-grpc")]
            if let Some(grpc) = source.downcast_ref::<Arc<crate::grpc_transport::GrpcIoError>>()
            {
                return Self::from_grpc_source(phase, grpc);
            }
            #[cfg(feature = "transport-xhttp-h3")]
            if let Some(status) =
                source.downcast_ref::<crate::xhttp_h3_outbound::ResponseStatus>()
            {
                return Self::new(phase, VlessRawFailureKind::XhttpH3Status(status.0.as_u16()));
            }
        }
        Self {
            protocol: None,
            phase,
            kind: VlessRawFailureKind::Io(error.kind()),
            raw_os_error: error.raw_os_error(),
            observed_at: Instant::now(),
        }
    }

    #[must_use]
    pub fn tls(phase: VlessRawPhase, error: &io::Error) -> Self {
        let kind = if let Some(eof) = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<crate::raw_tls_async::RawTlsEof>())
        {
            match eof {
                crate::raw_tls_async::RawTlsEof::MissingCloseNotify => {
                    VlessRawFailureKind::TlsMissingCloseNotify
                }
                crate::raw_tls_async::RawTlsEof::TruncatedRecord => {
                    VlessRawFailureKind::TlsTruncatedRecord
                }
            }
        } else if let Some(tls) = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<rustls::Error>())
        {
            match tls {
                rustls::Error::InvalidCertificate(_) => VlessRawFailureKind::TlsCertificate,
                rustls::Error::AlertReceived(alert) => {
                    VlessRawFailureKind::TlsAlert(u8::from(*alert))
                }
                rustls::Error::DecryptError => VlessRawFailureKind::TlsDecryption,
                rustls::Error::PeerIncompatible(_) | rustls::Error::PeerMisbehaved(_) => {
                    VlessRawFailureKind::TlsProtocol
                }
                _ => VlessRawFailureKind::Tls,
            }
        } else {
            return Self::io(phase, error);
        };
        Self::new(phase, kind)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent observed transitions of different protocol layers"
)]
pub struct VlessRawIoSnapshot {
    /// Authentication/connection timestamps below refer to this reused parent
    /// when present, rather than claiming another physical handshake per RPC.
    pub grpc_parent_generation: Option<usize>,
    pub grpc_response_completion: Option<crate::GrpcResponseCompletion>,
    /// Actual local END submission or verified peer termination; neither is
    /// evidence that the reusable physical H2/TLS connection has closed.
    pub grpc_request_end: Option<crate::GrpcRequestEnd>,
    /// Per-stream pending/withdrawn send facts, including reset history.
    pub grpc_send: Option<crate::GrpcSendSnapshot>,
    pub security: Option<VlessRawSecurity>,
    pub tcp_or_tls_ready_at: Option<Instant>,
    pub authenticated_at: Option<Instant>,
    pub tcp_connected_at: Option<Instant>,
    pub tls_handshake_started_at: Option<Instant>,
    pub tls_handshake_completed_at: Option<Instant>,
    /// Actual ordinary TLS protocol version in the TLS wire representation.
    pub negotiated_tls_version: Option<u16>,
    /// Authenticated peer `close_notify` actually observed. WS retains its TLS
    /// processing time, independently of later carrier EOF/data drainage;
    /// other strict carriers retain their delivered-EOF observation time.
    pub tls_peer_close_notify_at: Option<Instant>,
    /// Escaped opaque ALPN bytes; never interpreted as a raw application protocol.
    pub negotiated_alpn_escaped: Option<String>,
    pub request_submitted_at: Option<Instant>,
    pub response_validated_at: Option<Instant>,
    pub first_payload_write_at: Option<Instant>,
    /// Successful local shutdown/END submission. A peer-terminated gRPC
    /// request uses `grpc_request_end` instead and leaves this unobserved.
    pub write_shutdown_at: Option<Instant>,
    pub transport_dropped_at: Option<Instant>,
    /// Native request-header accounting has started or an instrumented payload
    /// writer has been installed. The four write counters are defaults until then.
    pub carrier_write_observed: bool,
    pub request_header_accepted_bytes: usize,
    /// Failed or abandoned write may have accepted this many additional bytes.
    pub request_header_uncertain_bytes: Option<usize>,
    pub payload_write_accepted_bytes: u64,
    pub payload_write_uncertain_bytes: Option<usize>,
    pub write_wait_abandoned_at: Option<Instant>,
    pub payload_read_bytes: u64,
    pub response_header_bytes: usize,
    /// Body wiring actually selected for this session.
    pub body_mode: Option<VlessRawBodyMode>,
    /// Actual Reality raw IO transitions, distinct from requested bypass.
    pub reality_direct_read_committed: bool,
    pub reality_direct_write_committed: bool,
    /// Successful counts from the physical raw IO branches only.
    pub reality_direct_read_bytes: u64,
    pub reality_direct_write_accepted_bytes: u64,
    /// Actual end of the client's inner Encryption AEAD, never a request.
    /// Any remaining XOR mask and outer WS/TLS layers are retained.
    pub encryption_direct_read_committed: bool,
    pub encryption_direct_write_committed: bool,
    /// Successful Direct bytes delivered by the inner record codec only;
    /// already authenticated plaintext buffered before Direct is excluded.
    pub encryption_direct_read_bytes: u64,
    /// Successful Direct write acceptance by the inner record codec/facade.
    /// This is not socket completion or acknowledgement by the peer.
    pub encryption_direct_write_accepted_bytes: u64,
    pub encryption_handshake_started_at: Option<Instant>,
    pub encryption_handshake_completed_at: Option<Instant>,
    pub encryption_handshake_mode: Option<VlessRawEncryptionHandshake>,
    pub matched_asn: Option<String>,
    pub first_failure: Option<VlessRawFailure>,
    /// WS business closure and subsequent physical cleanup are independent.
    #[cfg(feature = "transport-ws")]
    pub ws_closure: Option<crate::ws_transport::WsClosureSnapshot>,
}

mod idle_expiry;
mod registry;
#[cfg(feature = "transport-xhttp-h3")]
pub(crate) use registry::CarrierActivity;
#[cfg(feature = "tun-tcp")]
pub use registry::RawNetworkCancellationProbe;

#[cfg(feature = "tun-tcp")]
impl RawNetworkCancellationProbe for weneed_platform_net::network_authority::NetworkCancellationProbe {
    fn observe_tun_flow_stop(
        &self,
        consumer_cancellation: &weneed_reality_server_flight::CancellationToken,
    ) -> bool {
        self.observe_if_signalled(
            weneed_platform_net::network_causal::NetworkOwnerKind::TunFlowStop,
            consumer_cancellation,
        )
    }
}
pub use registry::{CarrierReuse, IngressDrainLease, RawRegistry, RawSessionFacts, SessionRegistration};

/// Tags `failure` with `protocol` when unset and updates `facts.first_failure`
/// with the same protocol label if it was recorded without one.
pub fn record_protocol_failure(
    facts: &RawSessionFacts,
    failure: VlessRawFailure,
    protocol: &'static str,
) -> VlessRawFailure {
    let tagged = failure.with_protocol_if_unset(protocol);
    facts.update(|state| {
        if let Some(first) = &mut state.first_failure {
            *first = first.with_protocol_if_unset(protocol);
        } else {
            state.first_failure = Some(tagged);
        }
    });
    tagged
}

#[derive(Default)]
pub struct LiveCounter {
    live: AtomicUsize,
    peak: AtomicUsize,
}
impl LiveCounter {
    fn add(&self, amount: usize) {
        let now = self.live.fetch_add(amount, Ordering::AcqRel) + amount;
        self.peak.fetch_max(now, Ordering::AcqRel);
    }
    fn sub(&self, amount: usize) {
        self.live.fetch_sub(amount, Ordering::AcqRel);
    }
    pub fn values(&self) -> (usize, usize) {
        (
            self.live.load(Ordering::Acquire),
            self.peak.load(Ordering::Acquire),
        )
    }
}

#[cfg(feature = "transport-nowhere")]
mod standby_io;
#[cfg(feature = "transport-nowhere")]
pub(crate) use standby_io::StandbyIo;

#[derive(Default)]
pub struct RawCounters {
    #[cfg(feature = "transport-nowhere")]
    standby_io: std::sync::Mutex<usize>,
    pub attempts: Arc<LiveCounter>,
    pub io: Arc<LiveCounter>,
    pub reads: Arc<LiveCounter>,
    pub writes: Arc<LiveCounter>,
    pub shutdowns: Arc<LiveCounter>,
    pub handshakes: Arc<LiveCounter>,
    pub tls_handshakes: Arc<LiveCounter>,
    pub request_buffers: Arc<LiveCounter>,
    pub response_buffers: Arc<LiveCounter>,
}

pub struct LiveGuard {
    counter: Arc<LiveCounter>,
    amount: usize,
}
impl LiveGuard {
    pub fn new(counter: &Arc<LiveCounter>) -> Self {
        Self::with_amount(counter, 1)
    }
    pub fn with_amount(counter: &Arc<LiveCounter>, amount: usize) -> Self {
        counter.add(amount);
        Self {
            counter: Arc::clone(counter),
            amount,
        }
    }
    pub fn set_amount(&mut self, amount: usize) {
        if amount >= self.amount {
            self.counter.add(amount - self.amount);
        } else {
            self.counter.sub(self.amount - amount);
        }
        self.amount = amount;
    }
}
impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.counter.sub(self.amount);
    }
}

#[cfg(all(test, feature = "transport-grpc"))]
mod grpc_os_source_tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct FailedWrite;
    impl AsyncRead for FailedWrite {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for FailedWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            // Controlled OS-error injection, not an actual TCP reset claim.
            Poll::Ready(Err(io::Error::from_raw_os_error(10053)))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn grpc_actual_io_os_code_survives_direct_and_arc_sources() {
        for arc in [false, true] {
            let Err(error) = h2::client::handshake(FailedWrite).await else {
                panic!("the real H2 preface write must fail");
            };
            assert_eq!(error.get_io().unwrap().raw_os_error(), Some(10053));
            let source = crate::grpc_transport::GrpcIoError::H2(error);
            let outer = if arc {
                io::Error::other(Arc::new(source))
            } else {
                io::Error::other(source)
            };
            let failure = VlessRawFailure::io(VlessRawPhase::Shutdown, &outer);
            assert_eq!(
                failure.kind,
                VlessRawFailureKind::Grpc(crate::GrpcFailureKind::Connection)
            );
            assert_eq!(failure.raw_os_error, Some(10053));
        }
    }

    #[tokio::test]
    async fn grpc_local_h2_state_error_never_fabricates_an_os_code() {
        let (io, peer) = tokio::io::duplex(64 * 1024);
        let (mut sender, connection) = h2::client::handshake(io).await.unwrap();
        let request = http::Request::builder()
            .uri("https://metadata.invalid/")
            .body(())
            .unwrap();
        let (response, mut stream) = sender.send_request(request, true).unwrap();
        let error = stream.send_data(bytes::Bytes::new(), true).unwrap_err();
        assert!(!error.is_io());
        let outer = io::Error::other(Arc::new(crate::grpc_transport::GrpcIoError::H2(error)));
        let failure = VlessRawFailure::io(VlessRawPhase::Shutdown, &outer);
        assert_eq!(
            failure.kind,
            VlessRawFailureKind::Grpc(crate::GrpcFailureKind::LocalH2)
        );
        assert_eq!(failure.raw_os_error, None);
        drop((response, stream, sender, connection, peer));
    }
}

#[cfg(test)]
mod protocol_display_tests {
    use super::*;
    use crate::PlatformIoErrorKind;

    #[test]
    fn vless_raw_failure_display_uses_exact_protocol_or_neutral_fallback() {
        let base = VlessRawFailure::new(
            VlessRawPhase::Connect,
            VlessRawFailureKind::Platform(PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::TimedOut,
            }),
        );
        assert_eq!(base.protocol, None);
        let neutral = base.to_string();
        assert_eq!(
            neutral,
            "outbound Connect: Platform(Connect { kind: TimedOut })"
        );
        assert!(!neutral.contains("VLESS raw"));

        for proto in [
            "anytls",
            "trojan",
            "vless",
            "vmess",
            "shadowsocks",
            "hysteria2",
            "tuic",
            "socks",
            "http",
            "wireguard",
        ] {
            let tagged = base.with_protocol(proto);
            assert_eq!(tagged.protocol, Some(proto));
            let rendered = tagged.to_string();
            assert_eq!(
                rendered,
                format!("{proto} Connect: Platform(Connect {{ kind: TimedOut }})")
            );
            assert!(
                !rendered.contains("VLESS raw"),
                "protocol {proto} must never render misleading 'VLESS raw' label: {rendered}"
            );
        }

        // `with_protocol_if_unset` sets when None and preserves an existing label.
        let preserved = base
            .with_protocol_if_unset("anytls")
            .with_protocol_if_unset("vless");
        assert_eq!(preserved.protocol, Some("anytls"));
        assert!(preserved.to_string().starts_with("anytls Connect:"));

        // `with_protocol` explicitly overwrites any previous label.
        let overwritten = preserved.with_protocol("trojan");
        assert_eq!(overwritten.protocol, Some("trojan"));
        assert!(overwritten.to_string().starts_with("trojan Connect:"));
    }

    #[test]
    fn record_protocol_failure_backfills_untagged_first_failure() {
        let facts = RawSessionFacts::new();
        let inner = VlessRawFailure::new(
            VlessRawPhase::Connect,
            VlessRawFailureKind::Platform(PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::NetworkUnreachable,
            }),
        );
        let _ = facts.fail(inner);
        assert_eq!(facts.snapshot().first_failure.unwrap().protocol, None);

        let returned = record_protocol_failure(&facts, inner, "anytls");
        assert_eq!(returned.protocol, Some("anytls"));
        let recorded = facts.snapshot().first_failure.unwrap();
        assert_eq!(recorded.protocol, Some("anytls"));
        assert_eq!(
            recorded.to_string(),
            "anytls Connect: Platform(Connect { kind: NetworkUnreachable })"
        );
    }

    #[test]
    fn path_lease_invalidation_maps_to_cancelled_without_matching_text() {
        let typed = io::Error::new(io::ErrorKind::ConnectionAborted, NetworkPathLeaseInvalidated);
        assert_eq!(
            VlessRawFailure::io(VlessRawPhase::Read, &typed).kind,
            VlessRawFailureKind::Cancelled
        );
        assert_eq!(
            VlessRawFailure::tls(VlessRawPhase::Read, &typed).kind,
            VlessRawFailureKind::Cancelled
        );

        let lookalike = io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "network path lease invalidated",
        );
        assert_eq!(
            VlessRawFailure::io(VlessRawPhase::Read, &lookalike).kind,
            VlessRawFailureKind::Io(io::ErrorKind::ConnectionAborted)
        );
    }

    #[cfg(feature = "transport-ws")]
    #[test]
    fn ws_cancelled_marker_maps_to_cancelled_for_io_and_tls_but_plain_text_stays_io() {
        let typed = io::Error::new(
            io::ErrorKind::ConnectionAborted,
            crate::ws_transport::WsCancelled,
        );
        assert_eq!(
            VlessRawFailure::io(VlessRawPhase::ResponseHeader, &typed).kind,
            VlessRawFailureKind::Cancelled
        );
        assert_eq!(
            VlessRawFailure::tls(VlessRawPhase::ResponseHeader, &typed).kind,
            VlessRawFailureKind::Cancelled
        );

        let lookalike = io::Error::new(io::ErrorKind::ConnectionAborted, "WS connection cancelled");
        assert_eq!(
            VlessRawFailure::io(VlessRawPhase::ResponseHeader, &lookalike).kind,
            VlessRawFailureKind::Io(io::ErrorKind::ConnectionAborted)
        );
        assert_eq!(
            VlessRawFailure::tls(VlessRawPhase::ResponseHeader, &lookalike).kind,
            VlessRawFailureKind::Io(io::ErrorKind::ConnectionAborted)
        );
    }
}
