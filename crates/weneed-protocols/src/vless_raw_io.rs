// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One raw socket/TLS owner, borrowed directional IO, and bounded metadata.
mod termination;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
pub use termination::FramedResponse;
mod write_chunk;
use termination::Upload;
use write_chunk::WriteChunk;

use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use weneed_vless_session::SessionError;
use weneed_vless_wire::WireError;

use crate::EncryptedVlessStream;
use weneed_platform_net::connection_budget::ConnectionPermit;
use weneed_stream_transport::encryption_direct::EncryptionDirectControl;
use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite, NativeStreamingWrite};
use weneed_platform_net::network_causal::{NetworkOwnerKind, NetworkTransportOperation};
use crate::raw_tls_async::RawTlsAsyncStream;
use weneed_stream_transport::reality_async::EstablishedRealityAsyncStream;
use weneed_stream_transport::reality_direct::RealityDirectControl;
use weneed_stream_transport::vision_stream::{VisionClientReadHalf, VisionClientWriteHalf};
use weneed_stream_transport::vless::VlessRuntimeError;
use crate::vless_raw_body::{BODY_FILL_BYTES, BodyFacadeRead, BodyFacadeWrite};
use crate::vless_raw_codec::Response;
use crate::vless_raw_state::{
    LiveCounter, LiveGuard, NetworkPathLeaseInvalidated, RawCounters, RawSessionFacts,
    VlessRawFailure, VlessRawFailureKind, VlessRawPhase, VlessRawSecurity,
};
use weneed_vision_core::TlsClassification;

#[cfg(feature = "transport-xhttp")]
#[derive(Clone)]
pub(crate) struct XhttpSessionMetadata {
    pub(crate) mode: weneed_xhttp::xhttp_client_request::XhttpClientMode,
    id: Option<Arc<str>>,
    packet_flights: Option<Arc<weneed_xhttp::xhttp_packet_pipeline::PacketFlights>>,
    pub(crate) dedicated_h1: bool,
    #[cfg(feature = "udp-relay")]
    pub(crate) datagram_close: Option<crate::CancellationToken>,
    #[cfg(feature = "udp-relay")]
    end_association_on_shutdown: bool,
    framed_response: Option<Arc<termination::FramedResponse>>,
}

#[cfg(feature = "transport-xhttp")]
impl XhttpSessionMetadata {
    #[cfg(feature = "udp-relay")]
    pub(crate) fn split_datagram(&self) -> Option<&crate::CancellationToken> {
        self.datagram_close.as_ref().filter(|_| {
            self.mode == weneed_xhttp::xhttp_client_request::XhttpClientMode::StreamUp
        })
    }

    pub(crate) fn new(
        mode: weneed_xhttp::xhttp_client_request::XhttpClientMode,
        id: &str,
        packet_flights: Option<Arc<weneed_xhttp::xhttp_packet_pipeline::PacketFlights>>,
    ) -> Self {
        Self {
            mode,
            id: (!id.is_empty()).then(|| Arc::from(id)),
            packet_flights,
            dedicated_h1: false,
            #[cfg(feature = "udp-relay")]
            datagram_close: None,
            #[cfg(feature = "udp-relay")]
            end_association_on_shutdown: false,
            framed_response: None,
        }
    }

    fn prepare_framed_response(&mut self, terminal: bool) {
        // Only an authenticated inner terminal permits checking for an
        // HTTP suffix. It can precede END_STREAM on a shared carrier too.
        if terminal {
            self.framed_response.get_or_insert_default();
        }
    }

    fn retirement_deadline(&self) -> Option<Instant> {
        self.framed_response.as_ref()?.deadline()
    }
}

pub enum RawIo {
    Network(NetworkRawIo),
    Plain(TcpStream),
    AntiDpiPlain(Box<weneed_platform_net::anti_dpi::AntiDpiTcpStream>),
    AntiDpiTls(Box<RawTlsAsyncStream<weneed_platform_net::anti_dpi::AntiDpiTcpStream>>),
    AntiDpiReality(
        Box<
            EstablishedRealityAsyncStream<
                weneed_transport_core::PhysicalRealityClientConnection,
                weneed_platform_net::anti_dpi::AntiDpiTcpStream,
            >,
        >,
    ),
    TfoPlain(Box<weneed_platform_net::DeferredTfoTcpStream>),
    TfoTls(Box<RawTlsAsyncStream<weneed_platform_net::DeferredTfoTcpStream>>),
    TfoReality(
        Box<
            EstablishedRealityAsyncStream<
                weneed_transport_core::PhysicalRealityClientConnection,
                weneed_platform_net::DeferredTfoTcpStream,
            >,
        >,
    ),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(unix)]
    UnixTls(Box<RawTlsAsyncStream<tokio::net::UnixStream>>),
    #[cfg(unix)]
    UnixReality(
        Box<
            EstablishedRealityAsyncStream<
                weneed_transport_core::PhysicalRealityClientConnection,
                tokio::net::UnixStream,
            >,
        >,
    ),
    Reality(Box<EstablishedRealityAsyncStream>),
    Tls(Box<RawTlsAsyncStream>),
    Prefixed(Box<weneed_platform_net::prefixed_io::PrefixedIo<RawIo>>),
    Shadowsocks(Box<crate::trojan_shadowsocks::ShadowsocksAeadStream<RawIo>>),
    #[cfg(feature = "transport-mkcp")]
    Mkcp(crate::mkcp::Stream),
    #[cfg(feature = "transport-mkcp")]
    MkcpTls {
        stream: Box<RawTlsAsyncStream<crate::mkcp::Stream>>,
        peer_close: weneed_reality_server_flight::CancellationToken,
    },
    #[cfg(feature = "transport-quic")]
    Quic(crate::vless_quic::Stream),
    #[cfg(feature = "transport-xhttp-h3")]
    XhttpH3(Box<crate::xhttp_h3_outbound::ClientIo>),
    #[cfg(feature = "transport-xhttp")]
    XhttpH2(Box<crate::xhttp_h2_outbound::StreamingIo>),
    #[cfg(feature = "transport-xhttp")]
    XhttpH1(Box<crate::xhttp_h1_outbound::ClientIo>),
    #[cfg(feature = "transport-xhttp")]
    XhttpH1Packet(Box<crate::xhttp_h1_packet_outbound::PacketIo>),
    #[cfg(feature = "transport-grpc")]
    Grpc(Box<crate::grpc_client::GrpcClientIo>),
    #[cfg(feature = "transport-ws")]
    Ws(Box<crate::ws_transport::SharedWsIo<crate::ws_transport::WsClientIo<RawIo>>>),
    #[cfg(feature = "transport-legacy-http")]
    Http1(Box<tokio::io::BufReader<RawIo>>),
    #[cfg(feature = "transport-legacy-http")]
    LegacyH2(Box<crate::legacy_http::h2_stream::ClientIo>),
    Wireguard(crate::wireguard::WgTcpStream),
    #[cfg(any(test, feature = "test-support"))]
    TestStream(tokio::io::DuplexStream),
    #[cfg(any(test, feature = "test-support"))]
    ShutdownGate {
        socket: TcpStream,
        ready: Option<tokio::sync::oneshot::Receiver<()>>,
    },
}

pub struct NetworkRawIo {
    lease: crate::PathLease,
    inner: Box<RawIo>,
    _socket: Option<ConnectionPermit>,
    // A completed write may be polled by a different task while a read is still
    // pending. Each half must keep its own wake registration on the same lease.
    read_cancelled: Pin<Box<dyn Future<Output = ()> + Send>>,
    write_cancelled: Pin<Box<dyn Future<Output = ()> + Send>>,
    read_owner: NetworkOwnerKind,
    write_owner: NetworkOwnerKind,
}

impl NetworkRawIo {
    fn new(
        inner: RawIo,
        lease: crate::PathLease,
        socket: Option<ConnectionPermit>,
        read_owner: NetworkOwnerKind,
        write_owner: NetworkOwnerKind,
    ) -> Self {
        let read_token = lease.cancellation_token();
        let write_token = read_token.clone();
        Self {
            lease,
            inner: Box::new(inner),
            _socket: socket,
            read_cancelled: Box::pin(async move { read_token.cancelled().await }),
            write_cancelled: Box::pin(async move { write_token.cancelled().await }),
            read_owner,
            write_owner,
        }
    }

    fn owner(&self, operation: NetworkTransportOperation) -> NetworkOwnerKind {
        if operation == NetworkTransportOperation::Read {
            self.read_owner
        } else {
            self.write_owner
        }
    }

    fn poll_admission(
        &mut self,
        cx: &mut Context<'_>,
        operation: NetworkTransportOperation,
    ) -> Poll<io::Result<()>> {
        let waiter = match operation {
            NetworkTransportOperation::Read => &mut self.read_cancelled,
            NetworkTransportOperation::Write
            | NetworkTransportOperation::Flush
            | NetworkTransportOperation::Shutdown => &mut self.write_cancelled,
        };
        if self.lease.is_revoked() || waiter.as_mut().poll(cx).is_ready() {
            self.lease.observe_cancellation(self.owner(operation));
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                NetworkPathLeaseInvalidated,
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn observe_result<T>(
        &self,
        operation: NetworkTransportOperation,
        result: &Poll<io::Result<T>>,
    ) {
        if let Poll::Ready(Err(error)) = result {
            #[cfg(feature = "transport-mkcp")]
            if crate::mkcp::is_peer_write_closed(error) {
                return;
            }
            self.lease
                .note_transport_error(self.owner(operation), operation, error.kind());
        }
    }
}

impl RawIo {
    /// Only a cleartext deferred dial can still be connecting when the
    /// protocol library accepts its preface. TLS is already established.
    #[must_use]
    pub fn tcp_open_receipt(&mut self) -> Option<weneed_platform_net::platform_network::TcpOpenReceipt> {
        match self {
            Self::TfoPlain(io) => io.opening_receipt(),
            Self::Network(network) => network.inner.tcp_open_receipt(),
            Self::Prefixed(stream) => stream.io.tcp_open_receipt(),
            _ => None,
        }
    }

    pub fn plain_or_anti_dpi(
        socket: TcpStream,
        anti_dpi: Option<weneed_platform_net::anti_dpi::AntiDpiTcpConfig>,
    ) -> Self {
        match anti_dpi {
            Some(cfg) => Self::AntiDpiPlain(Box::new(weneed_platform_net::anti_dpi::AntiDpiTcpStream::new(
                socket, cfg,
            ))),
            None => Self::Plain(socket),
        }
    }

    #[must_use]
    pub fn from_platform_tcp(
        socket: weneed_platform_net::PlatformTcpStream,
        anti_dpi: Option<weneed_platform_net::anti_dpi::AntiDpiTcpConfig>,
    ) -> Self {
        match socket {
            weneed_platform_net::PlatformTcpStream::Connected(tcp) => {
                Self::plain_or_anti_dpi(tcp, anti_dpi)
            }
            weneed_platform_net::PlatformTcpStream::DeferredTfo(tfo) => {
                // Callers suppress deferred TFO whenever anti-DPI is active; if a deferred TFO
                // socket reaches here without anti-DPI, wrap it directly in `TfoPlain`.
                let _ = anti_dpi;
                Self::TfoPlain(tfo)
            }
        }
    }

    #[must_use]
    pub fn used_tfo_syn_data(&self) -> bool {
        match self {
            Self::TfoPlain(stream) => stream.used_tfo_syn_data(),
            Self::TfoTls(stream) => stream
                .inner_ref()
                .inner_ref()
                .inner_io()
                .is_some_and(weneed_platform_net::DeferredTfoTcpStream::used_tfo_syn_data),
            Self::TfoReality(stream) => stream.inner_ref().used_tfo_syn_data(),
            Self::Prefixed(stream) => stream.io.used_tfo_syn_data(),
            Self::Shadowsocks(stream) => stream.get_ref().used_tfo_syn_data(),
            Self::Network(network) => network.inner.used_tfo_syn_data(),
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(reader) => reader.get_ref().used_tfo_syn_data(),
            _ => false,
        }
    }

    /// Pass an application channel binding to the authenticated TLS carrier.
    ///
    /// # Errors
    /// Rejects non-TLS carriers and unavailable handshake material.
    pub fn export_tls_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> io::Result<()> {
        match self {
            Self::Tls(tls) => tls.inner_ref().export_keying_material(output, label, context),
            Self::AntiDpiTls(tls) => tls.inner_ref().export_keying_material(output, label, context),
            Self::TfoTls(tls) => tls.inner_ref().export_keying_material(output, label, context),
            #[cfg(unix)]
            Self::UnixTls(tls) => tls.inner_ref().export_keying_material(output, label, context),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => {
                stream.inner_ref().export_keying_material(output, label, context)
            }
            Self::Prefixed(stream) => stream.io.export_tls_material(output, label, context),
            Self::Network(network) => network.inner.export_tls_material(output, label, context),
            _ => {
                zeroize::Zeroize::zeroize(output);
                Err(io::ErrorKind::Unsupported.into())
            }
        }
    }

    pub fn tls_stream(&self) -> Option<&RawTlsAsyncStream> {
        match self {
            Self::Tls(stream) => Some(stream),
            Self::Prefixed(stream) => stream.io.tls_stream(),
            Self::Shadowsocks(stream) => stream.get_ref().tls_stream(),
            Self::Network(network) => network.inner.tls_stream(),
            _ => None,
        }
    }

    pub fn tls_peer_certificates(
        &self,
    ) -> Option<&[rustls::pki_types::CertificateDer<'static>]> {
        match self {
            Self::Tls(stream) => stream.peer_certificates(),
            Self::AntiDpiTls(stream) => stream.peer_certificates(),
            Self::TfoTls(stream) => stream.peer_certificates(),
            #[cfg(unix)]
            Self::UnixTls(stream) => stream.peer_certificates(),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => stream.peer_certificates(),
            Self::Prefixed(stream) => stream.io.tls_peer_certificates(),
            Self::Shadowsocks(stream) => stream.get_ref().tls_peer_certificates(),
            Self::Network(network) => network.inner.tls_peer_certificates(),
            _ => None,
        }
    }

    pub fn tls_server_cert_not_after_unix_secs(&self) -> Option<i64> {
        self.tls_peer_certificates()
            .and_then(weneed_tls_certs::raw_tls_config::min_cert_chain_not_after_unix_secs)
    }

    #[must_use]
    pub fn tls_session_guard(
        &self,
    ) -> Option<&weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard> {
        match self {
            Self::Tls(stream) => stream.tls_session_guard(),
            Self::AntiDpiTls(stream) => stream.tls_session_guard(),
            Self::TfoTls(stream) => stream.tls_session_guard(),
            #[cfg(unix)]
            Self::UnixTls(stream) => stream.tls_session_guard(),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => stream.tls_session_guard(),
            Self::Prefixed(stream) => stream.io.tls_session_guard(),
            Self::Shadowsocks(stream) => stream.get_ref().tls_session_guard(),
            Self::Network(network) => network.inner.tls_session_guard(),
            _ => None,
        }
    }

    #[must_use]
    pub fn effective_tls_session_guard(
        &self,
    ) -> Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard> {
        if let Some(guard) = self.tls_session_guard() {
            return Some(guard.clone());
        }
        self.tls_server_cert_not_after_unix_secs().map(|na| {
            weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard {
                tls_auth_gen: None,
                client_cert_gen: None,
                cert_not_after_unix_secs: Some(na),
                ntp_clock: None,
            }
        })
    }

    #[must_use]
    pub fn is_tls_session_stale(&self) -> bool {
        self.effective_tls_session_guard()
            .is_some_and(|guard| guard.is_stale())
    }

    #[cfg(feature = "transport-ws")]
    pub fn wss_tls_capable(&self) -> bool {
        self.has_standard_tls()
    }

    #[cfg(any(feature = "transport-ws", feature = "transport-xhttp"))]
    pub(crate) fn has_standard_tls(&self) -> bool {
        match self {
            Self::Tls(_) | Self::AntiDpiTls(_) | Self::TfoTls(_) => true,
            #[cfg(unix)]
            Self::UnixTls(_) => true,
            Self::Prefixed(stream) => stream.io.has_standard_tls(),
            Self::Shadowsocks(stream) => stream.get_ref().has_standard_tls(),
            Self::Network(network) => network.inner.has_standard_tls(),
            _ => false,
        }
    }
}

impl RawIo {
    pub fn with_network_lease(inner: Self, lease: crate::PathLease) -> Self {
        Self::with_tcp_socket(inner, lease, None)
    }

    pub fn with_tcp_socket(
        inner: Self, lease: crate::PathLease, socket: Option<ConnectionPermit>,
    ) -> Self {
        Self::Network(NetworkRawIo::new(
            inner,
            lease,
            socket,
            NetworkOwnerKind::RawIo,
            NetworkOwnerKind::RawIo,
        ))
    }

    pub fn with_direct_tcp_lease(inner: Self, lease: crate::PathLease, socket: Option<ConnectionPermit>) -> Self {
        Self::Network(NetworkRawIo::new(
            inner,
            lease,
            socket,
            NetworkOwnerKind::DirectTcpRead,
            NetworkOwnerKind::DirectTcpWrite,
        ))
    }

    pub fn network_lease(&self) -> Option<&crate::PathLease> {
        match self {
            Self::Network(network) => Some(&network.lease),
            Self::Prefixed(stream) => stream.io.network_lease(),
            Self::Shadowsocks(stream) => stream.get_ref().network_lease(),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1(stream) => stream.network_lease(),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1Packet(stream) => stream.network_lease(),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH2(stream) => stream.network_lease(),
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(stream) => stream.get_ref().network_lease(),
            #[cfg(feature = "transport-legacy-http")]
            Self::LegacyH2(stream) => stream.network_lease(),
            #[cfg(feature = "transport-grpc")]
            Self::Grpc(stream) => stream.network_lease(),
            _ => None,
        }
    }

    #[cfg(feature = "transport-mkcp")]
    fn arm_mkcp_tls_retirement(&mut self) {
        match self {
            Self::MkcpTls { stream, .. } => stream.close_after_both_terminals(),
            Self::Prefixed(prefix) => prefix.io.arm_mkcp_tls_retirement(),
            Self::Network(network) => network.inner.arm_mkcp_tls_retirement(),
            _ => {}
        }
    }

    #[cfg(feature = "transport-mkcp")]
    pub fn mkcp_peer_close(&self) -> Option<weneed_reality_server_flight::CancellationToken> {
        match self {
            Self::Mkcp(stream) => Some(stream.peer_close()),
            Self::MkcpTls { peer_close, .. } => Some(peer_close.clone()),
            Self::Shadowsocks(stream) => stream.get_ref().mkcp_peer_close(),
            Self::Prefixed(stream) => stream.io.mkcp_peer_close(),
            Self::Network(network) => network.inner.mkcp_peer_close(),
            _ => None,
        }
    }

    #[cfg(feature = "tun-tcp")]
    pub fn serializes_lease_poll(&self) -> bool {
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp"))]
        match self {
            #[cfg(feature = "transport-quic")]
            Self::Quic(_) => return false,
            #[cfg(feature = "transport-xhttp-h3")]
            Self::XhttpH3(_) => return false,
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH2(_) | Self::XhttpH1Packet(_) => return false,
            Self::Prefixed(stream) => return stream.io.serializes_lease_poll(),
            Self::Shadowsocks(stream) => return stream.get_ref().serializes_lease_poll(),
            Self::Network(network) => return network.inner.serializes_lease_poll(),
            _ => {}
        }
        true
    }

    #[cfg(feature = "transport-xhttp")]
    fn xhttp_session_mut(&mut self) -> Option<&mut XhttpSessionMetadata> {
        match self {
            Self::XhttpH1(stream) => Some(&mut stream.session),
            Self::XhttpH1Packet(stream) => Some(&mut stream.session),
            Self::XhttpH2(stream) => Some(&mut stream.session),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::XhttpH3(stream) => Some(&mut stream.session),
            Self::Network(network) => network.inner.xhttp_session_mut(),
            Self::Prefixed(stream) => stream.io.xhttp_session_mut(),
            Self::Shadowsocks(stream) => stream.get_mut().xhttp_session_mut(),
            _ => None,
        }
    }

    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        match self {
            Self::Tls(stream) => stream.negotiated_alpn(),
            Self::AntiDpiTls(stream) => stream.negotiated_alpn(),
            Self::AntiDpiReality(stream) => stream.negotiated_alpn(),
            Self::TfoTls(stream) => stream.negotiated_alpn(),
            Self::TfoReality(stream) => stream.negotiated_alpn(),
            #[cfg(unix)]
            Self::UnixTls(stream) => stream.negotiated_alpn(),
            #[cfg(unix)]
            Self::UnixReality(stream) => stream.negotiated_alpn(),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => stream.negotiated_alpn(),
            Self::Reality(stream) => stream.negotiated_alpn(),
            Self::Prefixed(stream) => stream.io.negotiated_alpn(),
            Self::Shadowsocks(stream) => stream.get_ref().negotiated_alpn(),
            Self::Network(network) => network.inner.negotiated_alpn(),
            _ => None,
        }
    }

    #[cfg(feature = "transport-xhttp")]
    fn abort_xhttp_upload(&mut self) {
        match self {
            Self::XhttpH2(stream) => stream.abort_upload(),
            Self::Network(network) => network.inner.abort_xhttp_upload(),
            Self::Prefixed(stream) => stream.io.abort_xhttp_upload(),
            Self::Shadowsocks(stream) => stream.get_mut().abort_xhttp_upload(),
            _ => {}
        }
    }

    #[cfg(feature = "transport-xhttp")]
    pub(crate) fn enable_xhttp_h2_peer_eof(&mut self) {
        match self {
            Self::Tls(stream) => stream.enable_h2_peer_eof(),
            Self::TfoTls(stream) => stream.enable_h2_peer_eof(),
            Self::AntiDpiTls(stream) => stream.enable_h2_peer_eof(),
            Self::Reality(stream) => stream.enable_h2_peer_eof(),
            Self::TfoReality(stream) => stream.enable_h2_peer_eof(),
            Self::AntiDpiReality(stream) => stream.enable_h2_peer_eof(),
            #[cfg(unix)]
            Self::UnixTls(stream) => stream.enable_h2_peer_eof(),
            #[cfg(unix)]
            Self::UnixReality(stream) => stream.enable_h2_peer_eof(),
            Self::Network(network) => network.inner.enable_xhttp_h2_peer_eof(),
            Self::Prefixed(stream) => stream.io.enable_xhttp_h2_peer_eof(),
            Self::Shadowsocks(stream) => stream.get_mut().enable_xhttp_h2_peer_eof(),
            _ => {}
        }
    }

    /// Only an exclusive plaintext connection can signal an abandoned
    /// HTTP/1 response with an abortive TCP close. Never reach through
    /// another protocol or a shared parent to change socket options.
    #[cfg(feature = "transport-xhttp")]
    pub(crate) fn exclusive_plain_tcp(&self) -> Option<&TcpStream> {
        match self {
            Self::Plain(stream) => Some(stream),
            Self::TfoPlain(stream) => stream.as_tcp_stream(),
            Self::AntiDpiPlain(stream) => Some(stream.as_tcp_stream()),
            Self::Network(network) => network.inner.exclusive_plain_tcp(),
            Self::Prefixed(stream) => stream.io.exclusive_plain_tcp(),
            _ => None,
        }
    }

    pub fn tcp_stream_ref(&self) -> Option<&TcpStream> {
        match self {
            Self::Plain(stream) => Some(stream),
            Self::AntiDpiPlain(stream) => Some(stream.as_tcp_stream()),
            Self::Tls(stream) => stream.inner_ref().inner_ref().inner_io(),
            Self::AntiDpiTls(stream) => stream
                .inner_ref()
                .inner_ref()
                .inner_io()
                .map(weneed_platform_net::anti_dpi::AntiDpiTcpStream::as_tcp_stream),
            Self::Reality(stream) => Some(stream.inner_ref()),
            Self::AntiDpiReality(stream) => Some(stream.inner_ref().as_tcp_stream()),
            Self::TfoPlain(stream) => stream.as_tcp_stream(),
            Self::TfoTls(stream) => stream
                .inner_ref()
                .inner_ref()
                .inner_io()
                .and_then(weneed_platform_net::DeferredTfoTcpStream::as_tcp_stream),
            Self::TfoReality(stream) => stream.inner_ref().as_tcp_stream(),
            Self::Prefixed(stream) => stream.io.tcp_stream_ref(),
            Self::Shadowsocks(stream) => stream.get_ref().tcp_stream_ref(),
            Self::Network(network) => network.inner.tcp_stream_ref(),
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(reader) => reader.get_ref().tcp_stream_ref(),
            #[cfg(any(test, feature = "test-support"))]
            Self::ShutdownGate { socket, .. } => Some(socket),
            _ => None,
        }
    }

    #[cfg(feature = "transport-xhttp")]
    pub fn set_tcp_keepalive(&self, secs: u32) {
        if secs == 0 {
            return;
        }
        if let Some(stream) = self.tcp_stream_ref() {
            let ka = socket2::TcpKeepalive::new()
                .with_time(Duration::from_secs(u64::from(secs)));
            let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&ka);
        }
    }

    pub fn brutal_tcp_handle(&self) -> Option<weneed_stream_transport::sing_mux::BrutalTcpHandle> {
        self.tcp_stream_ref()
            .and_then(weneed_stream_transport::sing_mux::BrutalTcpHandle::from_tokio_tcp)
    }

    fn take_reality_direct_control(&mut self) -> io::Result<Option<RealityDirectControl>> {
        match self {
            Self::Reality(stream) => stream.direct_control_if_available(),
            Self::AntiDpiReality(stream) => stream.direct_control_if_available(),
            Self::TfoReality(stream) => stream.direct_control_if_available(),
            #[cfg(unix)]
            Self::UnixReality(stream) => stream.direct_control_if_available(),
            Self::Tls(stream) => stream.client_tls_direct_control_if_available(),
            Self::AntiDpiTls(stream) => stream.client_tls_direct_control_if_available(),
            Self::TfoTls(stream) => stream.client_tls_direct_control_if_available(),
            #[cfg(unix)]
            Self::UnixTls(stream) => stream.client_tls_direct_control_if_available(),
            Self::Network(network) => network.inner.take_reality_direct_control(),
            // Non-pure-TCP wrappers (`Prefixed` TCP HTTP header, `Shadowsocks`,
            // `Ws`, `Grpc`, `Xhttp*`, `Quic`, `Mkcp*`, `Http1`, `LegacyH2`, etc.)
            // never expose outer TLS/REALITY direct bypass controls.
            _ => Ok(None),
        }
    }
}

#[cfg(feature = "transport-ws")]
impl RawIo {
    pub fn poll_wss_close_notify(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Tls(stream) => stream.poll_wss_close_notify(cx),
            Self::AntiDpiTls(stream) => stream.poll_wss_close_notify(cx),
            Self::TfoTls(stream) => stream.poll_wss_close_notify(cx),
            #[cfg(unix)]
            Self::UnixTls(stream) => stream.poll_wss_close_notify(cx),
            Self::Prefixed(stream) => stream.io.poll_wss_close_notify(cx),
            Self::Shadowsocks(stream) => stream.get_mut().poll_wss_close_notify(cx),
            Self::Network(network) => network.inner.poll_wss_close_notify(cx),
            _ => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WSS notification phase requires ordinary TLS",
            ))),
        }
    }

    /// Reads fixed carrier metadata without retaining its IO or credentials.
    pub fn tls_closure_snapshot(&self) -> Option<crate::ws_transport::TlsClosureSnapshot> {
        match self {
            Self::Tls(stream) => Some(stream.closure_snapshot()),
            Self::AntiDpiTls(stream) => Some(stream.closure_snapshot()),
            Self::TfoTls(stream) => Some(stream.closure_snapshot()),
            #[cfg(unix)]
            Self::UnixTls(stream) => Some(stream.closure_snapshot()),
            Self::Prefixed(stream) => stream.io.tls_closure_snapshot(),
            Self::Shadowsocks(stream) => stream.get_ref().tls_closure_snapshot(),
            Self::Network(network) => network.inner.tls_closure_snapshot(),
            _ => None,
        }
    }
}
impl AsyncRead for RawIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Network(network) => {
                std::task::ready!(network.poll_admission(cx, NetworkTransportOperation::Read))?;
                let before = buf.filled().len();
                let result = Pin::new(&mut *network.inner).poll_read(cx, buf);
                network.observe_result(NetworkTransportOperation::Read, &result);
                if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() == before {
                    network
                        .lease
                        .observer(network.owner(NetworkTransportOperation::Read))
                        .transport_eof(NetworkTransportOperation::Read);
                }
                result
            }
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::AntiDpiPlain(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::AntiDpiTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::AntiDpiReality(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::TfoPlain(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::TfoTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::TfoReality(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::UnixTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(unix)]
            Self::UnixReality(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Reality(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Prefixed(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Shadowsocks(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "transport-mkcp")]
            Self::Mkcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => Pin::new(stream.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "transport-quic")]
            Self::Quic(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::XhttpH3(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH2(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1Packet(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "transport-grpc")]
            Self::Grpc(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "transport-ws")]
            Self::Ws(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "transport-legacy-http")]
            Self::LegacyH2(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Wireguard(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(any(test, feature = "test-support"))]
            Self::TestStream(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(any(test, feature = "test-support"))]
            Self::ShutdownGate { socket, .. } => Pin::new(socket).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for RawIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Network(network) => {
                std::task::ready!(network.poll_admission(cx, NetworkTransportOperation::Write))?;
                let result = Pin::new(&mut *network.inner).poll_write(cx, bytes);
                network.observe_result(NetworkTransportOperation::Write, &result);
                result
            }
            Self::Plain(s) => Pin::new(s).poll_write(cx, bytes),
            Self::AntiDpiPlain(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            Self::AntiDpiTls(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            Self::AntiDpiReality(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            Self::TfoPlain(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            Self::TfoTls(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            Self::TfoReality(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, bytes),
            #[cfg(unix)]
            Self::UnixTls(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            #[cfg(unix)]
            Self::UnixReality(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            Self::Reality(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            Self::Prefixed(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            Self::Shadowsocks(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            #[cfg(feature = "transport-mkcp")]
            Self::Mkcp(s) => Pin::new(s).poll_write(cx, bytes),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => Pin::new(stream.as_mut()).poll_write(cx, bytes),
            #[cfg(feature = "transport-quic")]
            Self::Quic(s) => Pin::new(s).poll_write(cx, bytes),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::XhttpH3(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH2(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1Packet(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            #[cfg(feature = "transport-grpc")]
            Self::Grpc(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            #[cfg(feature = "transport-ws")]
            Self::Ws(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            #[cfg(feature = "transport-legacy-http")]
            Self::LegacyH2(s) => Pin::new(s.as_mut()).poll_write(cx, bytes),
            Self::Wireguard(s) => Pin::new(s).poll_write(cx, bytes),
            #[cfg(any(test, feature = "test-support"))]
            Self::TestStream(stream) => Pin::new(stream).poll_write(cx, bytes),
            #[cfg(any(test, feature = "test-support"))]
            Self::ShutdownGate { socket, .. } => Pin::new(socket).poll_write(cx, bytes),
        }
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Network(network) => {
                std::task::ready!(network.poll_admission(cx, NetworkTransportOperation::Write))?;
                let result = Pin::new(&mut *network.inner).poll_write_vectored(cx, bufs);
                network.observe_result(NetworkTransportOperation::Write, &result);
                result
            }
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::AntiDpiPlain(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::AntiDpiTls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::AntiDpiReality(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::TfoPlain(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::TfoTls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::TfoReality(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::UnixTls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::UnixReality(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::Reality(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::Prefixed(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::Shadowsocks(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(feature = "transport-mkcp")]
            Self::Mkcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(feature = "transport-quic")]
            Self::Quic(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::XhttpH3(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH2(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1Packet(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(feature = "transport-grpc")]
            Self::Grpc(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(feature = "transport-ws")]
            Self::Ws(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(feature = "transport-legacy-http")]
            Self::LegacyH2(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::Wireguard(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(any(test, feature = "test-support"))]
            Self::TestStream(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            #[cfg(any(test, feature = "test-support"))]
            Self::ShutdownGate { socket, .. } => Pin::new(socket).poll_write_vectored(cx, bufs),
        }
    }
    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Network(network) => network.inner.is_write_vectored(),
            Self::Plain(s) => s.is_write_vectored(),
            Self::AntiDpiPlain(s) => s.is_write_vectored(),
            Self::AntiDpiTls(s) => s.is_write_vectored(),
            Self::AntiDpiReality(s) => s.is_write_vectored(),
            Self::TfoPlain(s) => s.is_write_vectored(),
            Self::TfoTls(s) => s.is_write_vectored(),
            Self::TfoReality(s) => s.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(s) => s.is_write_vectored(),
            #[cfg(unix)]
            Self::UnixTls(s) => s.is_write_vectored(),
            #[cfg(unix)]
            Self::UnixReality(s) => s.is_write_vectored(),
            Self::Reality(s) => s.is_write_vectored(),
            Self::Tls(s) => s.is_write_vectored(),
            Self::Prefixed(s) => s.is_write_vectored(),
            Self::Shadowsocks(s) => s.is_write_vectored(),
            #[cfg(feature = "transport-mkcp")]
            Self::Mkcp(s) => s.is_write_vectored(),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => stream.is_write_vectored(),
            #[cfg(feature = "transport-quic")]
            Self::Quic(s) => s.is_write_vectored(),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::XhttpH3(s) => s.is_write_vectored(),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH2(s) => s.is_write_vectored(),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1(s) => s.is_write_vectored(),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1Packet(s) => s.is_write_vectored(),
            #[cfg(feature = "transport-grpc")]
            Self::Grpc(s) => s.is_write_vectored(),
            #[cfg(feature = "transport-ws")]
            Self::Ws(s) => s.is_write_vectored(),
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(s) => s.is_write_vectored(),
            #[cfg(feature = "transport-legacy-http")]
            Self::LegacyH2(s) => s.is_write_vectored(),
            Self::Wireguard(s) => s.is_write_vectored(),
            #[cfg(any(test, feature = "test-support"))]
            Self::TestStream(stream) => stream.is_write_vectored(),
            #[cfg(any(test, feature = "test-support"))]
            Self::ShutdownGate { socket, .. } => socket.is_write_vectored(),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Network(network) => {
                std::task::ready!(network.poll_admission(cx, NetworkTransportOperation::Flush))?;
                let result = Pin::new(&mut *network.inner).poll_flush(cx);
                network.observe_result(NetworkTransportOperation::Flush, &result);
                result
            }
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::AntiDpiPlain(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::AntiDpiTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::AntiDpiReality(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::TfoPlain(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::TfoTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::TfoReality(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::UnixTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(unix)]
            Self::UnixReality(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Reality(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Prefixed(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Shadowsocks(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(feature = "transport-mkcp")]
            Self::Mkcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => Pin::new(stream.as_mut()).poll_flush(cx),
            #[cfg(feature = "transport-quic")]
            Self::Quic(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::XhttpH3(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH2(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1Packet(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(feature = "transport-grpc")]
            Self::Grpc(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(feature = "transport-ws")]
            Self::Ws(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(feature = "transport-legacy-http")]
            Self::LegacyH2(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Wireguard(s) => Pin::new(s).poll_flush(cx),
            #[cfg(any(test, feature = "test-support"))]
            Self::TestStream(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(any(test, feature = "test-support"))]
            Self::ShutdownGate { socket, .. } => Pin::new(socket).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Network(network) => {
                std::task::ready!(network.poll_admission(cx, NetworkTransportOperation::Shutdown))?;
                let result = Pin::new(&mut *network.inner).poll_shutdown(cx);
                network.observe_result(NetworkTransportOperation::Shutdown, &result);
                result
            }
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::AntiDpiPlain(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::AntiDpiTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::AntiDpiReality(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::TfoPlain(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::TfoTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::TfoReality(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::UnixTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(unix)]
            Self::UnixReality(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Reality(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Prefixed(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Shadowsocks(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "transport-mkcp")]
            Self::Mkcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => Pin::new(stream.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "transport-quic")]
            Self::Quic(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::XhttpH3(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH2(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1Packet(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "transport-grpc")]
            Self::Grpc(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "transport-ws")]
            Self::Ws(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "transport-legacy-http")]
            Self::LegacyH2(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Wireguard(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(any(test, feature = "test-support"))]
            Self::TestStream(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(any(test, feature = "test-support"))]
            Self::ShutdownGate { socket, ready } => {
                if let Some(wait) = ready.as_mut() {
                    match Pin::new(wait).poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(_)) => {
                            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
                        }
                        Poll::Ready(Ok(())) => {
                            ready.take();
                        }
                    }
                }
                Pin::new(socket).poll_shutdown(cx)
            }
        }
    }
}

pub struct OwnedRawIo {
    network_lease_id: Option<u64>,
    inner: Option<RawIo>,
    direct: Option<RealityDirectControl>,
    encryption_direct: Option<EncryptionDirectControl>,
    facts: Arc<RawSessionFacts>,
    establishment: Option<EstablishmentAdmission>,
    #[cfg(feature = "transport-httpupgrade")]
    pub http_upgrade_prefix: bytes::Bytes,
    brutal_tcp: Option<weneed_stream_transport::sing_mux::BrutalTcpHandle>,
    _lease: LiveGuard,
}

/// Initial route/physical dependencies stop governing IO when the established
/// session is handed to its relay. Subsequent selection changes retain valid
/// old flows; path invalidation continues through the physical `PathLease`.
#[derive(Clone)]
pub struct EstablishmentAdmission {
    authority: crate::NetworkAuthority,
    expected: Option<crate::ResolverScope>,
    lease: Option<crate::PathLease>,
    active: Arc<AtomicBool>,
    serialize_io: bool,
}

impl EstablishmentAdmission {
    #[must_use]
    pub fn new(
        authority: crate::NetworkAuthority,
        expected: Option<crate::ResolverScope>,
        lease: Option<crate::PathLease>,
        serialize_io: bool,
    ) -> Self {
        Self {
            authority,
            expected,
            lease,
            active: Arc::new(AtomicBool::new(true)),
            serialize_io,
        }
    }

    /// Commits establishment admission and clears the active establishment gate.
    ///
    /// # Errors
    /// Returns [`crate::NetworkAdmissionError`] if the underlying network authority rejects the lease.
    pub fn commit(&self) -> Result<(), crate::NetworkAdmissionError> {
        self.authority
            .with_establishment_admission(self.lease.as_ref(), self.expected, || {
                self.active.store(false, Ordering::Release);
            })
    }

    fn poll<T>(&self, operation: impl FnOnce() -> Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if !self.active.load(Ordering::Acquire) {
            return operation();
        }
        let result = if self.serialize_io {
            self.authority.with_establishment_admission(
                self.lease.as_ref(),
                self.expected,
                operation,
            )
        } else {
            // gRPC and QUIC drivers acquire the authority for physical I/O.
            // Their protocol locks must be acquired after this guard is released.
            self.authority
                .with_establishment_admission(self.lease.as_ref(), self.expected, || ())
                .map(|()| operation())
        };
        result.unwrap_or_else(|error| {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                crate::PlatformNetworkError::NetworkAdmission(error),
            )))
        })
    }
}

impl OwnedRawIo {
    /// Native VLESS, Trojan and Shadowsocks `UoT` datagrams have no
    /// independent upload terminal. Only the whole association calls
    /// transport shutdown.
    #[cfg(all(feature = "udp-relay", feature = "transport-xhttp"))]
    pub(crate) fn with_datagram_shutdown(mut self) -> Self {
        use weneed_xhttp::xhttp_client_request::XhttpClientMode;

        if let Some(session) = self.inner.as_mut().and_then(RawIo::xhttp_session_mut)
            && (session.mode == XhttpClientMode::StreamUp
                || (session.mode == XhttpClientMode::StreamOne && session.dedicated_h1))
        {
            session.datagram_close.get_or_insert_default();
            session.end_association_on_shutdown = true;
        }
        self
    }

    /// `VMess` UDP has an inner terminal even when a logical HTTP request
    /// still needs to submit its framing end or drain finite POSTs.
    #[cfg(all(feature = "udp-relay", feature = "transport-xhttp"))]
    pub fn xhttp_datagram_close(&mut self) -> Option<crate::CancellationToken> {
        let session = self.inner.as_mut()?.xhttp_session_mut()?;
        Some(session.datagram_close.get_or_insert_default().clone())
    }

    /// Bind the `VMess` decoder and HTTP owner before splitting their I/O.
    #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
    pub fn vmess_http_response(&mut self) -> Option<Arc<FramedResponse>> {
        let inner = self.inner.as_mut()?;
        #[cfg(feature = "transport-legacy-http")]
        if let RawIo::LegacyH2(stream) = inner {
            return Some(stream.framed_response_terminal());
        }
        #[cfg(feature = "transport-xhttp")]
        if let Some(session) = inner.xhttp_session_mut() {
            session.prepare_framed_response(true);
            return session.framed_response.clone();
        }
        None
    }

    pub fn network_lease(&self) -> Option<&crate::PathLease> {
        self.inner.as_ref().and_then(RawIo::network_lease)
    }

    #[cfg(feature = "transport-mkcp")]
    pub fn mkcp_peer_close(&self) -> Option<weneed_reality_server_flight::CancellationToken> {
        self.inner.as_ref().and_then(RawIo::mkcp_peer_close)
    }

    /// Wraps one [`RawIo`] transport with session facts and live counters.
    ///
    /// # Errors
    /// Returns an I/O error if extracting Reality direct control fails.
    pub fn new(
        mut inner: RawIo,
        facts: Arc<RawSessionFacts>,
        counters: &RawCounters,
    ) -> io::Result<Self> {
        let direct = inner.take_reality_direct_control()?;
        Ok(Self {
            network_lease_id: None,
            inner: Some(inner),
            direct,
            encryption_direct: None,
            facts,
            establishment: None,
            #[cfg(feature = "transport-httpupgrade")]
            http_upgrade_prefix: bytes::Bytes::new(),
            brutal_tcp: None,
            _lease: LiveGuard::new(&counters.io),
        })
    }

    pub fn capture_brutal_tcp(
        &mut self,
        handle: Option<weneed_stream_transport::sing_mux::BrutalTcpHandle>,
    ) {
        self.brutal_tcp = handle;
    }

    pub fn take_brutal_tcp(&mut self) -> Option<weneed_stream_transport::sing_mux::BrutalTcpHandle> {
        self.brutal_tcp.take()
    }

    #[must_use]
    pub fn with_establishment_admission(
        mut self,
        admission: EstablishmentAdmission,
    ) -> Self {
        self.network_lease_id = admission.lease.as_ref().map(crate::PathLease::id);
        self.establishment = Some(admission);
        self
    }

    #[must_use]
    pub const fn has_direct_control(&self) -> bool {
        self.direct.is_some()
    }

    /// Revokes any previously extracted outer TLS/REALITY direct-bypass handle
    /// when a non-pure-TCP layer (`HTTPUpgrade`, Shadowsocks AEAD, VLESS
    /// Encryption, Mux, or Reverse) is layered on top of this connection.
    pub fn clear_direct_control(&mut self) {
        self.direct = None;
    }

    /// Wraps the inner transport in a Shadowsocks AEAD stream layer.
    ///
    /// # Errors
    /// Returns an I/O error if an unconsumed `HTTPUpgrade` prefix exists or the inner transport is missing.
    pub fn wrap_shadowsocks(
        &mut self,
        plan: &weneed_config_adapter::TrojanShadowsocksPlan,
    ) -> io::Result<()> {
        #[cfg(feature = "transport-httpupgrade")]
        if !self.http_upgrade_prefix.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected unconsumed HTTPUpgrade prefix before Shadowsocks encryption",
            ));
        }
        self.direct = None;
        self.encryption_direct = None;
        let inner = self
            .inner
            .take()
            .ok_or_else(|| io::Error::other("missing inner raw IO for Shadowsocks"))?;
        let ss = crate::trojan_shadowsocks::ShadowsocksAeadStream::new(inner, plan);
        self.inner = Some(RawIo::Shadowsocks(Box::new(ss)));
        Ok(())
    }

    pub const fn network_lease_id(&self) -> Option<u64> {
        self.network_lease_id
    }

    pub fn facts(&self) -> Arc<RawSessionFacts> {
        Arc::clone(&self.facts)
    }

    pub fn is_ws(&self) -> bool {
        #[cfg(feature = "transport-ws")]
        {
            matches!(self.inner, Some(RawIo::Ws(_)))
        }
        #[cfg(not(feature = "transport-ws"))]
        {
            false
        }
    }

    pub(crate) fn http2_carrier(&self) -> Http2Carrier {
        match self.inner.as_ref() {
            #[cfg(feature = "transport-grpc")]
            Some(RawIo::Grpc(_)) => Http2Carrier::Grpc,
            #[cfg(feature = "transport-legacy-http")]
            Some(RawIo::LegacyH2(_)) => Http2Carrier::Legacy,
            _ => Http2Carrier::Other,
        }
    }

    #[cfg(feature = "transport-ws")]
    pub fn ws_retirement(
        &self,
    ) -> Option<crate::ws_transport::WsMaintenance<crate::ws_transport::WsClientIo<RawIo>>> {
        match self.inner.as_ref() {
            Some(RawIo::Ws(stream)) => Some(stream.maintenance()),
            _ => None,
        }
    }
}

impl weneed_platform_net::RecordPlaintextBudget for RawIo {
    fn effective_max_plaintext(&self) -> Option<usize> {
        match self {
            Self::Network(network) => network.inner.effective_max_plaintext(),
            Self::AntiDpiTls(s) => s.effective_max_plaintext(),
            Self::AntiDpiReality(s) => s.effective_max_plaintext(),
            Self::TfoTls(s) => s.effective_max_plaintext(),
            Self::TfoReality(s) => s.effective_max_plaintext(),
            #[cfg(unix)]
            Self::UnixTls(s) => s.effective_max_plaintext(),
            #[cfg(unix)]
            Self::UnixReality(s) => s.effective_max_plaintext(),
            Self::Reality(s) => s.effective_max_plaintext(),
            Self::Tls(s) => s.effective_max_plaintext(),
            Self::Prefixed(s) => s.effective_max_plaintext(),
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(s) => s.effective_max_plaintext(),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => stream.effective_max_plaintext(),
            _ => None,
        }
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        match self {
            Self::Network(network) => network.inner.preferred_write_chunk(),
            Self::Prefixed(s) => s.preferred_write_chunk(),
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(s) => s.preferred_write_chunk(),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH2(s) => s.preferred_write_chunk(),
            #[cfg(feature = "transport-xhttp")]
            Self::XhttpH1(s) => s.preferred_write_chunk(),
            #[cfg(feature = "transport-grpc")]
            Self::Grpc(s) => s.preferred_write_chunk(),
            #[cfg(feature = "transport-ws")]
            Self::Ws(s) => s.preferred_write_chunk(),
            #[cfg(feature = "transport-legacy-http")]
            Self::LegacyH2(s) => s.preferred_write_chunk(),
            Self::AntiDpiTls(s) => s.effective_max_plaintext().filter(|&p| p < 16 * 1024),
            Self::AntiDpiReality(s) => s.effective_max_plaintext().filter(|&p| p < 16 * 1024),
            Self::TfoTls(s) => s.effective_max_plaintext().filter(|&p| p < 16 * 1024),
            Self::TfoReality(s) => s.effective_max_plaintext().filter(|&p| p < 16 * 1024),
            #[cfg(unix)]
            Self::UnixTls(s) => s.effective_max_plaintext().filter(|&p| p < 16 * 1024),
            #[cfg(unix)]
            Self::UnixReality(s) => s.effective_max_plaintext().filter(|&p| p < 16 * 1024),
            Self::Reality(s) => s.effective_max_plaintext().filter(|&p| p < 16 * 1024),
            Self::Tls(s) => s.effective_max_plaintext().filter(|&p| p < 16 * 1024),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls { stream, .. } => {
                stream.effective_max_plaintext().filter(|&p| p < 16 * 1024)
            }
            _ => None,
        }
    }
}

impl weneed_platform_net::RecordPlaintextBudget for OwnedRawIo {
    fn effective_max_plaintext(&self) -> Option<usize> {
        write_chunk::retained_hint(
            self.direct.as_ref(),
            self.encryption_direct.as_ref(),
            self.inner.as_ref().and_then(RawIo::effective_max_plaintext),
        )
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        write_chunk::retained_hint(
            self.direct.as_ref(),
            self.encryption_direct.as_ref(),
            self.inner.as_ref().and_then(RawIo::preferred_write_chunk),
        )
    }
}
impl Drop for OwnedRawIo {
    fn drop(&mut self) {
        if let Some(control) = &self.direct {
            let direct = control.snapshot();
            self.facts.update(|state| {
                state.reality_direct_read_committed = direct.read_committed;
                state.reality_direct_write_committed = direct.write_committed;
                state.reality_direct_read_bytes = direct.raw_read_bytes;
                state.reality_direct_write_accepted_bytes = direct.raw_write_accepted_bytes;
            });
        }
        if let Some(control) = &self.encryption_direct {
            observe_encryption_direct(&self.facts, control);
        }
        #[cfg(feature = "transport-xhttp")]
        if self.facts.cancellation.is_cancelled() && let Some(io) = self.inner.as_mut() {
            io.abort_xhttp_upload();
        }
        drop(self.inner.take());
        self.facts
            .update(|s| s.transport_dropped_at = Some(Instant::now()));
    }
}

/// Monotonic metadata merge: concurrent directional samples cannot regress a
/// more recent count. The final owner-drop sample is exact after IO stops.
fn observe_encryption_direct(facts: &RawSessionFacts, control: &EncryptionDirectControl) {
    let direct = control.snapshot();
    facts.update(|state| {
        state.encryption_direct_read_committed |= direct.read_committed;
        state.encryption_direct_write_committed |= direct.write_committed;
        state.encryption_direct_read_bytes = state
            .encryption_direct_read_bytes
            .max(direct.raw_read_bytes);
        state.encryption_direct_write_accepted_bytes = state
            .encryption_direct_write_accepted_bytes
            .max(direct.raw_write_accepted_bytes);
    });
}
impl AsyncRead for OwnedRawIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        };
        let read = || {
            #[cfg(feature = "transport-httpupgrade")]
            if weneed_platform_net::prefixed_io::read_prefix(&mut this.http_upgrade_prefix, buf) {
                return Poll::Ready(Ok(()));
            }
            Pin::new(inner).poll_read(cx, buf)
        };
        match &this.establishment {
            Some(admission) => admission.poll(read),
            None => read(),
        }
    }
}
impl AsyncWrite for OwnedRawIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        };
        match &this.establishment {
            Some(admission) => admission.poll(|| Pin::new(inner).poll_write(cx, bytes)),
            None => Pin::new(inner).poll_write(cx, bytes),
        }
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        };
        match &this.establishment {
            Some(admission) => admission.poll(|| Pin::new(inner).poll_write_vectored(cx, bufs)),
            None => Pin::new(inner).poll_write_vectored(cx, bufs),
        }
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.as_ref().is_some_and(AsyncWrite::is_write_vectored)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        };
        match &this.establishment {
            Some(admission) => admission.poll(|| Pin::new(inner).poll_flush(cx)),
            None => Pin::new(inner).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        };
        #[cfg(feature = "transport-xhttp")]
        if let Some(session) = inner.xhttp_session_mut() {
            #[cfg(feature = "udp-relay")]
            if session.end_association_on_shutdown && let Some(end) = &session.datagram_close {
                end.cancel();
            }
            if let Some(deadline) = session.retirement_deadline() {
                // The request was already submitted. The session owner is now
                // completing the response, including an independent download leg.
                return termination::poll_response_end(Pin::new(this), cx, deadline);
            }
        }
        let result = match &this.establishment {
            Some(admission) => admission.poll(|| Pin::new(&mut *inner).poll_shutdown(cx)),
            None => Pin::new(&mut *inner).poll_shutdown(cx),
        };
        #[cfg(feature = "transport-grpc")]
        if let RawIo::Grpc(stream) = inner
            && let Some(end) = stream.request_end()
        {
            this.facts
                .update(|state| state.grpc_request_end = Some(end));
        }
        result
    }
}

pub async fn observed<F: Future>(future: F, counter: &Arc<LiveCounter>) -> F::Output {
    tokio::pin!(future);
    let mut guard = None;
    poll_fn(|cx| match future.as_mut().poll(cx) {
        Poll::Pending => {
            if guard.is_none() {
                guard = Some(LiveGuard::new(counter));
            }
            Poll::Pending
        }
        Poll::Ready(value) => {
            drop(guard.take());
            Poll::Ready(value)
        }
    })
    .await
}

#[must_use]
pub fn protocol_failure(error: &VlessRuntimeError) -> VlessRawFailure {
    let kind = match error {
        VlessRuntimeError::Session(SessionError::Wire(WireError::UnsupportedVersion(v))) => {
            VlessRawFailureKind::VlessVersion(*v)
        }
        VlessRuntimeError::Session(SessionError::Wire(WireError::Io(e))) => {
            return VlessRawFailure::io(VlessRawPhase::ResponseHeader, e);
        }
        VlessRuntimeError::UnexpectedResponseAddons => VlessRawFailureKind::UnexpectedAddons,
        _ => VlessRawFailureKind::MalformedVless,
    };
    VlessRawFailure::new(VlessRawPhase::ResponseHeader, kind)
}

fn io_failure(facts: &RawSessionFacts, phase: VlessRawPhase, error: &io::Error) {
    let failure = if facts.snapshot().security == Some(VlessRawSecurity::Tls) {
        VlessRawFailure::tls(phase, error)
    } else if error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>)
    {
        VlessRawFailure::new(phase, VlessRawFailureKind::Tls)
    } else {
        VlessRawFailure::io(phase, error)
    };
    facts.fail(failure);
}

/// Validated response owner: the plain memory codec (Plain body) or the bare
/// outbound session validator (Vision/Encryption bodies). `VMess` keeps its
/// incremental header state beside its body decoder because both share one
/// `ClientResponse` owner.
pub enum RawResponseOwner {
    /// Direct TCP carries only business bytes and has no VLESS response header.
    Direct,
    Plain(Response),
    Prepared(crate::vless_raw_codec::PreparedResponse),
    Vmess,
}
impl RawResponseOwner {
    fn observe_allocation(&mut self, counter: &Arc<LiveCounter>) {
        match self {
            Self::Direct | Self::Vmess => {}
            Self::Plain(response) => response.observe_allocation(counter),
            Self::Prepared(response) => response.observe_allocation(counter),
        }
    }
    fn validated(&self) -> bool {
        match self {
            Self::Direct => true,
            Self::Plain(response) => response.validated(),
            Self::Prepared(response) => response.validated(),
            Self::Vmess => false,
        }
    }
    fn push(&mut self, byte: u8) -> Result<bool, VlessRuntimeError> {
        match self {
            Self::Direct => unreachable!("Direct TCP has no response header"),
            Self::Plain(response) => response.push(byte),
            Self::Prepared(response) => response.push(byte),
            Self::Vmess => unreachable!("VMess uses its bounded chunk decoder"),
        }
    }
    fn eof(&mut self) -> VlessRuntimeError {
        match self {
            Self::Direct => unreachable!("Direct TCP has no response header"),
            Self::Plain(response) => response.eof(),
            Self::Prepared(response) => response.eof(),
            Self::Vmess => unreachable!("VMess uses its bounded chunk decoder"),
        }
    }
}

/// Direction-local body wiring: plain passthrough
/// or a sync codec over an in-memory facade, always driven inline from the
/// async reader/writer below. No threads, no channels.
pub enum RawBodyReader {
    Plain,
    // Boxed: codec state is much larger than the Plain unit variant.
    Vision(Box<VisionClientReadHalf<BodyFacadeRead>>),
    Encrypted(Box<EncryptedVlessStream<BodyFacadeRead>>),
    VisionEncrypted(Box<VisionClientReadHalf<EncryptedVlessStream<BodyFacadeRead>>>),
    Vmess(Box<crate::vmess_raw_io::VmessRawReader>),
}
impl RawBodyReader {
    fn install_encryption_observation(&mut self, control: EncryptionDirectControl) {
        match self {
            Self::Encrypted(codec) => codec.install_direct_observation(control),
            Self::VisionEncrypted(codec) => codec.inner_mut().install_direct_observation(control),
            Self::Plain | Self::Vision(_) | Self::Vmess(_) => {}
        }
    }
    /// One synchronous codec step; `WouldBlock` means the facade is empty and
    /// the async owner must fill it. None selects the plain socket read.
    ///
    /// `header_phase` matters only for the Vision+Encryption combination: the
    /// VLESS response header travels inside encrypted records but OUTSIDE
    /// Vision framing, so it reads through the inner encrypted stream; body
    /// bytes afterwards go through the full Vision-over-Encrypted stack.
    fn codec_read(&mut self, output: &mut [u8], header_phase: bool) -> Option<io::Result<usize>> {
        match self {
            Self::Plain | Self::Vmess(_) => None,
            Self::Vision(codec) => Some(std::io::Read::read(codec, output)),
            Self::Encrypted(codec) => Some(std::io::Read::read(codec, output)),
            Self::VisionEncrypted(codec) => {
                if header_phase {
                    Some(std::io::Read::read(codec.inner_mut(), output))
                } else {
                    Some(std::io::Read::read(codec, output))
                }
            }
        }
    }
    fn facade(&mut self) -> Option<&mut BodyFacadeRead> {
        match self {
            Self::Plain | Self::Vmess(_) => None,
            Self::Vision(codec) => Some(codec.inner_mut()),
            Self::Encrypted(codec) => Some(codec.get_mut()),
            Self::VisionEncrypted(codec) => Some(codec.inner_mut().get_mut()),
        }
    }
}

pub enum RawBodyWriter {
    Plain,
    // Boxed: codec state is much larger than the Plain unit variant.
    Vision(Box<VisionClientWriteHalf<BodyFacadeWrite>>),
    Encrypted(Box<EncryptedVlessStream<BodyFacadeWrite>>),
    VisionEncrypted(Box<VisionClientWriteHalf<EncryptedVlessStream<BodyFacadeWrite>>>),
    Vmess(Box<crate::vmess_raw_io::VmessRawWriter>),
}
impl RawBodyWriter {
    fn install_encryption_observation(&mut self, control: EncryptionDirectControl) {
        match self {
            Self::Encrypted(codec) => codec.install_direct_observation(control),
            Self::VisionEncrypted(codec) => {
                if let Ok(inner) = codec.try_inner_mut() {
                    inner.install_direct_observation(control);
                }
            }
            Self::Plain | Self::Vision(_) | Self::Vmess(_) => {}
        }
    }
    /// One synchronous codec write into the infallible memory facade. None
    /// selects the plain socket write.
    fn codec_write(&mut self, input: &[u8], carrier: Option<usize>) -> Option<io::Result<usize>> {
        match self {
            Self::Plain => None,
            Self::Vision(codec) => Some(std::io::Write::write(codec, input)),
            Self::Encrypted(codec) => Some(codec.write_for_carrier(input, carrier)),
            Self::VisionEncrypted(codec) => {
                // Honor the old-layer flush barrier before consulting the
                // Direct budget. Vision still owns framing and error state.
                if !input.is_empty() && codec.has_pending_direct_write()
                    && let Err(error) = codec.try_inner_mut()
                {
                    return Some(Err(error));
                }
                let prefix = if codec.inner().is_direct_write() {
                    let limit = codec.inner().write_limit(carrier);
                    input.get(..limit).unwrap_or(input)
                } else {
                    input
                };
                Some(std::io::Write::write(codec, prefix))
            }
            Self::Vmess(codec) => Some(codec.encode_for_carrier(input, carrier)),
        }
    }
    /// Request-header write for encrypted bodies: the header travels inside
    /// encrypted records but OUTSIDE Vision framing (mirror of `codec_read`).
    fn header_write(&mut self, input: &[u8]) -> Option<io::Result<usize>> {
        match self {
            Self::Plain | Self::Vmess(_) => None,
            Self::Encrypted(codec) => Some(std::io::Write::write(codec, input)),
            Self::VisionEncrypted(codec) => Some(
                codec
                    .try_inner_mut()
                    .and_then(|inner| std::io::Write::write(inner, input)),
            ),
            Self::Vision(_) => unreachable!("vision request header is plaintext"),
        }
    }
    fn codec_flush(&mut self) -> Option<io::Result<()>> {
        match self {
            Self::Plain | Self::Vmess(_) => None,
            Self::Vision(codec) => Some(std::io::Write::flush(codec)),
            Self::Encrypted(codec) => Some(std::io::Write::flush(codec)),
            Self::VisionEncrypted(codec) => Some(std::io::Write::flush(codec)),
        }
    }
    fn try_facade(&mut self) -> io::Result<Option<&mut BodyFacadeWrite>> {
        match self {
            Self::Plain | Self::Vmess(_) => Ok(None),
            Self::Vision(codec) => codec.try_inner_mut().map(Some),
            Self::Encrypted(codec) => Ok(Some(codec.get_mut())),
            Self::VisionEncrypted(codec) => codec
                .try_inner_mut()
                .map(|inner| Some(inner.get_mut())),
        }
    }
    /// Contiguous front slice of committed codec output awaiting the socket.
    fn front(&self) -> &[u8] {
        match self {
            Self::Plain => &[],
            Self::Vision(codec) => codec.inner().front(),
            Self::Encrypted(codec) => codec.get_ref().front(),
            Self::VisionEncrypted(codec) => codec.inner().get_ref().front(),
            Self::Vmess(codec) => codec.front(),
        }
    }
    fn consume(&mut self, count: usize) -> io::Result<()> {
        match self {
            Self::Vmess(codec) => codec.consume(count),
            Self::Vision(codec) => codec.try_inner_mut()?.consume(count),
            Self::Encrypted(codec) => codec.get_mut().consume(count),
            Self::VisionEncrypted(codec) => codec.try_inner_mut()?.get_mut().consume(count),
            Self::Plain => {}
        }
        Ok(())
    }
}

pub struct RawReader {
    response_deadline: Option<Instant>,
    network_lease_id: Option<u64>,
    io: ReadHalf<OwnedRawIo>,
    response: RawResponseOwner,
    relay_reads: crate::relay_read::RelayRead,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    body: RawBodyReader,
    #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
    framed_response: Option<Arc<FramedResponse>>,
    fill: Vec<u8>,
    /// Sole cross-direction Vision state, held for the session lifetime.
    _vision_classification: Option<TlsClassification>,
    direct: Option<RealityDirectControl>,
    encryption_direct: Option<EncryptionDirectControl>,
    whole_connection_close: bool,
    http2: Http2Carrier,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Http2Carrier {
    Other,
    Grpc,
    Legacy,
}

pub struct RawWriter {
    io: Option<WriteHalf<OwnedRawIo>>,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    upload: Upload,
    security: VlessRawSecurity,
    body: RawBodyWriter,
    pending_trojan_header: Option<Vec<u8>>,
    #[cfg(feature = "transport-xhttp")]
    xhttp: Option<XhttpSessionMetadata>,
    direct: Option<RealityDirectControl>,
    encryption_direct: Option<EncryptionDirectControl>,
    whole_connection_close: bool,
    http2: Http2Carrier,
    outer_max_plaintext: Option<usize>,
    carrier_preferred_write_chunk: WriteChunk,
    #[cfg(feature = "transport-ws")]
    ws_retirement:
        Option<crate::ws_transport::WsMaintenance<crate::ws_transport::WsClientIo<RawIo>>>,
    #[cfg(all(feature = "transport-ws", feature = "udp-relay"))]
    datagram_owner: bool,
    #[cfg(feature = "transport-grpc")]
    response_drain: Option<crate::grpc_response_drain::GrpcResponseDrainBudget>,
    #[cfg(feature = "transport-mkcp")]
    mkcp_peer_close: Option<weneed_reality_server_flight::CancellationToken>,
}

#[cfg(feature = "transport-xhttp")]
struct PacketWriteGuard {
    facts: Arc<RawSessionFacts>,
    flights: Arc<weneed_xhttp::xhttp_packet_pipeline::PacketFlights>,
    before: u64,
    plaintext: usize,
    complete: bool,
}

#[cfg(feature = "transport-xhttp")]
impl PacketWriteGuard {
    fn fail(&self, abandoned: bool) {
        let handed_off = self.flights.handoffs() != self.before;
        self.facts.update(|state| {
            state.payload_write_uncertain_bytes =
                (handed_off && self.plaintext != 0).then_some(self.plaintext);
            if abandoned {
                state.write_wait_abandoned_at = Some(Instant::now());
            }
        });
        self.flights.cancellation().cancel();
        self.facts.cancellation.cancel();
    }
}

#[cfg(feature = "transport-xhttp")]
impl Drop for PacketWriteGuard {
    fn drop(&mut self) {
        if !self.complete {
            self.fail(true);
        }
    }
}

struct WriteWaitGuard {
    facts: Arc<RawSessionFacts>,
    complete: bool,
}
impl Drop for WriteWaitGuard {
    fn drop(&mut self) {
        if !self.complete {
            self.facts
                .update(|s| s.write_wait_abandoned_at = Some(Instant::now()));
            self.facts.cancellation.cancel();
        }
    }
}

/// An observed upload/request terminal, never a claim about target EOF or
/// physical parent closure. Local submission and peer termination stay distinct.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessRawUploadEnd {
    /// Legacy HTTP/2 request upload ended independently of the TLS carrier.
    Http2UploadClosed { at: Instant },
    /// Queued gRPC request DATA drained and request `END_STREAM` submitted.
    /// The response and reusable HTTP/2 parent remain independent owners.
    GrpcRequestEndStream {
        at: Instant,
    },
    /// A complete strict response and a verified remote `NO_ERROR` ended the
    /// request after all accepted data drained. No local END was submitted.
    /// `at` is when this terminal outcome was accepted, not a peer wire time.
    GrpcPeerStopped {
        at: Instant,
    },
    /// The local stream-one or stream-up HTTP request body finished.
    XhttpRequestBodyFinished {
        at: Instant,
    },
    /// All accepted packet-up POSTs finished under the HTTP delivery policy.
    XhttpPacketUploadsDrained {
        at: Instant,
    },
    TcpWriteShutdown {
        at: Instant,
    },
    TlsCloseNotifyFlushed {
        at: Instant,
    },
    /// The framed request is complete. The reverse direction may still carry bytes.
    RequestTerminalFlushed { at: Instant },
    /// The WebSocket closing handshake has completed in both directions.
    WebSocketConnectionClosed {
        at: Instant,
    },
    /// Local upload retirement of an mKCP stream. The UDP close exchange is
    /// observed separately by the Core's driver owner.
    #[cfg(feature = "transport-mkcp")]
    MkcpUploadClosed {
        at: Instant,
    },
    /// `AnyTLS` FIN closes the complete logical stream, not a TCP write half.
    /// This observation never claims a physical TCP shutdown or TLS `close_notify`.
    #[cfg(feature = "transport-anytls")]
    AnyTlsStreamClosed {
        at: Instant,
    },
    /// Hysteria 2 bidirectional QUIC stream FIN sent (`write` half closed cleanly).
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2StreamClosed {
        at: Instant,
    },
    /// TUIC v5 bidirectional QUIC stream FIN sent (`write` half closed cleanly).
    #[cfg(feature = "transport-tuic")]
    TuicStreamClosed {
        at: Instant,
    },
}

pub fn split(
    io: OwnedRawIo,
    response: Response,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    security: VlessRawSecurity,
) -> (RawReader, RawWriter) {
    split_body(
        io,
        RawResponseOwner::Plain(response),
        RawBodyReader::Plain,
        RawBodyWriter::Plain,
        None,
        facts,
        counters,
        security,
    )
}

/// Reuses the stream owner and directional TCP EOF policy without installing
/// a protocol header codec or manufacturing VLESS validation observations.
pub fn split_direct(
    io: OwnedRawIo,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
) -> (RawReader, RawWriter) {
    split_body(
        io,
        RawResponseOwner::Direct,
        RawBodyReader::Plain,
        RawBodyWriter::Plain,
        None,
        facts,
        counters,
        VlessRawSecurity::Plain,
    )
}

/// Reuses the direct body wiring while deferring the Trojan request header so
/// its first socket write can also carry the first application payload.
pub fn split_trojan(
    io: OwnedRawIo,
    request_header: Vec<u8>,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
) -> (RawReader, RawWriter) {
    let (reader, mut writer) = split_body(
        io,
        RawResponseOwner::Direct,
        RawBodyReader::Plain,
        RawBodyWriter::Plain,
        None,
        facts,
        counters,
        VlessRawSecurity::Tls,
    );
    writer.pending_trojan_header = Some(request_header);
    (reader, writer)
}

/// Wires Trojan `flow: "vision"` (`CMD = 0x11` or `0x12`) with deferred header
/// coalesced into the first Vision-padded block inside one outer write.
#[allow(
    clippy::too_many_arguments,
    reason = "Public Trojan Vision split constructor preserves stable signature for native dialers"
)]
pub fn split_trojan_vision(
    io: OwnedRawIo,
    request_header: Vec<u8>,
    read_half: VisionClientReadHalf<BodyFacadeRead>,
    write_half: VisionClientWriteHalf<BodyFacadeWrite>,
    classification: TlsClassification,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    security: VlessRawSecurity,
) -> (RawReader, RawWriter) {
    let (reader, mut writer) = split_body(
        io,
        RawResponseOwner::Direct,
        RawBodyReader::Vision(Box::new(read_half)),
        RawBodyWriter::Vision(Box::new(write_half)),
        Some(classification),
        facts,
        counters,
        security,
    );
    writer.pending_trojan_header = Some(request_header);
    (reader, writer)
}

pub fn split_vmess(
    io: OwnedRawIo,
    upload: weneed_vmess_wire::BodyEncoder,
    response: weneed_vmess_wire::ClientResponse,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
) -> (RawReader, RawWriter) {
    split_vmess_with_security(
        io,
        upload,
        response,
        facts,
        counters,
        VlessRawSecurity::Plain,
    )
}

pub fn split_vmess_with_security(
    io: OwnedRawIo,
    upload: weneed_vmess_wire::BodyEncoder,
    response: weneed_vmess_wire::ClientResponse,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    security: VlessRawSecurity,
) -> (RawReader, RawWriter) {
    let reader = crate::vmess_raw_io::VmessRawReader::new(response);
    #[cfg(feature = "transport-ws")]
    let reader = {
        let mut reader = reader;
        if upload.has_terminal_frame() {
            reader.frame_order = io.ws_retirement().map(|owner| owner.deadlines());
        }
        reader
    };
    split_body(
        io,
        RawResponseOwner::Vmess,
        RawBodyReader::Vmess(Box::new(reader)),
        RawBodyWriter::Vmess(Box::new(crate::vmess_raw_io::VmessRawWriter::new(upload))),
        None,
        facts,
        counters,
        security,
    )
}

/// Directional split with explicit body wiring. Socket owner, facts and
/// counters discipline are identical for every body mode.
#[allow(
    clippy::too_many_arguments,
    reason = "Public body-splitting constructor wires owned transport, codecs, facts, and counters once per session"
)]
pub fn split_body(
    mut io: OwnedRawIo,
    mut response: RawResponseOwner,
    mut body_read: RawBodyReader,
    mut body_write: RawBodyWriter,
    vision_classification: Option<TlsClassification>,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    security: VlessRawSecurity,
) -> (RawReader, RawWriter) {
    response.observe_allocation(&counters.response_buffers);
    let fill = if matches!(body_read, RawBodyReader::Plain) {
        Vec::new()
    } else {
        vec![0u8; BODY_FILL_BYTES]
    };
    let direct = io.direct.clone();
    let encryption_direct = if matches!(
        body_read,
        RawBodyReader::Encrypted(_) | RawBodyReader::VisionEncrypted(_)
    ) {
        let control = EncryptionDirectControl::default();
        body_read.install_encryption_observation(control.clone());
        body_write.install_encryption_observation(control.clone());
        io.encryption_direct = Some(control.clone());
        Some(control)
    } else {
        None
    };
    #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
    let framed_response = match &mut body_write {
        RawBodyWriter::Vmess(codec) if codec.has_terminal_frame() => {
            codec.response_end = io.vmess_http_response();
            codec.response_end.clone()
        }
        _ => None,
    };
    #[cfg(feature = "transport-xhttp")]
    let xhttp = io.inner.as_mut().and_then(RawIo::xhttp_session_mut).cloned();
    #[cfg(feature = "transport-xhttp")]
    let xhttp_carrier = xhttp.is_some();
    #[cfg(not(feature = "transport-xhttp"))]
    let xhttp_carrier = false;
    #[cfg(feature = "transport-ws")]
    let whole_connection_close = matches!(io.inner, Some(RawIo::Ws(_)));
    #[cfg(not(feature = "transport-ws"))]
    let whole_connection_close = false;
    #[cfg(feature = "transport-ws")]
    let ws_retirement = match io.inner.as_ref() {
        Some(RawIo::Ws(stream)) => Some(stream.maintenance()),
        _ => None,
    };
    let http2 = io.http2_carrier();
    #[cfg(feature = "transport-grpc")]
    let grpc = http2 == Http2Carrier::Grpc;
    let network_lease_id = io.network_lease_id.or_else(|| {
        io.inner
            .as_ref()
            .and_then(RawIo::network_lease)
            .map(crate::PathLease::id)
    });
    #[cfg(feature = "tun-tcp")]
    if let Some(lease) = io
        .establishment
        .as_ref()
        .and_then(|admission| admission.lease.as_ref())
        .or_else(|| io.inner.as_ref().and_then(RawIo::network_lease))
    {
        facts.install_network_cancellation_probe(lease.cancellation_probe());
    }
    #[cfg(feature = "transport-mkcp")]
    if matches!(&body_write, RawBodyWriter::Vmess(codec) if codec.has_terminal_frame())
        && let Some(transport) = &mut io.inner
    {
        transport.arm_mkcp_tls_retirement();
    }
    #[cfg(feature = "transport-mkcp")]
    let mkcp_peer_close = io.inner.as_ref().and_then(RawIo::mkcp_peer_close);
    let outer_max_plaintext =
        weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&io);
    let carrier_preferred_write_chunk = WriteChunk::capture(&mut io);
    let (reader, writer) = tokio::io::split(io);
    facts.update(|s| s.carrier_write_observed = true);
    (
        RawReader {
            response_deadline: None,
            network_lease_id,
            io: reader,
            response,
            relay_reads: crate::relay_read::RelayRead::default(),
            facts: Arc::clone(&facts),
            counters: Arc::clone(&counters),
            body: body_read,
            #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
            framed_response,
            fill,
            _vision_classification: vision_classification,
            direct: direct.clone(),
            encryption_direct: encryption_direct.clone(),
            whole_connection_close: whole_connection_close || xhttp_carrier,
            http2,
        },
        RawWriter {
            io: Some(writer),
            #[cfg(feature = "transport-grpc")]
            response_drain: grpc.then(|| {
                crate::grpc_response_drain::GrpcResponseDrainBudget::new(Arc::clone(&facts))
            }),
            facts,
            counters,
            upload: Upload::Open,
            security,
            body: body_write,
            pending_trojan_header: None,
            direct,
            encryption_direct,
            whole_connection_close,
            #[cfg(feature = "transport-xhttp")]
            xhttp,
            http2,
            outer_max_plaintext,
            carrier_preferred_write_chunk,
            #[cfg(feature = "transport-ws")]
            ws_retirement,
            #[cfg(all(feature = "transport-ws", feature = "udp-relay"))]
            datagram_owner: false,
            #[cfg(feature = "transport-mkcp")]
            mkcp_peer_close,
        },
    )
}

impl RawReader {
    /// Only plain, header-free target bytes can be polled ahead. All body
    /// decoders and direct-mode transitions retain their own read boundary.
    pub(crate) fn align_relay_reads(
        &mut self,
        chunk: Option<usize>,
        limiter: Option<&Arc<crate::connection_policy::PolicyRateLimiter>>,
    ) {
        if matches!(self.response, RawResponseOwner::Direct)
            && matches!(self.body, RawBodyReader::Plain)
        {
            self.relay_reads.align(chunk);
            self.relay_reads.set_pacing(crate::SocksRelayDirection::Downlink, limiter);
        }
    }

    #[must_use]
    pub const fn network_lease_id(&self) -> Option<u64> {
        self.network_lease_id
    }

    /// Reads body bytes through the codec. The codec only sees the memory
    /// facade; a `WouldBlock` step fills the facade from the socket and the
    /// codec resumes (Vision propagates `WouldBlock` without state damage;
    /// Encryption restores its read state explicitly). Socket EOF finishes
    /// the facade so the codec observes a clean end at its framing boundary.
    async fn read_body(&mut self, output: &mut [u8], header_phase: bool) -> io::Result<usize> {
        loop {
            let Some(step) = self.body.codec_read(output, header_phase) else {
                return Err(io::Error::other("read_body invoked on non-codec body"));
            };
            if let Some(control) = &self.encryption_direct {
                observe_encryption_direct(&self.facts, control);
            }
            if self
                .body
                .facade()
                .is_some_and(|facade| facade.direct_requested)
                && let Some(control) = &self.direct
            {
                control.request_read();
            }
            match step {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let n = observed(self.io.read(&mut self.fill), &self.counters.reads).await?;
                    if n == 0 {
                        let Some(facade) = self.body.facade() else {
                            return Err(io::Error::other("missing body read facade"));
                        };
                        facade.finish();
                    } else {
                        // Field-disjoint borrows: fill is only read, body is
                        // only pushed. The fill buffer keeps its length for
                        // the next read (taking and clearing it
                        // here emptied it and faked EOF on the second fill).
                        let slice = self.fill.get(..n).ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "read count exceeded fill buffer",
                            )
                        })?;
                        let Some(facade) = self.body.facade() else {
                            return Err(io::Error::other("missing body read facade"));
                        };
                        facade.push(slice);
                    }
                }
                other => return other,
            }
        }
    }
    fn vmess_error(
        &self,
        phase: VlessRawPhase,
        kind: io::ErrorKind,
        error: weneed_vmess_wire::VmessError,
    ) -> io::Error {
        let failure_kind = match error {
            weneed_vmess_wire::VmessError::NonceExhausted => {
                VlessRawFailureKind::VmessNonceExhausted
            }
            weneed_vmess_wire::VmessError::ResponseAuthenticationMismatch
            | weneed_vmess_wire::VmessError::AuthenticationFailed => {
                VlessRawFailureKind::Authentication
            }
            _ => VlessRawFailureKind::MalformedVmess,
        };
        self.facts.fail(VlessRawFailure::new(phase, failure_kind));
        io::Error::new(kind, error)
    }

    async fn validate_vmess_response(&mut self) -> io::Result<()> {
        if matches!(&self.body, RawBodyReader::Vmess(body) if body.validated()) {
            return Ok(());
        }
        loop {
            let decoded = match &mut self.body {
                RawBodyReader::Vmess(body) => body.decode_header(),
                _ => unreachable!("VMess response decoder"),
            };
            match decoded {
                Ok(Some(consumed)) => {
                    self.facts.update(|state| {
                        state.response_header_bytes = consumed;
                        state.response_validated_at = Some(Instant::now());
                    });
                    return Ok(());
                }
                Ok(None) => {}
                Err(error) => {
                    return Err(self.vmess_error(
                        VlessRawPhase::ResponseHeader,
                        io::ErrorKind::InvalidData,
                        error,
                    ));
                }
            }
            let remaining = match &self.body {
                RawBodyReader::Vmess(body) => body.header_read_remaining(),
                _ => unreachable!("VMess response decoder"),
            };
            if remaining == 0 {
                return Err(self.vmess_error(
                    VlessRawPhase::ResponseHeader,
                    io::ErrorKind::InvalidData,
                    weneed_vmess_wire::VmessError::InvalidResponseHeader,
                ));
            }
            let Some(dst) = self.fill.get_mut(..remaining) else {
                return Err(self.vmess_error(
                    VlessRawPhase::ResponseHeader,
                    io::ErrorKind::InvalidData,
                    weneed_vmess_wire::VmessError::InvalidResponseHeader,
                ));
            };
            let count = observed(self.io.read(dst), &self.counters.reads)
                .await
                .inspect_err(|error| {
                    io_failure(&self.facts, VlessRawPhase::ResponseHeader, error);
                })?;
            if count == 0 {
                return Err(self.vmess_error(
                    VlessRawPhase::ResponseHeader,
                    io::ErrorKind::UnexpectedEof,
                    weneed_vmess_wire::VmessError::InvalidResponseHeader,
                ));
            }
            let chunk = self.fill.get(..count).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess header read count exceeded fill buffer",
                )
            })?;
            match &mut self.body {
                RawBodyReader::Vmess(body) => body.push_header(chunk),
                _ => unreachable!("VMess response decoder"),
            }
        }
    }

    async fn read_vmess_body(&mut self, output: &mut [u8]) -> io::Result<usize> {
        loop {
            let RawBodyReader::Vmess(body) = &mut self.body else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            if let Some(count) = body.read(output) {
                if body.saw_trailing_bytes() {
                    // Publish the violation to the close owner immediately,
                    // but deliver every authenticated byte before the error.
                    #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
                    if let Some(end) = &self.framed_response {
                        end.fail(io::ErrorKind::InvalidData);
                    }
                    if count == 0 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                }
                #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
                if count == 0 && let Some(end) = &self.framed_response {
                    end.received();
                    end.check()?;
                }
                return Ok(count);
            }
            let count = observed(self.io.read(&mut self.fill), &self.counters.reads)
                .await
                .inspect_err(|error| io_failure(&self.facts, VlessRawPhase::Read, error))?;
            if count == 0 {
                let finished = match &self.body {
                    RawBodyReader::Vmess(body) => body.finish_body(),
                    _ => unreachable!("VMess body decoder"),
                };
                if let Err(error) = finished {
                    return Err(self.vmess_error(
                        VlessRawPhase::Read,
                        io::ErrorKind::UnexpectedEof,
                        error,
                    ));
                }
                return Ok(0);
            }
            let chunk = self.fill.get(..count).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess body read count exceeded fill buffer",
                )
            })?;
            let decoded = match &mut self.body {
                RawBodyReader::Vmess(body) => body.decode_body(chunk),
                _ => unreachable!("VMess body decoder"),
            };
            if let Err(error) = decoded {
                return Err(self.vmess_error(
                    VlessRawPhase::Read,
                    io::ErrorKind::InvalidData,
                    error,
                ));
            }
        }
    }

    #[cfg(feature = "transport-xhttp")]
    pub(crate) fn set_response_deadline(&mut self, deadline: Instant) {
        if !matches!(self.response, RawResponseOwner::Direct) {
            self.response_deadline = Some(deadline);
        }
    }

    async fn validate_response(&mut self) -> io::Result<()> {
        let Some(deadline) = self.response_deadline else {
            return self.read_response_header().await;
        };
        let cancel = self.facts.cancellation.clone();
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                let error = self.facts.fail(VlessRawFailure::new(
                    VlessRawPhase::ResponseHeader, VlessRawFailureKind::Cancelled,
                ));
                Err(io::Error::new(io::ErrorKind::ConnectionAborted, error))
            }
            () = tokio::time::sleep_until(deadline.into()) => {
                let error = self.facts.fail(VlessRawFailure::new(
                    VlessRawPhase::ResponseHeader, VlessRawFailureKind::Deadline,
                ));
                Err(io::Error::new(io::ErrorKind::TimedOut, error))
            }
            result = self.read_response_header() => result,
        };
        if result.is_ok() {
            self.response_deadline = None;
        } else {
            cancel.cancel();
        }
        result
    }

    async fn read_response_header(&mut self) -> io::Result<()> {
        if matches!(self.body, RawBodyReader::Vmess(_)) {
            return self.validate_vmess_response().await;
        }
        while !self.response.validated() {
            let mut byte = [0];
            // Plain and Vision carry the response header as plaintext on the
            // socket; Encryption carries it inside encrypted records.
            let n = if matches!(
                self.body,
                RawBodyReader::Encrypted(_) | RawBodyReader::VisionEncrypted(_)
            ) {
                self.read_body(&mut byte, true).await
            } else {
                observed(self.io.read(&mut byte), &self.counters.reads).await
            }
            .inspect_err(|e| io_failure(&self.facts, VlessRawPhase::ResponseHeader, e))?;
            if n == 0 {
                let error = self.response.eof();
                self.facts.fail(protocol_failure(&error));
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, error));
            }
            self.facts.update(|s| s.response_header_bytes += 1);
            match self.response.push(byte[0]) {
                Ok(true) => self
                    .facts
                    .update(|s| s.response_validated_at = Some(Instant::now())),
                Ok(false) => {}
                Err(error) => {
                    self.facts.fail(protocol_failure(&error));
                    return Err(io::Error::new(io::ErrorKind::InvalidData, error));
                }
            }
        }
        Ok(())
    }
}
impl NativeSocksRead for RawReader {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        self.validate_response().await?;
        let n = if matches!(self.body, RawBodyReader::Vmess(_)) {
            self.read_vmess_body(output).await
        } else if matches!(self.body, RawBodyReader::Plain) {
            observed(self.relay_reads.read(&mut self.io, output), &self.counters.reads).await
        } else {
            self.read_body(output, false).await
        }
        .inspect_err(|e| io_failure(&self.facts, VlessRawPhase::Read, e))?;
        self.facts.update(|s| {
            s.payload_read_bytes += n as u64;
            if n == 0
                && self.http2 == Http2Carrier::Other
                && !self.whole_connection_close
                && !matches!(&self.body, RawBodyReader::Vmess(codec) if codec.received_terminal())
                && s.security == Some(VlessRawSecurity::Tls)
                && s.negotiated_alpn_escaped.as_deref() != Some("h3")
                && !self
                    .direct
                    .as_ref()
                    .is_some_and(RealityDirectControl::read_requested)
            {
                s.tls_peer_close_notify_at.get_or_insert_with(Instant::now);
            }
        });
        Ok(n)
    }
}
impl RawWriter {
    #[must_use]
    pub fn facts(&self) -> &RawSessionFacts {
        &self.facts
    }

    /// Drains every committed facade byte to the socket. Zero-copy front
    /// slices; a short socket write consumes exactly its accepted prefix.
    async fn drain_body(&mut self) -> io::Result<()> {
        loop {
            let front = self.body.front();
            if front.is_empty() {
                return Ok(());
            }
            let io = self.io.as_mut().ok_or(io::ErrorKind::NotConnected)?;
            let n = observed(io.write(front), &self.counters.writes).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            self.body.consume(n)?;
        }
    }

    /// Codec flush, full drain, socket flush. With the infallible facade an
    /// encrypted write always completes its record, so codec flush never
    /// reports a pending record here.
    async fn flush_body(&mut self) -> io::Result<()> {
        if let Some(result) = self.body.codec_flush() {
            if let Some(control) = &self.encryption_direct {
                observe_encryption_direct(&self.facts, control);
            }
            result?;
        }
        self.drain_body().await?;
        // The Direct marker above the facade must travel in the OLD TLS layer.
        // Signal its owner only after every encoded byte has been submitted.
        if self
            .body
            .try_facade()?
            .is_some_and(|facade| facade.direct_requested)
            && let Some(control) = &self.direct
        {
            control.request_write();
        }
        let io = self.io.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        observed(io.flush(), &self.counters.writes).await
    }

    /// Sends the VLESS request header through the encrypted body codec
    /// (Encryption bodies). Plaintext header bytes are consumed exactly once;
    /// accepted/uncertain accounting mirrors the plaintext `send_header`.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] on body-codec, write-zero, or flush I/O error.
    pub async fn send_body_header(&mut self, header: &[u8]) -> Result<(), VlessRawFailure> {
        let mut offset = 0usize;
        while offset < header.len() {
            self.facts
                .update(|s| s.request_header_uncertain_bytes = Some(header.len() - offset));
            let Some(remaining) = header.get(offset..) else {
                return Err(VlessRawFailure::new(
                    VlessRawPhase::RequestHeader,
                    VlessRawFailureKind::Internal,
                ));
            };
            let n = match self.body.header_write(remaining) {
                Some(Ok(n)) => n,
                Some(Err(error)) => {
                    io_failure(&self.facts, VlessRawPhase::RequestHeader, &error);
                    return Err(VlessRawFailure::io(VlessRawPhase::RequestHeader, &error));
                }
                None => {
                    return Err(VlessRawFailure::new(
                        VlessRawPhase::RequestHeader,
                        VlessRawFailureKind::Internal,
                    ));
                }
            };
            if n == 0 {
                return Err(VlessRawFailure::new(
                    VlessRawPhase::RequestHeader,
                    VlessRawFailureKind::Io(io::ErrorKind::WriteZero),
                ));
            }
            self.flush_body()
                .await
                .map_err(|e| VlessRawFailure::io(VlessRawPhase::RequestHeader, &e))?;
            offset += n;
            self.facts.update(|s| {
                s.request_header_accepted_bytes = offset;
                s.request_header_uncertain_bytes = None;
            });
        }
        Ok(())
    }

    fn prepare_trojan_pending_buffer(
        &mut self,
        mut owned: Vec<u8>,
        input: &[u8],
        guard: &mut WriteWaitGuard,
    ) -> io::Result<(Vec<u8>, usize, bool)> {
        let (vision_payload_accepted, require_full_write) =
            if let RawBodyWriter::Vision(codec) = &mut self.body {
                let accepted = if input.is_empty() {
                    codec.write_initial_empty_frame().inspect_err(|e| {
                        io_failure(&self.facts, VlessRawPhase::Write, e);
                        guard.complete = true;
                    })?;
                    0
                } else {
                    std::io::Write::write(codec, input).inspect_err(|e| {
                        io_failure(&self.facts, VlessRawPhase::Write, e);
                        guard.complete = true;
                    })?
                };
                std::io::Write::flush(codec).inspect_err(|e| {
                    io_failure(&self.facts, VlessRawPhase::Write, e);
                    guard.complete = true;
                })?;
                loop {
                    let front = self.body.front();
                    if front.is_empty() {
                        break;
                    }
                    let take = front.len();
                    owned.extend_from_slice(front);
                    self.body.consume(take).inspect_err(|e| {
                        io_failure(&self.facts, VlessRawPhase::Write, e);
                        guard.complete = true;
                    })?;
                }
                (accepted, true)
            } else {
                owned.reserve(input.len());
                owned.extend_from_slice(input);
                (0, false)
            };
        Ok((owned, vision_payload_accepted, require_full_write))
    }

    fn record_trojan_write_progress(
        &self,
        header_len: usize,
        offset: usize,
        payload_delta: usize,
    ) {
        let header_accepted = offset.min(header_len);
        self.facts.update(|s| {
            s.request_header_accepted_bytes = header_accepted;
            s.request_header_uncertain_bytes =
                (header_accepted < header_len).then_some(header_len - header_accepted);
            if payload_delta > 0 {
                s.payload_write_accepted_bytes += payload_delta as u64;
                s.payload_write_uncertain_bytes = None;
                if s.first_payload_write_at.is_none() {
                    s.first_payload_write_at = Some(Instant::now());
                }
            }
        });
    }

    /// Takes the deferred Trojan header exactly once. The owned buffer keeps
    /// header and payload prefixes stable across short writes and cancellation.
    async fn write_trojan_pending(&mut self, input: &[u8]) -> io::Result<usize> {
        if self.facts.cancellation.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.io.is_none() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let mut guard = WriteWaitGuard {
            facts: Arc::clone(&self.facts),
            complete: false,
        };
        let Some(header) = self.pending_trojan_header.take() else {
            guard.complete = true;
            return Err(io::Error::other("missing pending Trojan request header"));
        };
        let header_len = header.len();
        let is_vision_body = matches!(self.body, RawBodyWriter::Vision(_));
        let (owned, vision_payload_accepted, require_full_write) =
            self.prepare_trojan_pending_buffer(header, input, &mut guard)?;
        let mut offset = 0usize;
        let mut payload_accepted = 0usize;
        while offset < owned.len()
            && (require_full_write || input.is_empty() || payload_accepted == 0)
        {
            let header_remaining = header_len.saturating_sub(offset);
            let phase = if header_remaining > 0 {
                VlessRawPhase::RequestHeader
            } else {
                VlessRawPhase::Write
            };
            self.facts.update(|s| {
                s.request_header_uncertain_bytes =
                    (header_remaining > 0).then_some(header_remaining);
                if !input.is_empty() {
                    s.payload_write_uncertain_bytes = Some(input.len() - payload_accepted);
                }
            });
            let result = {
                let Some(io) = self.io.as_mut() else {
                    guard.complete = true;
                    return Err(io::ErrorKind::NotConnected.into());
                };
                let Some(slice) = owned.get(offset..) else {
                    guard.complete = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Trojan write offset out of bounds",
                    ));
                };
                observed(io.write(slice), &self.counters.writes).await
            };
            let n = match result {
                Ok(0) => {
                    let error = io::Error::from(io::ErrorKind::WriteZero);
                    io_failure(&self.facts, phase, &error);
                    guard.complete = true;
                    return Err(error);
                }
                Ok(n) => n,
                Err(error) => {
                    io_failure(&self.facts, phase, &error);
                    guard.complete = true;
                    return Err(error);
                }
            };
            offset += n;
            let accepted_now = if is_vision_body {
                if offset == owned.len() { vision_payload_accepted } else { 0 }
            } else {
                offset.saturating_sub(header_len).min(input.len())
            };
            let payload_delta = accepted_now - payload_accepted;
            payload_accepted = accepted_now;
            self.record_trojan_write_progress(header_len, offset, payload_delta);
        }
        let flushed = self
            .flush_body()
            .await
            .inspect_err(|e| io_failure(&self.facts, VlessRawPhase::Write, e));
        if flushed.is_ok() {
            self.facts.update(|s| {
                s.request_header_uncertain_bytes = None;
                s.request_submitted_at.get_or_insert_with(Instant::now);
            });
        }
        guard.complete = true;
        flushed.map(|()| payload_accepted)
    }

    // Codecs stage one bounded plaintext prefix in their in-memory facade.
    // The following flush hands the encoded bytes to the transport.
    async fn stage_payload(&mut self, input: &[u8]) -> io::Result<usize> {
        let carrier = self.carrier_preferred_write_chunk.current().or(self.outer_max_plaintext);
        let step = self.body.codec_write(input, carrier);
        if let Some(control) = &self.encryption_direct {
            observe_encryption_direct(&self.facts, control);
        }
        if let Some(result) = step {
            return result;
        }
        let io = self.io.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        observed(io.write(input), &self.counters.writes).await
    }

    fn record_accepted_payload(&self, count: usize) {
        self.facts.update(|state| {
            state.payload_write_accepted_bytes += count as u64;
            state.payload_write_uncertain_bytes = None;
            if count > 0 {
                state.first_payload_write_at.get_or_insert_with(Instant::now);
            }
        });
    }

    #[cfg(feature = "transport-xhttp")]
    async fn write_packet_payload(
        &mut self,
        input: &[u8],
        flights: Arc<weneed_xhttp::xhttp_packet_pipeline::PacketFlights>,
    ) -> io::Result<usize> {
        let mut progress = PacketWriteGuard {
            facts: Arc::clone(&self.facts),
            before: flights.handoffs(),
            flights,
            plaintext: input.len(),
            complete: false,
        };
        let result = async {
            let count = self.stage_payload(input).await?;
            progress.plaintext = count;
            self.flush_body().await?;
            Ok(count)
        }.await;
        match &result {
            Ok(count) => self.record_accepted_payload(*count),
            Err(error) => {
                io_failure(&self.facts, VlessRawPhase::Write, error);
                progress.fail(false);
            }
        }
        progress.complete = true;
        result
    }
}
impl RawWriter {
    #[must_use]
    pub fn effective_max_plaintext(&self) -> Option<usize> {
        write_chunk::retained_hint(
            self.direct.as_ref(),
            self.encryption_direct.as_ref(),
            self.outer_max_plaintext,
        )
    }

    #[must_use]
    pub fn preferred_write_chunk(&self) -> Option<usize> {
        if self.pending_trojan_header.is_some() {
            return None;
        }
        let preferred = self.carrier_preferred_write_chunk.current();
        let carrier = write_chunk::retained_hint(
            self.direct.as_ref(),
            self.encryption_direct.as_ref(),
            preferred.or(self.outer_max_plaintext),
        );
        match &self.body {
            RawBodyWriter::Plain => carrier,
            RawBodyWriter::Vmess(codec) => Some(codec.preferred_write_chunk(carrier)),
            RawBodyWriter::Encrypted(codec) => Some(codec.write_limit(carrier)),
            RawBodyWriter::VisionEncrypted(codec) if codec.inner().is_direct_write() => carrier,
            RawBodyWriter::Vision(_) | RawBodyWriter::VisionEncrypted(_) => None,
        }
    }
}

impl NativeSocksWrite for RawWriter {
    #[cfg(feature = "transport-mkcp")]
    fn peer_upload_stop(&self) -> Option<weneed_reality_server_flight::CancellationToken> {
        self.mkcp_peer_close.clone()
    }

    fn session_id(&self) -> Option<&str> {
        #[cfg(feature = "transport-xhttp")]
        if let Some(session) = &self.xhttp {
            return session.id.as_deref();
        }
        None
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk()
    }
    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self.pending_trojan_header.is_some() {
            if !self.upload.open() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            return self.write_trojan_pending(input).await;
        }
        if input.is_empty() {
            return Ok(0);
        }
        if self.facts.cancellation.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if !self.upload.open() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.io.is_none() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        #[cfg(feature = "transport-xhttp")]
        if let Some(flights) = self.xhttp.as_ref().and_then(|session| session.packet_flights.clone()) {
            return self.write_packet_payload(input, flights).await;
        }
        let mut guard = WriteWaitGuard {
            facts: Arc::clone(&self.facts),
            complete: false,
        };
        self.facts
            .update(|s| s.payload_write_uncertain_bytes = Some(input.len()));
        let n = match self.stage_payload(input).await {
            Ok(count) => count,
            #[cfg(feature = "transport-mkcp")]
            Err(error) if crate::mkcp::is_peer_write_closed(&error) => {
                self.facts.update(|s| s.payload_write_uncertain_bytes = None);
                guard.complete = true;
                return Err(error);
            }
            Err(error) => {
                io_failure(&self.facts, VlessRawPhase::Write, &error);
                guard.complete = true;
                return Err(error);
            }
        };
        self.record_accepted_payload(n);
        let flushed = self
            .flush_body()
            .await
            .inspect_err(|e| io_failure(&self.facts, VlessRawPhase::Write, e));
        guard.complete = true;
        flushed.map(|()| n)
    }
    fn first_payload_wait(&self) -> Option<Duration> {
        (self.pending_trojan_header.is_some()
            && self.facts.snapshot().first_payload_write_at.is_none())
        .then_some(Duration::from_millis(100))
    }
    async fn close_session(&mut self) -> io::Result<()> {
        #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
        if let RawBodyWriter::Vmess(codec) = &self.body
            && let Some(end) = &codec.response_end
            && (self.io.is_none() || end.check().is_err())
        {
            drop(self.io.take());
            return end.check();
        }
        let result = self.finish_carrier().await;
        #[cfg(feature = "transport-legacy-http")]
        let result = if result.is_ok() && self.http2 == Http2Carrier::Legacy
            && matches!(self.body, RawBodyWriter::Vmess(_))
            && matches!(self.upload, Upload::Finished(_))
        {
            self.retire_framed_h2().await
        } else {
            result
        };
        #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
        if let Err(error) = &result
            && let RawBodyWriter::Vmess(codec) = &self.body
            && let Some(end) = &codec.response_end
        {
            end.fail(error.kind());
        }
        drop(self.io.take());
        result
    }
    fn skip_graceful_close(&self) {
        #[cfg(feature = "transport-xhttp")]
        if self.xhttp.as_ref().is_some_and(|session| session.framed_response.is_some()) {
            self.abort_session();
        }
        #[cfg(feature = "transport-ws")]
        if self.ws_retirement.is_some() {
            self.abort_session();
        }
        #[cfg(feature = "transport-mkcp")]
        if self.mkcp_peer_close.is_some() {
            self.abort_session();
        }
    }

    fn abort_session(&self) {
        self.facts.cancellation.cancel();
    }
}
#[cfg(test)]
#[path = "unit_tests/vless_raw_io_network_direction_tests.rs"]
mod network_direction_tests;

#[cfg(test)]
#[path = "unit_tests/inline/vless_raw_io_tests.rs"]
mod tests;
