// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use weneed_config_adapter::{
    ConnectReplyMode, HttpInboundPlan, MixedInboundPlan, NativeAccountControl, ProxyProtocolKind,
    ProxyUserStore,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::InboundIdentity;

use crate::tls_bridge::sni_or_local_ip_matches_cert;
use weneed_platform_net::listener_socket::InboundStreamIo;
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
use weneed_tls_certs::raw_tls_config::PreparedServerTls;
use weneed_stream_transport::reality_async::RustlsAsyncStream;

pub(super) const MAX_HTTP_HEAD_BYTES: usize = 64 * 1024;
pub(super) const MAX_HTTP_HEADERS: usize = 128;
pub(super) const MAX_REQUEST_BODY_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;
pub(super) const PROXY_AUTH_CHALLENGE: &str = "Basic realm=\"proxy\", charset=\"UTF-8\"";

pub(super) enum InboundTransport {
    Plain(InboundStreamIo),
    Tls(
        Box<
            RustlsAsyncStream<
                rustls::ServerConnection,
                weneed_platform_net::prefixed_io::PrefixedIo<InboundStreamIo>,
            >,
        >,
    ),
    Reality(
        Box<
            RustlsAsyncStream<
                rustls::ServerConnection,
                crate::raw_server_async_observe::ObservedAsyncIo<TcpStream>,
            >,
        >,
    ),
}

struct MtlsIoGuard {
    admission: weneed_tls_certs::tls_client_auth::ClientCertificateAdmission,
    invalidated: Arc<std::sync::atomic::AtomicBool>,
    waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
    monitor: Option<tokio::task::JoinHandle<()>>,
}

impl MtlsIoGuard {
    fn from_admission(admission: weneed_tls_certs::tls_client_auth::ClientCertificateAdmission) -> Option<Self> {
        if !admission.needs_monitoring() {
            return None;
        }
        let invalidated = Arc::new(std::sync::atomic::AtomicBool::new(!admission.allows_request()));
        let waker: Arc<std::sync::Mutex<Option<std::task::Waker>>> =
            Arc::new(std::sync::Mutex::new(None));
        let monitor = if invalidated.load(std::sync::atomic::Ordering::Acquire) {
            None
        } else {
            let adm_bg = admission.clone();
            let inv_bg = Arc::clone(&invalidated);
            let waker_bg = Arc::clone(&waker);
            Some(tokio::spawn(async move {
                let _ = adm_bg.wait_invalidated().await;
                inv_bg.store(true, std::sync::atomic::Ordering::Release);
                if let Some(w) = waker_bg
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    w.wake();
                }
            }))
        };
        Some(Self {
            admission,
            invalidated,
            waker,
            monitor,
        })
    }

    fn check_or_arm(&self, cx: &Context<'_>) -> io::Result<()> {
        if self.invalidated.load(std::sync::atomic::Ordering::Acquire)
            || !self.admission.allows_request()
        {
            self.invalidated
                .store(true, std::sync::atomic::Ordering::Release);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mTLS client certificate invalidated or expired",
            ));
        }
        *self
            .waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
        if self.invalidated.load(std::sync::atomic::Ordering::Acquire)
            || !self.admission.allows_request()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mTLS client certificate invalidated or expired",
            ));
        }
        Ok(())
    }
}

impl Drop for MtlsIoGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.monitor.take() {
            handle.abort();
        }
    }
}

/// Accepted TCP, Unix domain, detour duplex, or server-TLS inbound stream with optional demux pre-read buffer.
pub struct InboundClientIo {
    pub(super) transport: InboundTransport,
    pub(super) prefix: Vec<u8>,
    pub(super) prefix_offset: usize,
    pub(super) endpoint: InboundEndpointContext,
    mtls_guard: Option<MtlsIoGuard>,
}

impl InboundClientIo {
    pub fn from_plain(
        stream: impl Into<InboundStreamIo>,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
    ) -> Self {
        Self::from_plain_with_context(
            stream,
            Vec::new(),
            InboundEndpointContext::direct_tcp(local_addr, peer_addr),
        )
    }

    pub fn from_plain_with_prefix(
        stream: impl Into<InboundStreamIo>,
        prefix: Vec<u8>,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
    ) -> Self {
        Self::from_plain_with_context(
            stream,
            prefix,
            InboundEndpointContext::direct_tcp(local_addr, peer_addr),
        )
    }

    pub fn from_plain_with_context(
        stream: impl Into<InboundStreamIo>,
        prefix: Vec<u8>,
        endpoint: InboundEndpointContext,
    ) -> Self {
        Self {
            transport: InboundTransport::Plain(stream.into()),
            prefix,
            prefix_offset: 0,
            endpoint,
            mtls_guard: None,
        }
    }

    pub fn from_tls(
        stream: RustlsAsyncStream<
            rustls::ServerConnection,
            weneed_platform_net::prefixed_io::PrefixedIo<TcpStream>,
        >,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
    ) -> Self {
        let endpoint = InboundEndpointContext::direct_tcp(local_addr, peer_addr);
        // Adapt callers still providing TcpStream-backed RustlsAsyncStream via from_tls_with_context when available.
        let adapted = stream.map_io(|io| weneed_platform_net::prefixed_io::PrefixedIo {
            io: InboundStreamIo::Tcp(io.io),
            prefix: io.prefix,
        });
        Self::from_tls_with_context(adapted, endpoint)
    }

    pub fn from_tls_with_context(
        stream: RustlsAsyncStream<
            rustls::ServerConnection,
            weneed_platform_net::prefixed_io::PrefixedIo<InboundStreamIo>,
        >,
        endpoint: InboundEndpointContext,
    ) -> Self {
        Self {
            transport: InboundTransport::Tls(Box::new(stream)),
            prefix: Vec::new(),
            prefix_offset: 0,
            endpoint,
            mtls_guard: None,
        }
    }

    pub fn from_tls_with_context_and_mtls(
        stream: RustlsAsyncStream<
            rustls::ServerConnection,
            weneed_platform_net::prefixed_io::PrefixedIo<InboundStreamIo>,
        >,
        endpoint: InboundEndpointContext,
        admission: weneed_tls_certs::tls_client_auth::ClientCertificateAdmission,
    ) -> Self {
        Self {
            transport: InboundTransport::Tls(Box::new(stream)),
            prefix: Vec::new(),
            prefix_offset: 0,
            endpoint,
            mtls_guard: MtlsIoGuard::from_admission(admission),
        }
    }

    pub fn from_reality_with_context(
        stream: RustlsAsyncStream<
            rustls::ServerConnection,
            crate::raw_server_async_observe::ObservedAsyncIo<TcpStream>,
        >,
        endpoint: InboundEndpointContext,
    ) -> Self {
        Self {
            transport: InboundTransport::Reality(Box::new(stream)),
            prefix: Vec::new(),
            prefix_offset: 0,
            endpoint,
            mtls_guard: None,
        }
    }

    /// Prepends bytes ahead of any remaining unread prefix so sniffed or pipelined bytes are
    /// replayed losslessly to subsequent readers without copying when `bytes` is empty.
    pub fn prepend_prefix(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Some(remaining) = self.prefix.get(self.prefix_offset..)
            && !remaining.is_empty()
        {
            let mut combined = Vec::with_capacity(bytes.len() + remaining.len());
            combined.extend_from_slice(bytes);
            combined.extend_from_slice(remaining);
            self.prefix = combined;
        } else {
            self.prefix.clear();
            self.prefix.extend_from_slice(bytes);
        }
        self.prefix_offset = 0;
    }

    pub fn push_prefix_byte(&mut self, byte: u8) {
        self.prefix.insert(self.prefix_offset, byte);
    }

    pub fn drain_prefix(&mut self) -> Vec<u8> {
        let rest = self
            .prefix
            .get(self.prefix_offset..)
            .unwrap_or(&[])
            .to_vec();
        self.prefix.clear();
        self.prefix_offset = 0;
        rest
    }

    pub const fn endpoint(&self) -> &InboundEndpointContext {
        &self.endpoint
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.endpoint.route_local()
    }

    pub const fn socket_local_addr(&self) -> SocketAddr {
        self.endpoint.socket_local()
    }

    pub fn verified_client(&self) -> Option<SocketAddr> {
        self.endpoint.verified_client()
    }

    pub fn verified_client_ip(&self) -> Option<IpAddr> {
        self.endpoint.verified_client_ip()
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.endpoint.diagnostic_peer_or_route_local()
    }

    /// Extracts the underlying plain [`TcpStream`] when no unread prefix bytes remain.
    ///
    /// # Errors
    ///
    /// Returns `Err(self)` unchanged if unread prefix bytes remain or the transport is not plain TCP.
    #[allow(
        clippy::result_large_err,
        reason = "Public try-into conversion returns self unchanged on Err so callers retain the live stream"
    )]
    pub fn try_into_plain_tcp(self) -> Result<TcpStream, Self> {
        if self.prefix_offset < self.prefix.len() {
            return Err(self);
        }
        match self.transport {
            InboundTransport::Plain(InboundStreamIo::Tcp(stream)) => Ok(stream),
            other => Err(Self {
                transport: other,
                prefix: self.prefix,
                prefix_offset: self.prefix_offset,
                endpoint: self.endpoint,
                mtls_guard: self.mtls_guard,
            }),
        }
    }

    /// Returns the underlying plain [`TcpStream`] or bridges this I/O stream across a loopback TCP pair.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if binding or connecting the local loopback bridge socket fails.
    pub async fn into_tcp_or_loopback_bridge(self) -> io::Result<TcpStream> {
        let mut this = match self.try_into_plain_tcp() {
            Ok(stream) => return Ok(stream),
            Err(this) => this,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (client_res, accept_res) =
            tokio::join!(TcpStream::connect(addr), listener.accept());
        let client = client_res?;
        let (mut server, _) = accept_res?;
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut this, &mut server).await;
        });
        Ok(client)
    }
}

impl AsyncRead for InboundClientIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(guard) = &self.mtls_guard
            && let Err(err) = guard.check_or_arm(cx)
        {
            return Poll::Ready(Err(err));
        }
        if let Some(avail) = self.prefix.get(self.prefix_offset..)
            && !avail.is_empty()
        {
            let take = avail.len().min(buf.remaining());
            if let Some(chunk) = avail.get(..take) {
                buf.put_slice(chunk);
            }
            self.prefix_offset += take;
            if self.prefix_offset >= self.prefix.len() {
                self.prefix.clear();
                self.prefix_offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match &mut self.transport {
            InboundTransport::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            InboundTransport::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            InboundTransport::Reality(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for InboundClientIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(guard) = &self.mtls_guard
            && let Err(err) = guard.check_or_arm(cx)
        {
            return Poll::Ready(Err(err));
        }
        match &mut self.transport {
            InboundTransport::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            InboundTransport::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            InboundTransport::Reality(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if let Some(guard) = &self.mtls_guard
            && let Err(err) = guard.check_or_arm(cx)
        {
            return Poll::Ready(Err(err));
        }
        match &mut self.transport {
            InboundTransport::Plain(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            InboundTransport::Tls(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
            InboundTransport::Reality(stream) => {
                Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs)
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.transport {
            InboundTransport::Plain(stream) => stream.is_write_vectored(),
            InboundTransport::Tls(stream) => stream.is_write_vectored(),
            InboundTransport::Reality(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(guard) = &self.mtls_guard
            && let Err(err) = guard.check_or_arm(cx)
        {
            return Poll::Ready(Err(err));
        }
        match &mut self.transport {
            InboundTransport::Plain(stream) => Pin::new(stream).poll_flush(cx),
            InboundTransport::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            InboundTransport::Reality(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.transport {
            InboundTransport::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            InboundTransport::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            InboundTransport::Reality(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Performs server TLS handshake, optional `rejectUnknownSni` SAN validation, client-auth check,
/// and strict post-handshake ALPN validation for HTTP / Mixed / SOCKS inbounds.
///
/// # Errors
///
/// Returns [`io::Error`] if socket metadata lookup, TLS handshake, client-auth, SNI, or ALPN validation fails.
pub async fn accept_proxy_tls(
    stream: TcpStream,
    tls: &PreparedServerTls,
    reject_unknown_sni: bool,
    kind: ProxyProtocolKind,
    handshake_timeout: Duration,
    cancellation: &CancellationToken,
) -> io::Result<InboundClientIo> {
    let local_addr = stream.local_addr()?;
    let peer_addr = stream.peer_addr()?;
    Box::pin(accept_proxy_tls_with_context(
        stream,
        Vec::new(),
        InboundEndpointContext::direct_tcp(local_addr, peer_addr),
        tls,
        reject_unknown_sni,
        kind,
        handshake_timeout,
        cancellation,
    ))
    .await
}

/// Performs server TLS handshake with already-peeked prefix bytes for HTTP / Mixed / SOCKS inbounds.
///
/// # Errors
///
/// Returns [`io::Error`] if socket metadata lookup, TLS handshake, client-auth, SNI, or ALPN validation fails.
pub async fn accept_proxy_tls_with_prefix(
    stream: TcpStream,
    prefix: Vec<u8>,
    tls: &PreparedServerTls,
    reject_unknown_sni: bool,
    kind: ProxyProtocolKind,
    handshake_timeout: Duration,
    cancellation: &CancellationToken,
) -> io::Result<InboundClientIo> {
    let local_addr = stream.local_addr()?;
    let peer_addr = stream.peer_addr()?;
    Box::pin(accept_proxy_tls_with_context(
        stream,
        prefix,
        InboundEndpointContext::direct_tcp(local_addr, peer_addr),
        tls,
        reject_unknown_sni,
        kind,
        handshake_timeout,
        cancellation,
    ))
    .await
}

/// Performs server TLS handshake with an explicit [`InboundEndpointContext`], client-auth, SNI, and ALPN checks.
///
/// # Errors
///
/// Returns [`io::Error`] if the TLS handshake times out, is cancelled, fails, or violates client-auth/SNI/ALPN rules.
#[allow(
    clippy::too_many_arguments,
    reason = "Public TLS acceptance helper carries stream, prefix, endpoint context, server TLS config, protocol policy, timeout, and cancellation"
)]
pub async fn accept_proxy_tls_with_context(
    stream: impl Into<InboundStreamIo>,
    prefix: Vec<u8>,
    endpoint: InboundEndpointContext,
    tls: &PreparedServerTls,
    reject_unknown_sni: bool,
    kind: ProxyProtocolKind,
    handshake_timeout: Duration,
    cancellation: &CancellationToken,
) -> io::Result<InboundClientIo> {
    let prefixed = weneed_platform_net::prefixed_io::PrefixedIo {
        io: stream.into(),
        prefix: bytes::Bytes::from(prefix),
    };
    let socket_local = endpoint.socket_local();
    let verified_ip = endpoint.verified_client_ip();
    let tls_endpoint = tls.endpoint();
    let deadline = Instant::now() + handshake_timeout;
    let hs = tokio::select! {
        biased;
        () = cancellation.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
        () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
        res = crate::tls_bridge::accept_server_tls_async(
            prefixed,
            &tls_endpoint,
            verified_ip,
            Some(socket_local.ip()),
            Some(socket_local),
        ) => res,
    };
    let tls_stream = match hs? {
        crate::tls_bridge::AcceptServerTlsOutcome::Established(stream) => stream,
        crate::tls_bridge::AcceptServerTlsOutcome::AcmeChallengeServed => {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "ACME tls-alpn-01 challenge completed",
            ));
        }
    };
    let Ok(mtls_admission) = tls.client_admission(tls_stream.peer_certificates()) else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "client certificate rejected",
        ));
    };
    if reject_unknown_sni
        && !sni_or_local_ip_matches_cert(
            tls,
            tls_stream.requested_server_name(),
            Some(socket_local.ip()),
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unknown TLS SNI rejected",
        ));
    }
    match (kind, tls_stream.negotiated_server_alpn()) {
        (ProxyProtocolKind::Http | ProxyProtocolKind::Mixed, Some(alpn))
            if !alpn.is_empty() && alpn != b"http/1.1" =>
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incompatible ALPN negotiated on HTTP/Mixed TLS inbound",
            ));
        }
        (ProxyProtocolKind::Http | ProxyProtocolKind::Mixed | ProxyProtocolKind::Socks, _) => {}
    }
    Ok(InboundClientIo::from_tls_with_context_and_mtls(
        tls_stream,
        endpoint,
        mtls_admission,
    ))
}

/// Performs server REALITY handshake (handling unauthenticated fallback transparently).
/// Returns `Ok(Some(client))` when authenticated, or `Ok(None)` when a fallback relay
/// completed and the proxy protocol handler should finish without emitting an error.
///
/// # Errors
///
/// Returns [`io::Error`] if the REALITY slot is unstarted, bridging fails, or the handshake is cancelled/invalid.
pub async fn accept_proxy_reality_with_context(
    socket: InboundStreamIo,
    prefix: Vec<u8>,
    endpoint: InboundEndpointContext,
    reality_slot: &crate::inbound_reality::InboundRealitySlot,
    admitted_at: Instant,
    cancellation: &CancellationToken,
) -> io::Result<Option<InboundClientIo>> {
    accept_proxy_reality_with_nodelay(
        socket, prefix, endpoint, reality_slot,
        admitted_at, cancellation, false,
    )
    .await
}

pub(crate) async fn accept_proxy_reality_with_nodelay(
    socket: InboundStreamIo,
    prefix: Vec<u8>,
    endpoint: InboundEndpointContext,
    reality_slot: &crate::inbound_reality::InboundRealitySlot,
    admitted_at: Instant,
    cancellation: &CancellationToken,
    preserve_nodelay: bool,
) -> io::Result<Option<InboundClientIo>> {
    let live = reality_slot.get()
        .ok_or_else(|| io::Error::other("inbound REALITY runtime not started"))?;
    let tcp = socket.into_tcp_or_loopback_bridge().await?;
    let hs_ctx = crate::reality_server_async_handshake::RealityAsyncHandshakeContext::new(
        Arc::clone(&live.runtime),
        Arc::clone(&live.network),
        live.cpu.clone(),
        cancellation.clone(),
        live.raw_observer.clone(),
        live.reality_observer.buffers(),
    )
    .with_target_endpoint(live.target_endpoint.clone())
    .with_proxy_endpoints(Some((endpoint.verified_client(), endpoint.route_local())));
    let outcome = match crate::reality_server_async_handshake::handshake_with_nodelay(
        tcp, &prefix, admitted_at, hs_ctx, preserve_nodelay,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(weneed_reality_server_runtime::RuntimeError::Deadline(
            weneed_reality_server_runtime::DeadlineError::Cancelled { .. },
        )) if cancellation.is_cancelled() => {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "REALITY handshake cancelled",
            ));
        }
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "REALITY handshake failed",
            ));
        }
    };
    match outcome {
        crate::reality_server_async_handshake::RealityAsyncHandshakeOutcome::Fallback(handoff) => {
            Box::pin(crate::reality_server_async_session::run_observed_fallback_relay(
                handoff,
                &live.reality_observer,
                || {},
            ))
            .await;
            Ok(None)
        }
        crate::reality_server_async_handshake::RealityAsyncHandshakeOutcome::Authenticated(
            handoff,
        ) => {
            let (tls_stream, _, _, _) = handoff.into_parts();
            Ok(Some(InboundClientIo::from_reality_with_context(
                tls_stream,
                endpoint,
            )))
        }
    }
}

#[derive(Clone, Copy)]
pub enum HttpView<'a> {
    Http(&'a HttpInboundPlan),
    Mixed(&'a MixedInboundPlan),
}

impl<'a> HttpView<'a> {
    pub(super) fn inbound(self) -> Option<&'a Arc<InboundIdentity>> {
        match self {
            Self::Http(p) => Some(p.inbound()),
            Self::Mixed(p) => p.inbound(),
        }
    }

    pub(super) fn user_store(self) -> &'a Arc<ProxyUserStore> {
        match self {
            Self::Http(p) => p.user_store(),
            Self::Mixed(p) => p.user_store(),
        }
    }

    pub(super) fn skips_auth(self, ip: Option<IpAddr>) -> bool {
        match self {
            Self::Http(p) => p.skips_auth(ip),
            Self::Mixed(p) => p.skips_auth(ip),
        }
    }

    pub(super) fn authenticate_basic_at(self, user: &str, pass: &str, now_unix_ms: i64) -> Option<String> {
        match self {
            Self::Http(p) => p
                .authenticate_basic_at(user, pass, now_unix_ms)
                .map(|a| a.username.into_string()),
            Self::Mixed(p) => p
                .authenticate_basic_at(user, pass, now_unix_ms)
                .map(|a| a.username.into_string()),
        }
    }

    pub(super) fn account_control(self, username: &str) -> Option<NativeAccountControl> {
        self.user_store().account_control(username)
    }

    pub(super) const fn allow_transparent(self) -> bool {
        match self {
            Self::Http(p) => p.allow_transparent(),
            Self::Mixed(p) => p.allow_transparent(),
        }
    }

    pub(super) const fn connect_reply(self) -> ConnectReplyMode {
        match self {
            Self::Http(p) => p.connect_reply(),
            Self::Mixed(p) => p.connect_reply(),
        }
    }

    pub(super) const fn udp_relay(self) -> bool {
        match self {
            Self::Http(p) => p.udp_relay(),
            Self::Mixed(p) => p.udp_relay(),
        }
    }

    pub(super) fn udp_nat(self) -> weneed_config_adapter::NativeTunUdpNatPlan {
        match self {
            Self::Http(p) => p.udp_nat(),
            Self::Mixed(p) => p.udp_nat(),
        }
    }
}

#[cfg(test)]
mod http_proxy_tls_accept_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn pem_wrap(label: &str, der: &[u8]) -> String {
        use base64ct::{Base64, Encoding};
        let b64 = Base64::encode_string(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("-----END {label}-----\n"));
        out
    }

    fn make_ip_san_tls_plan(ip_san: &str) -> (weneed_config_adapter::RawTlsServerPlan, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(vec![ip_san.to_owned()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_pem = pem_wrap("CERTIFICATE", cert.der().as_ref());
        let key_pem = pem_wrap("PRIVATE KEY", &kp.serialize_der());
        let doc = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "http-a16",
                "protocol": "http",
                "listen": {"address": "127.0.0.1", "port": 18080},
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{
                            "cert": cert_pem,
                            "key": key_pem
                        }]
                    }
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let parsed = weneed_config_adapter::parse_native_config_json(&doc.to_string()).unwrap();
        let weneed_config_adapter::StreamSecurityPlan::Tls(tls) =
            parsed.inbounds()[0].stream().unwrap().security()
        else {
            panic!("expected TLS plan");
        };
        (
            tls.raw_server().unwrap().clone(),
            cert.der().as_ref().to_vec(),
        )
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(
        clippy::too_many_lines,
        reason = "Positive and negative PROXY-protocol IP-SAN TLS handshake test"
    )]
    async fn no_sni_ip_san_selects_socket_local_ip_not_proxy_route_local_ip() {
        // Positive: server cert has IP SAN 127.0.0.1 (physical socket_local), while PROXY header
        // rewrote route_local to 198.51.100.42. No-SNI client connecting to 127.0.0.1 must succeed.
        {
            let (srv_plan, cert_der) = make_ip_san_tls_plan("127.0.0.1");
            let prepared =
                weneed_tls_certs::raw_tls_config::prepared_server_with_admission(&srv_plan).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (cli_res, acc_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let cli_tcp = cli_res.unwrap();
            let (srv_tcp, peer_addr) = acc_res.unwrap();
            let socket_local = srv_tcp.local_addr().unwrap();

            // Simulate PROXY v2 rewriting dst (route_local) to 198.51.100.42:443 while physical
            // socket_local remains 127.0.0.1:<port>.
            let mut ep =
                weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(socket_local, peer_addr);
            ep.route_local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 443);

            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls::pki_types::CertificateDer::from(cert_der))
                .unwrap();
            let mut cli_cfg = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            cli_cfg.enable_sni = false;
            let cli_conn = rustls::ClientConnection::new(
                Arc::new(cli_cfg),
                rustls::pki_types::ServerName::IpAddress(
                    rustls::pki_types::IpAddr::V4(Ipv4Addr::LOCALHOST.into()),
                ),
            )
            .unwrap();
            let mut cli_tls = weneed_stream_transport::reality_async::RustlsAsyncStream::new(cli_tcp, cli_conn);
            let cancel = CancellationToken::new();

            let (cli_hs, srv_hs) = tokio::join!(
                cli_tls.complete_client_handshake(),
                accept_proxy_tls_with_context(
                    weneed_platform_net::listener_socket::InboundStreamIo::Tcp(srv_tcp),
                    Vec::new(),
                    ep,
                    &prepared,
                    true,
                    ProxyProtocolKind::Http,
                    Duration::from_secs(3),
                    &cancel,
                )
            );
            assert!(
                cli_hs.is_ok(),
                "no-SNI IP-SAN client handshake against socket_local 127.0.0.1 must succeed: {cli_hs:?}"
            );
            assert!(
                srv_hs.is_ok(),
                "server must select IP SAN cert by socket_local.ip(), not route_local.ip(): {:?}",
                srv_hs.as_ref().err()
            );
        }

        // Negative: server cert ONLY has IP SAN 198.51.100.42 (the PROXY-rewritten route_local),
        // with reject_unknown_sni=true -> server MUST reject because socket_local is 127.0.0.1.
        {
            let (srv_plan, cert_der) = make_ip_san_tls_plan("198.51.100.42");
            let prepared =
                weneed_tls_certs::raw_tls_config::prepared_server_with_admission(&srv_plan).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (cli_res, acc_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let cli_tcp = cli_res.unwrap();
            let (srv_tcp, peer_addr) = acc_res.unwrap();
            let socket_local = srv_tcp.local_addr().unwrap();
            let mut ep =
                weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(socket_local, peer_addr);
            ep.route_local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 443);

            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls::pki_types::CertificateDer::from(cert_der))
                .unwrap();
            let mut cli_cfg = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            cli_cfg.enable_sni = false;
            let cli_conn = rustls::ClientConnection::new(
                Arc::new(cli_cfg),
                rustls::pki_types::ServerName::IpAddress(
                    rustls::pki_types::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42).into()),
                ),
            )
            .unwrap();
            let mut cli_tls = weneed_stream_transport::reality_async::RustlsAsyncStream::new(cli_tcp, cli_conn);
            let cancel = CancellationToken::new();

            let (_cli_hs, srv_hs) = tokio::join!(
                cli_tls.complete_client_handshake(),
                accept_proxy_tls_with_context(
                    weneed_platform_net::listener_socket::InboundStreamIo::Tcp(srv_tcp),
                    Vec::new(),
                    ep,
                    &prepared,
                    true,
                    ProxyProtocolKind::Http,
                    Duration::from_secs(3),
                    &cancel,
                )
            );
            assert!(
                srv_hs.is_err(),
                "server must NOT accept route_local-only IP SAN cert when socket_local is 127.0.0.1"
            );
        }
    }
}

