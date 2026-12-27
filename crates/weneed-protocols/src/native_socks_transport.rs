// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Static transport seams for the shared SOCKS transaction and direction I/O.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use tokio::net::TcpStream;

use crate::socks_async_session::{
    AsyncSocksSessionCounters, AsyncSocksSessionError, AsyncSocksSessionEvent,
    AsyncSocksSessionObserver,
};
use crate::{PendingSocksConnect, SocksConnectHost, SocksSessionError, TcpDispatchError};

pub type NativeFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type NativeDispatchMemberResult<S> = Result<(NativeDispatch<S>, usize), TcpDispatchError>;

pub enum NativeDispatch<S> {
    Blocked,
    UploadReady(S),
}

/// Borrowed async source of initial client TCP bytes for on-demand `route.rules[].action = sniff`.
///
/// Implementations that defer `CONNECT` replies (`mixed-in` / `socks` / `http` with
/// `connectReply: "onDial"`) commit the `CONNECT` success reply inside `sniff_initial_bytes`
/// before reading from the client stream (anti-deadlock) and buffer every sniffed byte back
/// onto the stream for lossless replay to upstream or local `hijackDns`.
pub trait TcpSniffSource: Send {
    fn sniff_initial_bytes<'a>(
        &'a mut self,
        dst_port: u16,
        plan: &'a weneed_routing_core::SniffRulePlan,
        capture_http_attrs: bool,
        already_sniffed: bool,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<weneed_routing_core::SniffResult>, TcpDispatchError>>;
}

/// [`TcpSniffSource`] backed directly by an [`crate::http_proxy_inbound::InboundClientIo`].
///
/// Replays every sniffed byte via [`crate::http_proxy_inbound::InboundClientIo::prepend_prefix`].
pub struct InboundIoSniffSource<'a>(pub &'a mut crate::http_proxy_inbound::InboundClientIo);

impl TcpSniffSource for InboundIoSniffSource<'_> {
    fn sniff_initial_bytes<'a>(
        &'a mut self,
        dst_port: u16,
        plan: &'a weneed_routing_core::SniffRulePlan,
        capture_http_attrs: bool,
        already_sniffed: bool,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<weneed_routing_core::SniffResult>, TcpDispatchError>> {
        Box::pin(async move {
            let (bytes, res) = crate::sniffer::sniff_tcp_stream_ref(
                self.0,
                dst_port,
                plan,
                capture_http_attrs,
                already_sniffed,
                cancellation,
            )
            .await;
            self.0.prepend_prefix(&bytes);
            if cancellation.is_cancelled() {
                return Err(TcpDispatchError::Cancelled);
            }
            Ok(res)
        })
    }
}

/// Zero-I/O [`TcpSniffSource`] inspecting an already buffered initial request slice
/// (for example an HTTP proxy forward request head).
pub struct SliceSniffSource<'a>(pub &'a [u8]);

impl TcpSniffSource for SliceSniffSource<'_> {
    fn sniff_initial_bytes<'a>(
        &'a mut self,
        _dst_port: u16,
        plan: &'a weneed_routing_core::SniffRulePlan,
        capture_http_attrs: bool,
        already_sniffed: bool,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<weneed_routing_core::SniffResult>, TcpDispatchError>> {
        Box::pin(async move {
            if cancellation.is_cancelled() {
                return Err(TcpDispatchError::Cancelled);
            }
            if already_sniffed || self.0.is_empty() || plan.protocols.is_empty() {
                return Ok(None);
            }
            let res = match weneed_routing_core::sniff_tcp_bytes(
                self.0,
                plan.protocols,
                capture_http_attrs,
            ) {
                weneed_routing_core::SniffOutcome::Matched(matched) => Some(matched),
                weneed_routing_core::SniffOutcome::NotMatched
                | weneed_routing_core::SniffOutcome::NeedMoreData => None,
            };
            Ok(res)
        })
    }
}

/// Sniffs initial TCP bytes from `reader` preceded by any already-buffered `prefix`,
/// reassembling every byte losslessly back into `prefix` so neither timeouts nor
/// large prefixes (> 2048 B) ever drop client bytes.
///
/// # Errors
///
/// Returns `TcpDispatchError::Cancelled` if `cancellation` is triggered before sniffing completes.
pub async fn sniff_buffered_reader<R>(
    reader: &mut R,
    prefix: &mut Vec<u8>,
    dst_port: u16,
    plan: &weneed_routing_core::SniffRulePlan,
    capture_http_attrs: bool,
    already_sniffed: bool,
    cancellation: &CancellationToken,
) -> Result<Option<weneed_routing_core::SniffResult>, TcpDispatchError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut prefixed = weneed_platform_net::prefixed_io::PrefixedIo {
        io: reader,
        prefix: bytes::Bytes::from(std::mem::take(prefix)),
    };
    let (mut read_bytes, res) = crate::sniffer::sniff_tcp_stream_ref(
        &mut prefixed,
        dst_port,
        plan,
        capture_http_attrs,
        already_sniffed,
        cancellation,
    )
    .await;
    if !prefixed.prefix.is_empty() {
        read_bytes.extend_from_slice(&prefixed.prefix);
    }
    *prefix = read_bytes;
    if cancellation.is_cancelled() {
        return Err(TcpDispatchError::Cancelled);
    }
    Ok(res)
}

/// Generic lossless [`TcpSniffSource`] backed by any borrowed `AsyncRead + Unpin + Send`
/// reader plus an initial byte prefix (e.g. proxy-handshake trailing bytes).
pub struct BufferedStreamSniffSource<'a, R> {
    reader: &'a mut R,
    prefix: Vec<u8>,
    last_sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
}

impl<'a, R> BufferedStreamSniffSource<'a, R> {
    #[must_use]
    pub fn new(reader: &'a mut R, initial_prefix: Vec<u8>) -> Self {
        Self {
            reader,
            prefix: initial_prefix,
            last_sniff_protocol: None,
        }
    }

    #[must_use]
    pub const fn last_sniff_protocol(&self) -> Option<weneed_routing_core::SniffProtocol> {
        self.last_sniff_protocol
    }

    #[must_use]
    pub fn into_parts(self) -> (Vec<u8>, Option<weneed_routing_core::SniffProtocol>) {
        (self.prefix, self.last_sniff_protocol)
    }
}

impl<R: tokio::io::AsyncRead + Unpin + Send> TcpSniffSource for BufferedStreamSniffSource<'_, R> {
    fn sniff_initial_bytes<'a>(
        &'a mut self,
        dst_port: u16,
        plan: &'a weneed_routing_core::SniffRulePlan,
        capture_http_attrs: bool,
        already_sniffed: bool,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<weneed_routing_core::SniffResult>, TcpDispatchError>> {
        Box::pin(async move {
            let res = sniff_buffered_reader(
                self.reader,
                &mut self.prefix,
                dst_port,
                plan,
                capture_http_attrs,
                already_sniffed,
                cancellation,
            )
            .await?;
            if let Some(ref matched) = res {
                self.last_sniff_protocol = Some(matched.protocol);
            }
            Ok(res)
        })
    }
}

/// Combines a borrowed `(reader, writer)` pair with a lossless buffered read-ahead prefix
/// into a single `AsyncRead + AsyncWrite + Unpin` stream for local TCP `hijackDns`.
pub struct SplitPrefixedAsyncIo<'a, R, W> {
    reader: &'a mut R,
    writer: &'a mut W,
    prefix: Vec<u8>,
    prefix_offset: usize,
}

impl<'a, R, W> SplitPrefixedAsyncIo<'a, R, W> {
    #[must_use]
    pub fn new(reader: &'a mut R, writer: &'a mut W, prefix: Vec<u8>) -> Self {
        Self {
            reader,
            writer,
            prefix,
            prefix_offset: 0,
        }
    }
}

impl<R: tokio::io::AsyncRead + Unpin, W: Unpin> tokio::io::AsyncRead
    for SplitPrefixedAsyncIo<'_, R, W>
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(remaining) = this.prefix.get(this.prefix_offset..)
            && !remaining.is_empty()
        {
            let n = remaining.len().min(buf.remaining());
            if let Some(chunk) = remaining.get(..n) {
                buf.put_slice(chunk);
                this.prefix_offset += n;
                return std::task::Poll::Ready(Ok(()));
            }
        }
        Pin::new(&mut *this.reader).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite
    for SplitPrefixedAsyncIo<'_, R, W>
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().writer).poll_shutdown(cx)
    }
}

/// Builds a complete [`crate::tun_dns::DnsHijackContext`] from a proxy/mux TCP inbound's
/// [`PendingSocksConnect`] metadata and any sniffed protocol.
#[must_use]
pub fn build_tcp_dns_hijack_context(
    pending: &PendingSocksConnect,
    source: Option<std::net::SocketAddr>,
    sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
) -> weneed_dns::tun_dns::DnsHijackContext {
    let source_rewritten = pending
        .endpoint_context()
        .is_some_and(weneed_stream_transport::proxy_protocol::InboundEndpointContext::is_source_rewritten);
    let capture_domain = pending
        .endpoint_context()
        .and_then(weneed_stream_transport::proxy_protocol::InboundEndpointContext::netns_capture_domain);
    weneed_dns::tun_dns::DnsHijackContext {
        source,
        target_port: Some(pending.port()),
        source_rewritten,
        inbound_user: pending.inbound_user().cloned(),
        inbound_route_id: pending.route_id(),
        sniff_protocol,
        capture_domain,
    }
}

/// Serves a TCP `hijackDns` (`TcpDispatchError::DnsIntercept`) flow over a split
/// `(reader, writer)` pair while replaying any pre-read/sniffed `prefix` bytes and
/// forwarding full [`crate::tun_dns::DnsHijackContext`] metadata to Core DNS.
///
/// # Errors
///
/// Returns an `io::Error` if Core DNS hijacking is inactive, if the inbound identity cannot be
/// bound, or if reading/writing the DNS TCP stream fails.
#[allow(
    clippy::too_many_arguments,
    reason = "Explicitly passes split stream halves, prefix buffer, DNS hijack context, and cancellation"
)]
pub async fn serve_tcp_dns_hijack_split<R, W>(
    hijack: Option<weneed_dns::tun_dns::SocketDnsHijack>,
    identity: std::sync::Arc<weneed_routing_core::InboundIdentity>,
    pending: &PendingSocksConnect,
    source: Option<std::net::SocketAddr>,
    sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
    reader: &mut R,
    writer: &mut W,
    prefix: Vec<u8>,
    cancellation: &CancellationToken,
) -> io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let Some(hijack) = hijack else {
        return Err(io::Error::other("route hijackDns requires active Core DNS"));
    };
    let dns = hijack.for_inbound(identity)?;
    let ctx = build_tcp_dns_hijack_context(pending, source, sniff_protocol);
    let mut io = SplitPrefixedAsyncIo::new(reader, writer, prefix);
    dns.serve_tcp_with_context(ctx, &mut io, cancellation, None)
        .await
}

/// A TCP ingress transaction. The frontend owns all pre-read bytes and the
/// response protocol. The dispatcher can only borrow these bytes for routing.
pub struct TcpDispatchRequest<'a> {
    pub pending: &'a PendingSocksConnect,
    pub session_id: Option<usize>,
    pub deadline: Instant,
    pub cancel: &'a CancellationToken,
    /// A TUN identity can depend on a DNS view even for an unresolved domain.
    pub scope: Option<crate::ResolverScope>,
    pub source: Option<std::net::SocketAddr>,
    pub sniff_source: Option<&'a mut (dyn TcpSniffSource + 'a)>,
    /// Explicitly distinguish a silent route drop from a policy rejection.
    /// This choice is independent of whether the caller can supply sniffed bytes.
    pub report_route_drop: bool,
}

/// Dispatch only borrows CONNECT metadata. The frontend retains its payload.
pub trait NativeTcpDispatcher: Send + Sync {
    type Session: NativeUploadReady;

    /// Existing transports retain literal IPv4 scope unless explicitly extended.
    fn accepts_target(&self, host: &SocksConnectHost) -> bool {
        matches!(host, SocksConnectHost::Ip(std::net::IpAddr::V4(_)))
    }

    fn dispatch_tcp<'a>(
        &'a self,
        request: TcpDispatchRequest<'a>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>>;

    fn dns_hijack(&self) -> Option<weneed_dns::tun_dns::SocketDnsHijack> {
        None
    }

    /// Returns true when active route rules contain at least one `httpAttrs` predicate,
    /// allowing `http` and `mixed` inbounds to capture request attributes on demand with
    /// zero allocation overhead when unused.
    fn capture_http_attrs(&self) -> bool {
        false
    }

    fn ntp_clock(&self) -> Option<std::sync::Arc<weneed_platform_net::ntp_clock::NtpClock>> {
        None
    }

    fn inbound_handshake_timeout(&self, _inbound_tag: Option<&str>) -> Option<Duration> {
        None
    }

    /// Admits a SOCKS session against per-inbound and per-account policy limits.
    ///
    /// # Errors
    ///
    /// Returns [`crate::PolicyRejectReason`] if the session is rejected by active policy rules.
    fn admit_socks_policy(
        &self,
        _inbound_tag: Option<&str>,
        _account: Option<(&str, &weneed_config_adapter::NativeAccountControl)>,
        _client_ip: Option<std::net::IpAddr>,
    ) -> Result<Option<crate::AdmittedPolicySession>, crate::PolicyRejectReason> {
        Ok(None)
    }

    /// Admits an outer multiplexed carrier connection (`anytls`, `hysteria2`, `tuic`,
    /// `sing-mux`, `muxCool`, Trojan `smux`) against account validity and `ipLimit` WITHOUT
    /// consuming a `maxUserConnections` slot.
    ///
    /// # Errors
    ///
    /// Returns [`crate::PolicyRejectReason`] if the account is disabled/expired or exceeds `ipLimit`.
    fn admit_mux_carrier_policy(
        &self,
        _inbound_tag: Option<&str>,
        _account: Option<(&str, &weneed_config_adapter::NativeAccountControl)>,
        _client_ip: Option<std::net::IpAddr>,
    ) -> Result<Option<crate::AdmittedPolicySession>, crate::PolicyRejectReason> {
        Ok(None)
    }

    fn effective_stream_timeouts(
        &self,
        _inbound_tag: Option<&str>,
        _user_policy: Option<&str>,
        _selected_outbound: Option<usize>,
    ) -> Option<crate::connection_policy::EffectiveStreamTimeouts> {
        None
    }

    fn stats_collector(&self) -> Option<crate::stats_hooks::DynStatsCollector> {
        None
    }

    fn live_conn_counters(
        &self,
        _session_id: Option<usize>,
    ) -> Option<crate::stats_hooks::ActiveConnectionCounters> {
        None
    }

    fn outbound_tag(&self, _outbound_index: usize) -> Option<&str> {
        None
    }

    /// Evaluates static routing constraints prior to dialing an outbound session.
    ///
    /// # Errors
    ///
    /// Returns [`TcpDispatchError`] if the static route rejects, drops, or intercepts the flow.
    fn precheck_static_route(
        &self,
        _pending: &PendingSocksConnect,
        _source: Option<std::net::SocketAddr>,
        _cancellation: &CancellationToken,
    ) -> Result<(), TcpDispatchError> {
        Ok(())
    }

    fn bind_wait_timeout(&self, _inbound_tag: Option<&str>, _user_policy: Option<&str>) -> Duration {
        Duration::from_secs(60)
    }

    fn resolve_bind_domain<'a>(
        &'a self,
        _domain: &'a weneed_routing_core::DomainName,
        _deadline: Instant,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Vec<std::net::IpAddr>, TcpDispatchError>> {
        Box::pin(async { Err(TcpDispatchError::InvalidDestination) })
    }

    fn raw_registry(&self) -> Option<std::sync::Arc<crate::vless_raw_state::RawRegistry>> {
        None
    }

    #[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
    fn udp_dispatcher(&self) -> Option<std::sync::Arc<dyn crate::udp_hooks::UdpDispatcher>> {
        None
    }

    fn resource_budgets(
        &self,
    ) -> Option<std::sync::Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>> {
        None
    }

    fn dispatch_outbound_index<'a>(
        &'a self,
        _outbound_index: usize,
        _target: &'a weneed_routing_core::Destination,
        _core_session: Option<usize>,
        _deadline: Instant,
        _cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        Box::pin(async { Err(TcpDispatchError::UnknownOutbound) })
    }

    fn dispatch_outbound_index_with_member<'a>(
        &'a self,
        outbound_index: usize,
        target: &'a weneed_routing_core::Destination,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, NativeDispatchMemberResult<Self::Session>> {
        Box::pin(async move {
            self.dispatch_outbound_index(
                outbound_index,
                target,
                core_session,
                deadline,
                cancellation,
            )
            .await
            .map(|dispatch| (dispatch, outbound_index))
        })
    }
}

impl<D: NativeTcpDispatcher + ?Sized> NativeTcpDispatcher for &D {
    type Session = D::Session;

    fn accepts_target(&self, host: &SocksConnectHost) -> bool {
        (**self).accepts_target(host)
    }

    fn dispatch_tcp<'a>(
        &'a self,
        request: TcpDispatchRequest<'a>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        (**self).dispatch_tcp(request)
    }

    fn dns_hijack(&self) -> Option<weneed_dns::tun_dns::SocketDnsHijack> {
        (**self).dns_hijack()
    }

    fn capture_http_attrs(&self) -> bool {
        (**self).capture_http_attrs()
    }

    fn ntp_clock(&self) -> Option<std::sync::Arc<weneed_platform_net::ntp_clock::NtpClock>> {
        (**self).ntp_clock()
    }

    fn inbound_handshake_timeout(&self, inbound_tag: Option<&str>) -> Option<Duration> {
        (**self).inbound_handshake_timeout(inbound_tag)
    }

    /// Admits a SOCKS session against per-inbound and per-account policy limits.
    ///
    /// # Errors
    ///
    /// Returns [`crate::PolicyRejectReason`] if the session is rejected by active policy rules.
    fn admit_socks_policy(
        &self,
        inbound_tag: Option<&str>,
        account: Option<(&str, &weneed_config_adapter::NativeAccountControl)>,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<Option<crate::AdmittedPolicySession>, crate::PolicyRejectReason> {
        (**self).admit_socks_policy(inbound_tag, account, client_ip)
    }

    fn admit_mux_carrier_policy(
        &self,
        inbound_tag: Option<&str>,
        account: Option<(&str, &weneed_config_adapter::NativeAccountControl)>,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<Option<crate::AdmittedPolicySession>, crate::PolicyRejectReason> {
        (**self).admit_mux_carrier_policy(inbound_tag, account, client_ip)
    }

    fn effective_stream_timeouts(
        &self,
        inbound_tag: Option<&str>,
        user_policy: Option<&str>,
        selected_outbound: Option<usize>,
    ) -> Option<crate::connection_policy::EffectiveStreamTimeouts> {
        (**self).effective_stream_timeouts(inbound_tag, user_policy, selected_outbound)
    }

    fn stats_collector(&self) -> Option<crate::stats_hooks::DynStatsCollector> {
        (**self).stats_collector()
    }

    fn live_conn_counters(
        &self,
        session_id: Option<usize>,
    ) -> Option<crate::stats_hooks::ActiveConnectionCounters> {
        (**self).live_conn_counters(session_id)
    }

    fn outbound_tag(&self, outbound_index: usize) -> Option<&str> {
        (**self).outbound_tag(outbound_index)
    }

    /// Evaluates static routing constraints prior to dialing an outbound session.
    ///
    /// # Errors
    ///
    /// Returns [`TcpDispatchError`] if the static route rejects, drops, or intercepts the flow.
    fn precheck_static_route(
        &self,
        pending: &PendingSocksConnect,
        source: Option<std::net::SocketAddr>,
        cancellation: &CancellationToken,
    ) -> Result<(), TcpDispatchError> {
        (**self).precheck_static_route(pending, source, cancellation)
    }

    fn bind_wait_timeout(&self, inbound_tag: Option<&str>, user_policy: Option<&str>) -> Duration {
        (**self).bind_wait_timeout(inbound_tag, user_policy)
    }

    fn resolve_bind_domain<'a>(
        &'a self,
        domain: &'a weneed_routing_core::DomainName,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Vec<std::net::IpAddr>, TcpDispatchError>> {
        (**self).resolve_bind_domain(domain, deadline, cancel)
    }

    fn raw_registry(&self) -> Option<std::sync::Arc<crate::vless_raw_state::RawRegistry>> {
        (**self).raw_registry()
    }

    #[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
    fn udp_dispatcher(&self) -> Option<std::sync::Arc<dyn crate::udp_hooks::UdpDispatcher>> {
        (**self).udp_dispatcher()
    }

    fn resource_budgets(
        &self,
    ) -> Option<std::sync::Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>> {
        (**self).resource_budgets()
    }

    fn dispatch_outbound_index<'a>(
        &'a self,
        outbound_index: usize,
        target: &'a weneed_routing_core::Destination,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        (**self).dispatch_outbound_index(
            outbound_index,
            target,
            core_session,
            deadline,
            cancellation,
        )
    }

    fn dispatch_outbound_index_with_member<'a>(
        &'a self,
        outbound_index: usize,
        target: &'a weneed_routing_core::Destination,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, NativeDispatchMemberResult<Self::Session>> {
        (**self).dispatch_outbound_index_with_member(
            outbound_index,
            target,
            core_session,
            deadline,
            cancellation,
        )
    }
}

pub trait NativeSocksRead: Send {
    fn read<'a>(
        &'a mut self,
        output: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
}

pub trait NativeSocksWrite: Send {
    /// Some byte-stream transports withdraw upload admission while the
    /// response direction is still draining.
    #[cfg(feature = "transport-mkcp")]
    fn peer_upload_stop(&self) -> Option<CancellationToken> {
        None
    }
    fn session_id(&self) -> Option<&str>;
    /// Preferred aligned payload write chunk size for framing carriers, or `None`.
    fn preferred_write_chunk(&self) -> Option<usize> {
        None
    }
    fn write<'a>(
        &'a mut self,
        input: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
    /// Optional one-shot delay before submitting a request without its first payload.
    fn first_payload_wait(&self) -> Option<Duration> {
        None
    }
    fn close_session(&mut self) -> impl Future<Output = io::Result<()>> + Send + '_;

    /// Suppress session-wide graceful close after cancellation or a relay failure.
    /// Multiplexed and datagram writers keep their own shutdown semantics.
    fn skip_graceful_close(&self) {}

    fn abort_session(&self);
}

/// Neither marker admission nor `END_STREAM` submission proves target TCP EOF.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadEndObservation {
    MarkerAccepted { at: Instant },
    EndStreamSubmitted { at: Instant },
}

pub trait NativeStreamingWrite: NativeSocksWrite {
    type EndObservation: Send;
    fn whole_connection_close(&self) -> bool {
        false
    }
    /// A framed stream can carry one-direction EOF while its carrier remains
    /// open. An actual carrier close must still stop new upload reads.
    fn carrier_upload_stop(&self) -> Option<CancellationToken> {
        None
    }
    /// Finite POSTs cannot signal upload EOF unless the application
    /// protocol supplies its own terminal.
    fn packet_upload_without_fin(&self) -> bool {
        false
    }
    /// An inner response end must be consumed before the transport owner
    /// can verify the remaining HTTP framing and release its two halves.
    fn close_after_framed_response(&self) -> bool {
        false
    }
    /// Split HTTP legs may outlive their response. Embedded callers are
    /// allowed to run without an application timeout monitor. An explicit
    /// unbounded policy is distinct from a missing policy.
    fn split_upload_idle_fallback(&self, _explicit_unbounded: bool) -> Option<std::time::Duration> {
        None
    }

    /// Limit for ending an otherwise idle request after the response has
    /// completed. Revocation and interrupted application writes never use it.
    fn idle_request_end_budget(&self) -> Option<Duration> {
        None
    }
    /// A final RPC response may stop new upload reads while request EOF alone
    /// still allows reverse data. This is separate from WS connection Close.
    fn response_end_stops_upload(&self) -> bool {
        self.whole_connection_close()
    }
    #[cfg(feature = "transport-grpc")]
    fn response_drain_budget(&self) -> Option<crate::grpc_response_drain::GrpcResponseDrainBudget> {
        None
    }
    #[cfg(feature = "transport-ws")]
    fn whole_close_budget(&self) -> Option<crate::ws_transport::WsCloseBudget> {
        None
    }
    fn finish_upload(
        &mut self,
    ) -> impl Future<Output = io::Result<Self::EndObservation>> + Send + '_;
}

/// Static access to each transport's unchanged concrete report layout.
pub trait NativeFrontendReport: Sized + Send {
    type End: Send;

    fn new_report() -> Self;
    fn counters_mut(&mut self) -> &mut AsyncSocksSessionCounters;
    /// Returns false only when a once-only observation was already recorded.
    fn observe(&mut self, event: AsyncSocksSessionEvent, at: Instant, admitted_at: Instant)
    -> bool;
    fn record_protocol_id(&mut self, id: Option<&str>);
    fn blocked() -> Self::End;
    fn address_rejected() -> Self::End;
    fn cancelled() -> Self::End;
    #[must_use]
    fn completed() -> Self::End {
        Self::address_rejected()
    }
    fn is_cancelled(end: &Self::End) -> bool;
    fn set_result(&mut self, value: Result<Self::End, AsyncSocksSessionError>);
    fn set_close_error(&mut self, kind: Option<io::ErrorKind>);
    fn set_close_duration(&mut self, duration: Duration);
    fn finish_session_time(&mut self, duration: Duration);
    fn finish_relay(&mut self, downlink_eof_at: Option<Instant>, at: Instant, admitted_at: Instant);

    /// Returns `true` when the accepted connection detached into a long-lived background carrier
    /// pool rather than completing a foreground business session.
    #[must_use]
    fn is_detached_carrier(&self) -> bool {
        false
    }
}

pub trait CaptureNativeWrite<W: NativeSocksWrite>: NativeFrontendReport {
    /// Captures native owner facts and returns an actual first submission time.
    fn capture_write(&mut self, writer: &W, admitted_at: Instant) -> Option<Instant>;
}

pub trait StreamingRelayReport<W: NativeStreamingWrite>:
    CaptureNativeWrite<W>
{
    /// Local SOCKS read EOF, before waiting for the transport's upload end.
    fn upload_eof(&mut self, at: Instant, admitted_at: Instant);
    /// Records only the boundary actually observed by the concrete writer.
    fn upload_finished(&mut self, observation: W::EndObservation, admitted_at: Instant);
    fn streaming_closed() -> Self::End;
}

pub trait NativeUploadReady: Sized + Send + 'static {
    type Report: NativeFrontendReport;

    fn selected_outbound_index(&self) -> Option<usize> {
        None
    }

    #[must_use]
    fn with_policy_guard(
        self,
        _admitted: Option<crate::AdmittedPolicySession>,
        _timeouts: Option<crate::connection_policy::EffectiveStreamTimeouts>,
    ) -> Self {
        self
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit borrowed owner and policy boundary"
    )]
    fn serve_ready<'a, O: AsyncSocksSessionObserver + ?Sized>(
        self,
        client: TcpStream,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        deadline: Instant,
        admitted_at: Instant,
        relay_poll_interval: Duration,
        cancellation: &'a CancellationToken,
        observer: &'a O,
        report: &'a mut Self::Report,
    ) -> impl Future<Output = Result<<Self::Report as NativeFrontendReport>::End, SocksSessionError>>
    + Send
    + 'a;

    #[allow(
        clippy::too_many_arguments,
        reason = "Supports TLS/Mixed inbound wrappers without modifying H1/H2 session types"
    )]
    fn serve_ready_io<'a, O: AsyncSocksSessionObserver + ?Sized>(
        self,
        client: crate::http_proxy_inbound::InboundClientIo,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        skip_connect_reply: bool,
        deadline: Instant,
        admitted_at: Instant,
        relay_poll_interval: Duration,
        cancellation: &'a CancellationToken,
        observer: &'a O,
        report: &'a mut Self::Report,
    ) -> impl Future<Output = Result<<Self::Report as NativeFrontendReport>::End, SocksSessionError>>
    + Send
    + 'a {
        async move {
            if skip_connect_reply {
                return Err(SocksSessionError::RelayAborted);
            }
            let Ok(tcp) = client.try_into_plain_tcp() else {
                return Err(SocksSessionError::RelayAborted);
            };
            self.serve_ready(
                tcp,
                initial_payload,
                reply_version,
                deadline,
                admitted_at,
                relay_poll_interval,
                cancellation,
                observer,
                report,
            )
            .await
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Used by ordinary HTTP/1.1 proxy requests on native raw outbounds"
    )]
    fn serve_http_exchange<'a>(
        self,
        _client: &'a mut crate::http_proxy_inbound::InboundClientIo,
        _client_prebuf: &'a mut Vec<u8>,
        _request: crate::http_proxy_inbound::PreparedForwardHttpRequest<'a>,
        _client_keep_alive: bool,
        _admitted_policy: Option<crate::AdmittedPolicySession>,
        _stream_timeouts: Option<crate::connection_policy::EffectiveStreamTimeouts>,
        _handshake_deadline: Instant,
        _cancellation: &'a CancellationToken,
    ) -> impl Future<Output = Result<crate::http_proxy_inbound::HttpExchangeOutcome, io::Error>>
    + Send
    + 'a {
        async move {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP proxy forwarding requires native raw outbound session",
            ))
        }
    }
}

#[cfg(test)]
mod tcp_sniff_hijack_tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use weneed_config_adapter::InboundSocketOptions;
    use weneed_routing_core::{
        InboundIdentity, InboundPrincipal, InboundProtocol, OwnedInboundUser, SniffProtocol, SniffProtocolMask,
        SniffRulePlan,
    };

    use super::*;

    #[cfg(all(feature = "transport-anytls", feature = "transport-hysteria2"))]
    #[test]
    fn verified_user_drives_routing_stats_and_dns_without_protocol_reconstruction() {
        use crate::stats_hooks::StatsUserRef;

        let host = SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        // Leave the listener unset to exercise a pending request before listener attachment.
        let hy = PendingSocksConnect::for_inbound(
            host.clone(),
            53,
            Vec::new(),
            None,
            InboundPrincipal::authenticated(OwnedInboundUser::Account {
                protocol: weneed_routing_core::AccountProtocol::Hysteria2,
                account_id: "hy-id".into(),
                name: "same-name".into(),
            }),
        );
        let any = PendingSocksConnect::for_inbound(
            host.clone(),
            53,
            Vec::new(),
            None,
            InboundPrincipal::authenticated(OwnedInboundUser::Account {
                protocol: weneed_routing_core::AccountProtocol::AnyTls,
                account_id: "any-id".into(),
                name: "same-name".into(),
            }),
        );
        assert!(matches!(
            hy.stats_user(),
            Some(StatsUserRef::Account {
                protocol: weneed_routing_core::AccountProtocol::Hysteria2,
                account_id: "hy-id",
                name: Some("same-name")
            })
        ));
        assert!(matches!(
            any.stats_user(),
            Some(StatsUserRef::Account {
                protocol: weneed_routing_core::AccountProtocol::AnyTls,
                account_id: "any-id",
                name: Some("same-name")
            })
        ));
        for (pending, user) in [
            (
                &hy,
                OwnedInboundUser::Account {
                    protocol: weneed_routing_core::AccountProtocol::Hysteria2,
                    account_id: "hy-id".into(),
                    name: "same-name".into(),
                },
            ),
            (
                &any,
                OwnedInboundUser::Account {
                    protocol: weneed_routing_core::AccountProtocol::AnyTls,
                    account_id: "any-id".into(),
                    name: "same-name".into(),
                },
            ),
        ] {
            let InboundPrincipal {
                user,
                route_id: route,
            } = InboundPrincipal::authenticated(user);
            assert_eq!(user.as_ref(), pending.inbound_user());
            assert_eq!(
                pending.routing_user().map(OwnedInboundUser::from_borrowed),
                user
            );
            let dns = build_tcp_dns_hijack_context(pending, None, None);
            assert_eq!((dns.inbound_user, dns.inbound_route_id), (user, route));
        }
        let anonymous = PendingSocksConnect::new(host, 53, Vec::new());
        assert!(anonymous.routing_user().is_none());
        assert!(anonymous.stats_user().is_none());
        assert!(
            build_tcp_dns_hijack_context(&anonymous, None, None)
                .inbound_user
                .is_none()
        );
    }

    #[test]
    fn ingress_principal_preserves_username_and_distinguishes_zero_route_id() {
        let principal = InboundPrincipal::username(Some("reader".into()));
        assert_eq!(
            principal.user,
            Some(OwnedInboundUser::Username("reader".into()))
        );
        assert_eq!(principal.route_id, None);
        let uuid = [0x23; 16];
        for route_id in [None, Some(0), Some(17)] {
            let principal = InboundPrincipal::authenticated(OwnedInboundUser::Vless {
                uuid,
                name: "alice".into(),
            })
            .with_route_id(route_id);
            assert_eq!(principal.route_id, route_id);
            assert_eq!(
                principal.user,
                Some(OwnedInboundUser::Vless {
                    uuid,
                    name: "alice".into()
                }),
            );
        }
    }

    #[test]
    fn build_tcp_dns_hijack_context_populates_all_fields_across_protocols() {
        let src = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 40000));
        let dst = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 443));
        let opts = InboundSocketOptions {
            netns: Some(Box::from("ns-corp")),
            ..InboundSocketOptions::default()
        };
        let ep = weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(dst, src)
            .with_proxy_header(weneed_stream_transport::proxy_protocol::ParsedProxyHeader::Address { src, dst })
            .with_physical_socket_options(opts);
        let uuid = [0x42u8; 16];
        let vless_id = Arc::new(InboundIdentity::new("in-vless", InboundProtocol::Vless));
        let pending = PendingSocksConnect::for_inbound(
            SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 53))),
            5353,
            Vec::new(),
            Some(vless_id),
            InboundPrincipal::authenticated(OwnedInboundUser::Vless {
                uuid,
                name: Box::from("alice"),
            })
            .with_route_id(Some(7)),
        )
        .with_endpoint_context(ep);

        let ctx = build_tcp_dns_hijack_context(&pending, Some(src), Some(SniffProtocol::Dns));
        assert_eq!(ctx.source, Some(src));
        assert_eq!(ctx.target_port, Some(5353));
        assert!(ctx.source_rewritten);
        assert_eq!(
            ctx.inbound_user,
            Some(OwnedInboundUser::Vless {
                uuid,
                name: Box::from("alice"),
            })
        );
        assert_eq!(ctx.inbound_route_id, Some(7));
        assert_eq!(ctx.sniff_protocol, Some(SniffProtocol::Dns));
        assert_eq!(ctx.capture_domain.as_deref(), Some("netns:ns-corp"));
    }

    #[test]
    fn buffered_stream_sniff_source_preserves_prefix_larger_than_2048_bytes() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut big_http = b"GET /big HTTP/1.1\r\nHost: big-prefix.example\r\nX-Pad: ".to_vec();
            big_http.resize(3072, b'Z');
            big_http.extend_from_slice(b"\r\n\r\nBODY-TAIL");
            let expected = big_http.clone();

            let mut reader = tokio::io::empty();
            let mut source = BufferedStreamSniffSource::new(&mut reader, big_http);
            let plan = SniffRulePlan {
                protocols: SniffProtocolMask::ALL,
                override_dest: false,
                timeout_ms: 200,
                exclude_rule_sets: Box::default(),
            };
            let cancel = CancellationToken::new();
            let matched = source
                .sniff_initial_bytes(80, &plan, false, false, &cancel)
                .await
                .unwrap()
                .expect("HTTP request must match");
            assert_eq!(matched.protocol, SniffProtocol::Http);
            assert_eq!(matched.domain.as_deref(), Some("big-prefix.example"));

            let (replayed, proto) = source.into_parts();
            assert_eq!(proto, Some(SniffProtocol::Http));
            assert_eq!(replayed, expected, "every prefix byte >2048 B must survive sniff losslessly");
        });
    }
}
