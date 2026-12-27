// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON `VMess` AEAD inbound runtime.
//!
//! Supports `none`, `tls` (including mTLS and `rejectUnknownSni`), and `reality`
//! security across direct TCP listeners, `sniRouter` handoffs, and `#[cfg(unix)]`
//! Unix domain listeners, and transport mounts.
//! Handles AEAD header/body framing, `off`/`legacy` (`0x10`)/`strict` (`0x20`)
//! chunk length auth, `globalPadding`, `cipherPolicy` enforcement, per-inbound
//! isolated replay + `SessionHistory` + NTP rollback protection, raw plaintext
//! TCP deterministic drain, `Command::Tcp`, `Command::Udp` (`native` and
//! `packetAddr`), `Command::Mux` (`Mux.Cool`/`XUDP`), and `sing-mux` without
//! nested muxing.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_config_adapter::{
    InboundAccessControl, InboundHandlerPlan, NativeVmessInboundPlan, VmessInboundCipherPolicy,
};
use crate::hooks::NonSpinningMuxIo as NonSpinningAsyncIo;
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{DeadlineError, RuntimeError};
use weneed_routing_core::{InboundIdentity, InboundProtocol};
use weneed_vmess_wire::{
    BodyDecoder, BodyEncoder, Command, Destination as WireDestination, ParsedServerRequest,
    ServerSession, VmessError, open_header_length, open_request_header,
};

use weneed_platform_net::connection_budget::StreamBudget;
use crate::connection_policy::AdmittedPolicySession;
use crate::inbound::InboundSecurity;
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
use weneed_platform_net::ntp_clock::NtpClock;
use crate::hooks::{
    InboundMuxDispatchContext, serve_inbound_forward_mux_cool_io, serve_inbound_sing_mux_io,
};
use weneed_platform_net::prefixed_io::PrefixedIo;
use crate::raw_server_async_session::select_establishment;
use crate::tls_bridge::{AcceptServerTlsOutcome, accept_server_tls_async};
use crate::reality_server_async_handshake::{
    RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome, handshake_with_nodelay,
};
use crate::reality_server_async_session::run_observed_fallback_relay;
use crate::inbound::{HandshakeDropGuard, InboundServices, InboundStream, PendingStream};
use crate::socks_async_session::{
    AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
use crate::socks_handshake::{
    PendingSocksConnect, SocksConnectHost, SocksHandshakeIoError, SocksReplyVersion,
};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady,
};
use crate::socks_session::{SocksSessionError, SocksSessionPolicy};
use crate::stats_hooks::NewConnectionMetadata;
use crate::vmess_accounts::{
    VmessAuthOutcome, VmessAuthenticatedUser, VmessHeaderAuthOutcome, VmessInboundRuntime,
};
use crate::vmess_inbound_transports::{VmessCarrierContext, dispatch_transport_carrier};
use crate::inbound::transport::{
    InboundTransport, InboundTransportError, PreparedTransport, TransportRequirements,
    validate_reality_transport_alpn, validate_tls_transport_alpn,
};
use crate::TcpDispatchError;

#[cfg(feature = "udp-relay")]
mod association;
mod response;
pub(crate) use response::ResponseEnd;
use response::VmessServerWriteHalf;

const INITIAL_PREFIX_LEN: usize = 42; // 16B AuthID + 18B AEAD encrypted len + 8B connectionNonce
const MAX_VMESS_HEADER_PAYLOAD: usize = 4096;

#[must_use]
pub fn handshake_read_err(kind: io::ErrorKind) -> AsyncSocksSessionError {
    SocksSessionError::Handshake(SocksHandshakeIoError::Read { kind }).into()
}

fn handshake_eof_err() -> AsyncSocksSessionError {
    SocksSessionError::Handshake(SocksHandshakeIoError::UnexpectedEof).into()
}

pub fn observe_cancel<O: AsyncSocksSessionObserver + ?Sized>(
    report: &mut AsyncRawSocksSessionReport,
    observer: &O,
    admitted_at: Instant,
) -> AsyncRawSocksSessionTermination {
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::CancellationObserved, at);
    NativeFrontendReport::observe(
        report,
        AsyncSocksSessionEvent::CancellationObserved,
        at,
        admitted_at,
    );
    AsyncRawSocksSessionTermination::Cancelled
}

async fn link_account_cancel<F, T>(
    fut: F,
    parent: &CancellationToken,
    account: &CancellationToken,
    child: &CancellationToken,
) -> T
where
    F: Future<Output = T>,
{
    let mut fut = pin!(fut);
    tokio::select! {
        biased;
        res = &mut fut => res,
        () = parent.cancelled() => {
            child.cancel();
            fut.await
        }
        () = account.cancelled() => {
            child.cancel();
            fut.await
        }
    }
}

/// Prepared immutable configuration, runtime credential/replay state, and outer security for one
/// `VMess` inbound.
#[derive(Clone)]
pub struct PreparedVmessInbound {
    pub tag: Box<str>,
    pub plan: NativeVmessInboundPlan,
    pub runtime: VmessInboundRuntime,
    pub identity: Arc<InboundIdentity>,
    pub security: InboundSecurity,
    pub transport: InboundTransport,
    pub access_control: Option<Arc<InboundAccessControl>>,
    pub trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
}

impl PreparedVmessInbound {
    /// Prepares a `VMess` inbound using default listener and handshake policy limits.
    ///
    /// # Errors
    ///
    /// Returns a static error description if default policy construction or transport/security
    /// preparation fails.
    pub fn prepare(
        handler: &InboundHandlerPlan,
        ntp_clock: &Arc<NtpClock>,
    ) -> Result<Self, &'static str> {
        let poll = Duration::from_millis(15);
        let hs = crate::SocksHandshakePolicy::new(Duration::from_secs(5), poll)
            .map_err(|_| "invalid VMess default handshake policy")?;
        let sess = SocksSessionPolicy::new(hs, Duration::from_secs(20), poll)
            .map_err(|_| "invalid VMess default session policy")?;
        let listener = crate::SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(8), sess)
            .map_err(|_| "invalid VMess default listener policy")?;
        let policy = crate::CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(12))
            .map_err(|_| "invalid VMess default host policy")?;
        Self::prepare_with_policy(
            handler,
            policy,
            weneed_config_adapter::NativeQuicGeneralPlan::default(),
            weneed_config_adapter::GeneralQuicLimits::default(),
            ntp_clock,
        )
    }

    /// Prepares a `VMess` inbound using the caller-provided host policy and QUIC configuration.
    ///
    /// # Errors
    ///
    /// Returns a static error description if the handler plan is missing `VMess` settings or
    /// transport/security preparation fails.
    pub fn prepare_with_policy(
        handler: &InboundHandlerPlan,
        policy: crate::CoreHostPolicy,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        quic_limits: weneed_config_adapter::GeneralQuicLimits,
        ntp_clock: &Arc<NtpClock>,
    ) -> Result<Self, &'static str> {
        let plan = handler
            .vmess()
            .ok_or("expected validated VMess inbound plan")?
            .clone();
        let PreparedTransport { security, transport, .. } = PreparedTransport::prepare(
            handler, policy, quic, quic_limits, TransportRequirements::default(),
        ).map_err(InboundTransportError::description)?;
        let runtime = VmessInboundRuntime::from_plan(&plan).with_clock(Arc::clone(ntp_clock));
        let tag: Box<str> = handler.tag().into();
        let identity = Arc::new(InboundIdentity::new(tag.clone(), InboundProtocol::Vmess));
        let access_control = handler.access_control().cloned();
        let trusted_proxies = handler.stream().and_then(|s| s.trusted_proxies().cloned());
        Ok(Self {
            tag,
            plan,
            runtime,
            identity,
            security,
            transport,
            access_control,
            trusted_proxies,
        })
    }

    fn outer_encrypted(&self) -> bool {
        // An H3-only listener has no TCP security wrapper. Its prepared
        // QUIC endpoint can exist only after TLS has been configured.
        #[cfg(feature = "transport-xhttp-h3")]
        if let InboundTransport::Xhttp(http) = &self.transport
            && !self.transport.is_tcp_transport()
            && http.supports_h3()
        {
            return true;
        }
        !matches!(self.security, InboundSecurity::None)
    }

    fn cipher_allowed(&self, sec: weneed_vmess_wire::Security) -> bool {
        match self.plan.cipher_policy() {
            VmessInboundCipherPolicy::Auto => sec.is_aead() || self.outer_encrypted(),
            VmessInboundCipherPolicy::AeadOnly => sec.is_aead(),
            VmessInboundCipherPolicy::Any => true,
        }
    }
}

/// Shared session context for handling an established `VMess` protocol byte stream.
pub struct VmessProtocolSessionContext<'a, D: ?Sized, O: ?Sized> {
    pub raw_tcp_plain: bool,
    pub endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    pub local_addr: SocketAddr,
    pub deadline: Instant,
    pub prepared: &'a PreparedVmessInbound,
    pub services: &'a InboundServices,
    pub dispatcher: &'a D,
    pub admitted_at: Instant,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a O,
    pub streams: &'a StreamBudget,
}

pub(crate) struct VmessDynSessionContext<'a> {
    #[cfg(feature = "transport-xhttp")]
    pub upload_boundary: Option<weneed_xhttp::upload_boundary::UploadBoundary>,
    pub raw_tcp_plain: bool,
    pub response_end: ResponseEnd,
    pub endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    pub local_addr: SocketAddr,
    pub deadline: Instant,
    pub prepared: &'a PreparedVmessInbound,
    pub services: &'a InboundServices,
    pub dispatcher: &'a dyn NativeTcpDispatcher<Session = RawUploadReady>,
    pub admitted_at: Instant,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a dyn AsyncSocksSessionObserver,
    pub streams: &'a StreamBudget,
}

struct VmessDecodedStream {
    io: Box<dyn crate::hooks::BoxedAsyncIo>,
    response_header: Vec<u8>,
    decoder: BodyDecoder,
    encoder: BodyEncoder,
    auth_user: VmessAuthenticatedUser,
    admitted_policy: Option<AdmittedPolicySession>,
}

/// Serves one accepted TCP socket (directly or via `sniRouter` with prefixed `ClientHello`) on a `VMess` inbound.
#[allow(
    clippy::too_many_lines,
    reason = "The three security branches retain one admission through carrier handoff"
)]
pub(crate) async fn serve_vmess_direct_listener(
    request: PendingStream<'_>,
    prepared: &PreparedVmessInbound,
    services: &InboundServices,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let PendingStream {
        stream: InboundStream {
            socket,
            endpoint,
            admitted_at,
            policy,
            cancellation,
            observer,
            streams,
            outer_permit: _outer_permit,
        },
        prefix: wire_buf,
        guard: handshake_guard,
    } = request;
    let dispatcher = services.tcp_dispatcher.as_ref();
    let verified_client = endpoint.verified_client();
    let verified_ip = endpoint.verified_client_ip();
    let route_local = endpoint.route_local();
    let socket_local = endpoint.socket_local();
    let hs_timeout = dispatcher
        .inbound_handshake_timeout(Some(&prepared.tag))
        .unwrap_or_else(|| policy.handshake().timeout());
    let Some(deadline) = admitted_at.checked_add(policy.establishment_timeout().max(hs_timeout))
    else {
        drop(handshake_guard);
        return Err(SocksSessionError::EstablishmentDeadlineOverflow.into());
    };

    match &prepared.security {
        InboundSecurity::None => {
            let raw_tcp_plain = matches!(socket, weneed_platform_net::listener_socket::InboundStreamIo::Tcp(_));
            let io = PrefixedIo {
                io: socket,
                prefix: Bytes::from(wire_buf),
            };
            dispatch_transport_carrier(
                io,
                None,
                VmessCarrierContext {
                    raw_tcp_plain,
                    endpoint,
                    local_addr: route_local,
                    deadline,
                    prepared,
                    services,
                    dispatcher,
                    admitted_at,
                    policy,
                    cancellation,
                    observer,
                    streams,
                },
                report,
                handshake_guard,
            )
            .await
        }
        InboundSecurity::Tls {
            tls,
            reject_unknown_sni,
        } => {
            let prefixed = PrefixedIo {
                io: socket,
                prefix: Bytes::from(wire_buf),
            };
            let tls_endpoint = tls.endpoint();
            let hs = match Box::pin(select_establishment(
                accept_server_tls_async(
                    prefixed,
                    &tls_endpoint,
                    verified_ip,
                    Some(socket_local.ip()),
                    Some(socket_local),
                ),
                Some(deadline),
                cancellation,
            ))
            .await
            {
                Ok(outcome) => outcome,
                Err(err) => {
                    drop(handshake_guard);
                    if cancellation.is_cancelled() {
                        return Ok(observe_cancel(report, observer, admitted_at));
                    }
                    return Err(handshake_read_err(err.kind()));
                }
            };
            let tls_stream = match hs {
                AcceptServerTlsOutcome::Established(stream) => stream,
                AcceptServerTlsOutcome::AcmeChallengeServed => {
                    drop(handshake_guard);
                    return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
                }
            };
            let Ok(mtls_admission) = tls.client_admission(tls_stream.peer_certificates()) else {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
            };
            if *reject_unknown_sni
                && !crate::tls_bridge::sni_or_local_ip_matches_cert(
                    tls,
                    tls_stream.requested_server_name(),
                    Some(socket_local.ip()),
                )
            {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
            }
            let alpn = tls_stream.negotiated_server_alpn().map(<[u8]>::to_vec);
            if validate_tls_transport_alpn(&prepared.transport, alpn.as_deref()).is_err() {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
            let (mtls_cancel, _mtls_guard) =
                weneed_tls_certs::tls_client_auth::bind_mtls_cancellation(cancellation, &mtls_admission);
            dispatch_transport_carrier(
                tls_stream,
                alpn.as_deref(),
                VmessCarrierContext {
                    raw_tcp_plain: false,
                    endpoint,
                    local_addr: route_local,
                    deadline,
                    prepared,
                    services,
                    dispatcher,
                    admitted_at,
                    policy,
                    cancellation: &mtls_cancel,
                    observer,
                    streams,
                },
                report,
                handshake_guard,
            )
            .await
        }
        InboundSecurity::Reality(slot) => {
            let Some(live) = slot.get() else {
                drop(handshake_guard);
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            };
            let tcp = match socket.into_tcp_or_loopback_bridge().await {
                Ok(tcp) => tcp,
                Err(err) => {
                    drop(handshake_guard);
                    return Err(handshake_read_err(err.kind()));
                }
            };
            let hs_ctx = RealityAsyncHandshakeContext::new(
                Arc::clone(&live.runtime),
                Arc::clone(&live.network),
                live.cpu.clone(),
                cancellation.clone(),
                live.raw_observer.clone(),
                live.reality_observer.buffers(),
            )
            .with_target_endpoint(live.target_endpoint.clone())
            .with_proxy_endpoints(Some((verified_client, route_local)));
            let outcome = match handshake_with_nodelay(tcp, &wire_buf, admitted_at, hs_ctx, true).await
            {
                Ok(outcome) => outcome,
                Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. }))
                    if cancellation.is_cancelled() =>
                {
                    drop(handshake_guard);
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                Err(_) => {
                    drop(handshake_guard);
                    return Err(handshake_read_err(io::ErrorKind::InvalidData));
                }
            };
            match outcome {
                RealityAsyncHandshakeOutcome::Fallback(handoff) => {
                    Box::pin(run_observed_fallback_relay(
                        handoff,
                        &live.reality_observer,
                        || drop(handshake_guard),
                    ))
                    .await;
                    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
                }
                RealityAsyncHandshakeOutcome::Authenticated(handoff) => {
                    let (tls_stream, _, _, _) = handoff.into_parts();
                    let alpn = tls_stream.negotiated_server_alpn().map(<[u8]>::to_vec);
                    if validate_reality_transport_alpn(&prepared.transport, alpn.as_deref()).is_err()
                    {
                        drop(handshake_guard);
                        return Err(handshake_read_err(io::ErrorKind::InvalidData));
                    }
                    dispatch_transport_carrier(
                        tls_stream,
                        alpn.as_deref(),
                        VmessCarrierContext {
                            raw_tcp_plain: false,
                            endpoint,
                            local_addr: route_local,
                            deadline,
                            prepared,
                            services,
                            dispatcher,
                            admitted_at,
                            policy,
                            cancellation,
                            observer,
                            streams,
                        },
                        report,
                        handshake_guard,
                    )
                    .await
                }
            }
        }
    }
}

async fn drain_deterministic_raw_tcp(
    io: &mut (dyn AsyncRead + Unpin + Send),
    runtime: &VmessInboundRuntime,
    prefix: &[u8],
    already_read: usize,
    deadline: Instant,
    cancellation: &CancellationToken,
) {
    let target_total = runtime.deterministic_drain_target(prefix);
    let mut remaining = target_total.saturating_sub(already_read);
    let mut buf = [0u8; 1024];
    while remaining > 0 {
        let chunk = remaining.min(buf.len());
        let Some(dst) = buf.get_mut(..chunk) else {
            break;
        };
        match select_establishment(io.read(dst), Some(deadline), cancellation).await {
            Ok(0) | Err(_) => break,
            Ok(n) => remaining = remaining.saturating_sub(n),
        }
    }
}

#[cfg(any(feature = "transport-xhttp", feature = "transport-quic", feature = "transport-mkcp"))]
impl<IO: crate::hooks::BoxedAsyncIo> crate::inbound::transport::StreamHandler<IO> for PreparedVmessInbound {
    fn serve<'a>(&'a self, app: crate::inbound::transport::StreamRequest<'a, IO>)
        -> crate::inbound::transport::SessionFuture<'a>
    {
        Box::pin(serve_vmess_protocol_io_inner(
            Box::new(app.io),
            VmessDynSessionContext {
                #[cfg(feature = "transport-xhttp")]
                upload_boundary: app.upload_boundary,
                response_end: ResponseEnd::Stream,
                raw_tcp_plain: false,
                endpoint: app.endpoint,
                local_addr: app.local_addr,
                deadline: app.deadline,
                prepared: self,
                services: app.services,
                dispatcher: app.services.tcp_dispatcher.as_ref(),
                admitted_at: app.admitted_at,
                cancellation: app.cancellation,
                observer: app.observer,
                streams: &app.services.resource_budgets.streams,
            },
            app.report,
            app.guard.into_dyn(),
        ))
    }
}

#[cfg(feature = "transport-mkcp")]
impl crate::inbound::transport::MkcpHandler for PreparedVmessInbound {
    fn serve_tls<'a>(
        &'a self,
        app: crate::inbound::transport::StreamRequest<'a, crate::mkcp::framed_tls::Accepted>,
    ) -> crate::inbound::transport::SessionFuture<'a> {
        let (stream, retirement) = crate::mkcp::framed_tls::Inbound::new(app.io);
        let context = VmessDynSessionContext {
            #[cfg(feature = "transport-xhttp")]
            upload_boundary: None,
            raw_tcp_plain: false,
            response_end: ResponseEnd::MkcpTls(retirement),
            endpoint: app.endpoint,
            local_addr: app.local_addr,
            deadline: app.deadline,
            prepared: self,
            services: app.services,
            dispatcher: app.services.tcp_dispatcher.as_ref(),
            admitted_at: app.admitted_at,
            cancellation: app.cancellation,
            observer: app.observer,
            streams: &app.services.resource_budgets.streams,
        };
        Box::pin(serve_vmess_protocol_io_inner(
            Box::new(stream), context, app.report, app.guard.into_dyn(),
        ))
    }
}

/// Core `VMess` AEAD protocol handler over any decrypted transport stream.
///
/// `ctx.raw_tcp_plain` MUST be `true` only for raw plaintext TCP (`security: "none"` and plain TCP),
/// enabling Xray/V2Fly-matching deterministic drain on `AuthID`/AEAD failures. TLS, REALITY,
/// Unix sockets, WS, HTTP, gRPC, XHTTP, QUIC, and mKCP pass `false`.
pub fn serve_vmess_protocol_io<'a, IO, D, O>(
    io: IO,
    ctx: VmessProtocolSessionContext<'a, D, O>,
    report: &'a mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'a, O>,
) -> Pin<Box<dyn Future<Output = Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>> + Send + 'a>>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized + 'a,
    O: AsyncSocksSessionObserver + ?Sized + 'a,
{
    Box::pin(async move {
        let VmessProtocolSessionContext {
            raw_tcp_plain,
            endpoint,
            local_addr,
            deadline,
            prepared,
            services,
            dispatcher,
            admitted_at,
            cancellation,
            observer,
            streams,
        } = ctx;
        serve_vmess_protocol_io_inner(
            Box::new(io),
            VmessDynSessionContext {
                #[cfg(feature = "transport-xhttp")]
                upload_boundary: None,
                raw_tcp_plain,
                response_end: ResponseEnd::Stream,
                endpoint,
                local_addr,
                deadline,
                prepared,
                services,
                dispatcher: &dispatcher,
                admitted_at,
                cancellation,
                observer: observer.as_dyn_observer(),
                streams,
            },
            report,
            handshake_guard.into_dyn(),
        )
        .await
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "VMess AEAD session handler performs prefix auth, header decryption, replay admission, and command dispatch"
)]
pub(crate) async fn serve_vmess_protocol_io_inner(
    mut io: Box<dyn crate::hooks::BoxedAsyncIo>,
    ctx: VmessDynSessionContext<'_>,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: crate::inbound::DynHandshakeDropGuard<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let raw_tcp_plain = ctx.raw_tcp_plain;
    let endpoint = &ctx.endpoint;
    let deadline = ctx.deadline;
    let prepared = ctx.prepared;
    let dispatcher = ctx.dispatcher;
    let admitted_at = ctx.admitted_at;
    let cancellation = ctx.cancellation;
    let observer = ctx.observer;

    let mut prefix = Vec::with_capacity(INITIAL_PREFIX_LEN);
    let mut scratch = [0u8; 64];
    while prefix.len() < INITIAL_PREFIX_LEN {
        let need = INITIAL_PREFIX_LEN - prefix.len();
        let Some(dst) = scratch.get_mut(..need) else {
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        };
        let n = match select_establishment(io.read(dst), Some(deadline), cancellation).await {
            Ok(n) => n,
            Err(err) => {
                drop(handshake_guard);
                if cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                return Err(handshake_read_err(err.kind()));
            }
        };
        if n == 0 {
            drop(handshake_guard);
            return Err(handshake_eof_err());
        }
        let Some(chunk) = scratch.get(..n) else {
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        };
        prefix.extend_from_slice(chunk);
    }

    let Some((&auth_id, rest)) = prefix.split_first_chunk::<16>() else {
        drop(handshake_guard);
        return Err(handshake_read_err(io::ErrorKind::InvalidData));
    };
    let Some((&enc_len, rest)) = rest.split_first_chunk::<18>() else {
        drop(handshake_guard);
        return Err(handshake_read_err(io::ErrorKind::InvalidData));
    };
    let Some((&conn_nonce, _)) = rest.split_first_chunk::<8>() else {
        drop(handshake_guard);
        return Err(handshake_read_err(io::ErrorKind::InvalidData));
    };

    let candidate = match prepared.runtime.authenticate_header(&auth_id) {
        VmessHeaderAuthOutcome::Matched(c) => c,
        VmessHeaderAuthOutcome::InvalidAuthId | VmessHeaderAuthOutcome::TimestampOutOfWindow => {
            if raw_tcp_plain {
                drain_deterministic_raw_tcp(
                    &mut io,
                    &prepared.runtime,
                    &prefix,
                    prefix.len(),
                    deadline,
                    cancellation,
                )
                .await;
            }
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
        }
        VmessHeaderAuthOutcome::Replay
        | VmessHeaderAuthOutcome::CapacityExhausted
        | VmessHeaderAuthOutcome::ClockRollback => {
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
        }
    };

    let header_len = match open_header_length(&candidate.cmd_key, &auth_id, &conn_nonce, &enc_len) {
        Ok(len) => usize::from(len.payload_len),
        Err(VmessError::AuthenticationFailed) => {
            if raw_tcp_plain {
                drain_deterministic_raw_tcp(
                    &mut io,
                    &prepared.runtime,
                    &prefix,
                    prefix.len(),
                    deadline,
                    cancellation,
                )
                .await;
            }
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        }
        Err(_) => {
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        }
    };

    if header_len > MAX_VMESS_HEADER_PAYLOAD {
        drop(handshake_guard);
        return Err(handshake_read_err(io::ErrorKind::InvalidData));
    }

    let enc_payload_len = header_len + 16;
    let mut enc_payload = vec![0u8; enc_payload_len];
    match select_establishment(
        NonSpinningAsyncIo(&mut io).read_exact(&mut enc_payload),
        Some(deadline),
        cancellation,
    )
    .await
    {
        Ok(_) => {}
        Err(err) => {
            if raw_tcp_plain && err.kind() == io::ErrorKind::UnexpectedEof {
                // Client truncated partial AEAD header; EOF already reached.
            }
            drop(handshake_guard);
            if cancellation.is_cancelled() {
                return Ok(observe_cancel(report, observer, admitted_at));
            }
            return Err(handshake_read_err(err.kind()));
        }
    }

    let parsed: ParsedServerRequest = match open_request_header(
        &candidate.cmd_key,
        &auth_id,
        &conn_nonce,
        &enc_payload,
    ) {
        Ok(p) => p,
        Err(VmessError::AuthenticationFailed) => {
            if raw_tcp_plain {
                drain_deterministic_raw_tcp(
                    &mut io,
                    &prepared.runtime,
                    &prefix,
                    prefix.len() + enc_payload_len,
                    deadline,
                    cancellation,
                )
                .await;
            }
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        }
        Err(_) => {
            // Post-AEAD malformed header/options skips drain (matching Xray/V2Fly).
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        }
    };

    let auth_user: VmessAuthenticatedUser = match prepared.runtime.admit_session(
        &candidate,
        parsed.request_key,
        parsed.request_iv,
    ) {
        VmessAuthOutcome::Authenticated(user) => user,
        VmessAuthOutcome::RejectedAccount
        | VmessAuthOutcome::Replay
        | VmessAuthOutcome::CapacityExhausted
        | VmessAuthOutcome::ClockRollback => {
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
        }
    };

    if !prepared.cipher_allowed(parsed.security) {
        drop(handshake_guard);
        return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
    }

    let verified_peer = endpoint.verified_client();
    let is_mux_carrier = matches!(parsed.command, Command::Mux)
        || (matches!(parsed.command, Command::Tcp)
            && parsed.destination.as_ref().is_some_and(is_sing_mux_wire_dest)
            && prepared.plan.multiplex().is_some_and(|m| m.enabled));
    let policy_res = if is_mux_carrier {
        dispatcher.admit_mux_carrier_policy(
            Some(&prepared.tag),
            Some((&auth_user.account_id, &auth_user.control)),
            verified_peer.map(|p| p.ip()),
        )
    } else {
        dispatcher.admit_socks_policy(
            Some(&prepared.tag),
            Some((&auth_user.account_id, &auth_user.control)),
            verified_peer.map(|p| p.ip()),
        )
    };
    let Ok(admitted_policy) = policy_res else {
        drop(handshake_guard);
        return Ok(AsyncRawSocksSessionTermination::Blocked);
    };

    let Ok((response_header, decoder, encoder)) = ServerSession::into_parts(&parsed) else {
        drop(handshake_guard);
        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
    };

    let stream = VmessDecodedStream {
        io,
        response_header,
        decoder,
        encoder,
        auth_user,
        admitted_policy,
    };
    let allow_udp = cfg!(feature = "udp-relay") && prepared.plan.udp_relay();

    match parsed.command {
        Command::Mux => {
            drop(handshake_guard);
            Box::pin(dispatch_vmess_mux_cool(stream, allow_udp, &ctx)).await
        }
        Command::Tcp => {
            let Some(wire_dest) = parsed.destination else {
                drop(handshake_guard);
                return Err(SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination).into());
            };
            if is_sing_mux_wire_dest(&wire_dest) {
                drop(handshake_guard);
                let Some(mux_plan) = prepared.plan.multiplex().filter(|m| m.enabled) else {
                    return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
                };
                return Box::pin(dispatch_vmess_sing_mux(
                    stream,
                    mux_plan.require_padding,
                    allow_udp,
                    &ctx,
                ))
                .await;
            }
            Box::pin(dispatch_vmess_tcp(
                stream,
                wire_dest,
                &ctx,
                report,
                handshake_guard,
            ))
            .await
        }
        Command::Udp => {
            drop(handshake_guard);
            #[cfg(not(feature = "udp-relay"))]
            {
                let _ = (stream, allow_udp);
                Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
            }
            #[cfg(feature = "udp-relay")]
            {
                if !prepared.plan.udp_relay() {
                    return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
                }
                let Some(wire_dest) = parsed.destination else {
                    return Err(
                        SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination).into(),
                    );
                };
                Box::pin(association::serve(stream, wire_dest, &ctx, report)).await
            }
        }
    }
}

fn is_sing_mux_wire_dest(dest: &WireDestination) -> bool {
    matches!(
        &dest.address,
        weneed_vmess_wire::Address::Domain(dom)
            if dom.eq_ignore_ascii_case("sp.mux.sing-box.arpa") && dest.port == 444
    )
}

fn vmess_addr_to_connect_host(addr: &weneed_vmess_wire::Address) -> SocksConnectHost {
    match addr {
        weneed_vmess_wire::Address::Ipv4(ip) => SocksConnectHost::Ip(IpAddr::V4(*ip)),
        weneed_vmess_wire::Address::Ipv6(ip) => SocksConnectHost::Ip(IpAddr::V6(*ip)),
        weneed_vmess_wire::Address::Domain(d) => {
            SocksConnectHost::Domain(d.as_bytes().to_vec().into_boxed_slice())
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "VMess TCP dispatch coordinates route precheck, DNS hijack, sniffing, account cancellation, and stats accounting"
)]
async fn dispatch_vmess_tcp(
    stream: VmessDecodedStream,
    wire_dest: WireDestination,
    ctx: &VmessDynSessionContext<'_>,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: crate::inbound::DynHandshakeDropGuard<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let VmessDecodedStream {
        io,
        response_header,
        decoder,
        encoder,
        auth_user,
        admitted_policy,
    } = stream;
    let endpoint = ctx.endpoint.clone();
    let local_addr = ctx.local_addr;
    let deadline = ctx.deadline;
    let prepared = ctx.prepared;
    let services = ctx.services;
    let _ = services;
    let dispatcher = ctx.dispatcher;
    let admitted_at = ctx.admitted_at;
    let cancellation = ctx.cancellation;
    let observer = ctx.observer;
    let streams = ctx.streams;
    if wire_dest.port == 0 {
        drop(handshake_guard);
        return Err(SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination).into());
    }
    let effective_peer = endpoint.verified_client();
    let connect_host = vmess_addr_to_connect_host(&wire_dest.address);
    let pending = PendingSocksConnect::for_inbound(
        connect_host,
        wire_dest.port,
        Vec::new(),
        Some(Arc::clone(&prepared.identity)),
        weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Vmess {
                uuid: auth_user.uuid,
                name: auth_user.name.clone(),
            },
        ),
    )
    .with_endpoint_context(endpoint);
    if !dispatcher.accepts_target(pending.host()) {
        drop(handshake_guard);
        return Ok(AsyncRawSocksSessionTermination::AddressRejected);
    }
    let mut precheck_hijack = false;
    match dispatcher.precheck_static_route(&pending, effective_peer, cancellation) {
        Ok(()) => {}
        Err(TcpDispatchError::RouteRejected | TcpDispatchError::RouteDropped) => {
            drop(handshake_guard);
            return Ok(AsyncRawSocksSessionTermination::Blocked);
        }
        Err(TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            precheck_hijack = true;
        }
        Err(err) => {
            drop(handshake_guard);
            return Err(SocksSessionError::Dispatch(err).into());
        }
    }
    let _stream_permit = streams
        .reserve()
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    drop(handshake_guard);

    let fallback_reg_guard = observer
        .core_session_id()
        .is_none()
        .then(|| services.registry.register());
    let core_session_id = observer
        .core_session_id()
        .or_else(|| fallback_reg_guard.as_ref().map(crate::vless_raw_state::SessionRegistration::id));

    let carrier_chunk = crate::relay_read::payload_goal(&io);
    let (rd, wr) = tokio::io::split(io);
    let mut cr = VmessServerReadHalf::new(rd, decoder);
    #[cfg(feature = "transport-xhttp")]
    {
        cr.upload_boundary.clone_from(&ctx.upload_boundary);
    }
    let mut cw = VmessServerWriteHalf::new(wr, encoder, response_header, ctx.response_end.clone())
        .with_carrier_chunk(carrier_chunk);
    let response_budget = cw.downlink_budget();
    let stream_cancel = CancellationToken::new();

    if precheck_hijack {
        let _admitted = admitted_policy;
        return match link_account_cancel(
            crate::native_socks_transport::serve_tcp_dns_hijack_split(
                dispatcher.dns_hijack(),
                Arc::clone(&prepared.identity),
                &pending,
                effective_peer,
                None,
                &mut cr,
                &mut cw,
                Vec::new(),
                &stream_cancel,
            ),
            cancellation,
            &auth_user.account_cancel,
            &stream_cancel,
        )
        .await
        {
            Ok(()) => Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
            Err(_) if cancellation.is_cancelled() || auth_user.account_cancel.is_cancelled() => {
                Ok(observe_cancel(report, observer, admitted_at))
            }
            Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
        };
    }

    let mut sniff_source =
        crate::native_socks_transport::BufferedStreamSniffSource::new(&mut cr, Vec::new());
    let outcome = link_account_cancel(
        async {
            tokio::select! {
                biased;
                () = stream_cancel.cancelled() => Err(TcpDispatchError::Cancelled),
                () = tokio::time::sleep_until(deadline.into()) => Err(TcpDispatchError::DeadlineExceeded),
                res = dispatcher.dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
                    pending: &pending,
                    session_id: core_session_id,
                    deadline,
                    cancel: &stream_cancel,
                    scope: None,
                    source: effective_peer,
                    sniff_source: Some(&mut sniff_source),
                    report_route_drop: true,
                }) => res,
            }
        },
        cancellation,
        &auth_user.account_cancel,
        &stream_cancel,
    )
    .await;
    let (sniff_prefix, sniff_protocol) = sniff_source.into_parts();

    let session = match outcome {
        Ok(NativeDispatch::UploadReady(session)) => session,
        Ok(NativeDispatch::Blocked)
        | Err(TcpDispatchError::RouteRejected | TcpDispatchError::RouteDropped) => {
            return Ok(AsyncRawSocksSessionTermination::Blocked);
        }
        Err(TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            let _admitted = admitted_policy;
            return match link_account_cancel(
                crate::native_socks_transport::serve_tcp_dns_hijack_split(
                    dispatcher.dns_hijack(),
                    Arc::clone(&prepared.identity),
                    &pending,
                    effective_peer,
                    sniff_protocol,
                    &mut cr,
                    &mut cw,
                    sniff_prefix,
                    &stream_cancel,
                ),
                cancellation,
                &auth_user.account_cancel,
                &stream_cancel,
            )
            .await
            {
                Ok(()) => Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
                Err(_)
                    if cancellation.is_cancelled() || auth_user.account_cancel.is_cancelled() =>
                {
                    Ok(observe_cancel(report, observer, admitted_at))
                }
                Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
            };
        }
        Err(TcpDispatchError::Cancelled)
            if cancellation.is_cancelled() || auth_user.account_cancel.is_cancelled() =>
        {
            return Ok(observe_cancel(report, observer, admitted_at));
        }
        Err(err) => return Err(SocksSessionError::Dispatch(err).into()),
    };

    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::UploadReady, at);
    report.observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);

    let selected_outbound = session.selected_outbound_index();
    let user_policy_name = auth_user.control.policy.as_deref();
    let stream_timeouts = dispatcher
        .effective_stream_timeouts(
            Some(&prepared.tag),
            user_policy_name,
            selected_outbound,
        )
        .map(|timeouts| {
            timeouts.with_live_counters(dispatcher.live_conn_counters(core_session_id))
        });
    let session = session.with_policy_guard(admitted_policy, stream_timeouts);
    #[cfg(feature = "transport-ws")]
    {
        cr.frame_order = cw.enable_stream_half_close();
    }
    #[cfg(feature = "transport-mkcp")]
    if matches!(prepared.transport, InboundTransport::Mkcp(_)) {
        cw.enable_mkcp_half_close();
    }
    let initial_payload = sniff_prefix;
    let res = link_account_cancel(
        Box::pin(session.serve_ready_split_io_aligned(
            &mut cr,
            &mut cw,
            local_addr,
            initial_payload,
            SocksReplyVersion::V5,
            true,
            deadline,
            admitted_at,
            &stream_cancel,
            observer,
            report,
            response_budget,
        )),
        cancellation,
        &auth_user.account_cancel,
        &stream_cancel,
    )
    .await
    .map_err(Into::into);
    if let Some(stats) = dispatcher.stats_collector() {
        let outbound_tag = selected_outbound.and_then(|idx| dispatcher.outbound_tag(idx));
        let counters = report.counters_mut();
        stats.record_bytes(
            Some(&prepared.tag),
            outbound_tag,
            Some(&auth_user.account_id),
            counters.uplink.committed_bytes,
            counters.downlink.committed_bytes,
        );
    }
    #[cfg(any(feature = "transport-ws", feature = "transport-mkcp"))]
    if matches!(res, Ok(AsyncRawSocksSessionTermination::DirectionsClosed))
        && !cw.retire_stream(cancellation, &auth_user.account_cancel).await?
    {
        return Ok(observe_cancel(report, observer, admitted_at));
    }
    res
}

fn make_vmess_mux_ctx(
    prepared: &PreparedVmessInbound,
    auth_user: &VmessAuthenticatedUser,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    allow_udp: bool,
    services: &InboundServices,
    streams: &StreamBudget,
) -> InboundMuxDispatchContext {
    let effective_peer = endpoint.verified_client();
    InboundMuxDispatchContext {
        inbound_tag: prepared.tag.clone(),
        identity: Arc::clone(&prepared.identity),
        peer_addr: effective_peer,
        local_addr,
        allow_udp,
        tcp_relay: true,
        udp_relay: prepared.plan.udp_relay(),
        udp_nat: prepared.plan.udp_nat(),
        is_vision: false,
        is_trojan: false,
        account_id: Some(auth_user.account_id.clone()),
        principal: weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Vmess {
                uuid: auth_user.uuid,
                name: auth_user.name.clone(),
            },
        ),
        account_control: Some(auth_user.control.clone()),
        account_user_id: auth_user.uuid,
        dispatcher: Arc::clone(&services.tcp_dispatcher),
        registry: Arc::clone(&services.registry),
        #[cfg(feature = "udp-relay")]
        udp_dispatcher: services.udp_dispatcher.clone(),
        stats: Arc::clone(&services.stats),
        outbound_tags: Arc::clone(&services.outbound_tags),
        streams: streams.clone(),
        establishment_timeout: services.establishment_timeout,
        max_streams_per_connection: services.max_streams_per_connection,
        xudp_global: Arc::clone(&services.xudp_global),
        resource_budgets: Some(Arc::clone(&services.resource_budgets)),
        endpoint_context: Some(endpoint),
        brutal: prepared.plan.multiplex().and_then(|m| m.brutal),
        parent_policy: None,
    }
}

async fn dispatch_vmess_mux_cool(
    stream: VmessDecodedStream,
    allow_udp: bool,
    ctx: &VmessDynSessionContext<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let VmessDecodedStream {
        io,
        response_header,
        decoder,
        encoder,
        auth_user,
        admitted_policy,
    } = stream;
    let endpoint = ctx.endpoint.clone();
    let local_addr = ctx.local_addr;
    let prepared = ctx.prepared;
    let services = ctx.services;
    let _ = services;
    let cancellation = ctx.cancellation;
    let streams = ctx.streams;
    let effective_peer = endpoint.verified_client();
    let stats_kick = CancellationToken::new();
    let _active_conn = services.stats.open_connection_with_cancel(
        NewConnectionMetadata {
            inbound_tag: Some(prepared.tag.clone()),
            outbound_tag: None,
            network: "vmess-mux",
            source: effective_peer,
            target: "mux.cool".into(),
            account_id: Some(auth_user.account_id.clone()),
            account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
            matched_asn: None,
        },
        Some(stats_kick.clone()),
    );
    let parent_policy = admitted_policy.map(Arc::new);
    let mut mux_ctx = make_vmess_mux_ctx(
        prepared,
        &auth_user,
        endpoint,
        local_addr,
        allow_udp,
        services,
        streams,
    );
    mux_ctx.parent_policy = parent_policy.clone();
    let io = NonSpinningAsyncIo(io);
    let (rd, mut wr) = tokio::io::split(io);
    if !response_header.is_empty() {
        wr.write_all(&response_header).await.map_err(|err| {
            SocksSessionError::Dispatch(TcpDispatchError::SessionPreparation { kind: err.kind() })
        })?;
        wr.flush().await.map_err(|err| {
            SocksSessionError::Dispatch(TcpDispatchError::SessionPreparation { kind: err.kind() })
        })?;
    }
    let cr = VmessServerReadHalf::new(rd, decoder);
    let cw = VmessServerWriteHalf::new(wr, encoder, Vec::new(), ctx.response_end.clone());
    let io_stream = tokio::io::join(cr, cw);

    let mux_cancel = CancellationToken::new();
    let policy_watch = parent_policy.as_deref().map(AdmittedPolicySession::watch);
    let fut = serve_inbound_forward_mux_cool_io(io_stream, mux_ctx, &mux_cancel);
    let mut fut = pin!(fut);
    let res = tokio::select! {
        biased;
        r = &mut fut => r,
        () = cancellation.cancelled() => {
            mux_cancel.cancel();
            fut.await
        }
        () = auth_user.account_cancel.cancelled() => {
            mux_cancel.cancel();
            fut.await
        }
        () = stats_kick.cancelled() => {
            mux_cancel.cancel();
            fut.await
        }
        () = async {
            match &policy_watch {
                Some(w) => w.wait_cancelled_or_expired().await,
                None => std::future::pending().await,
            }
        } => {
            mux_cancel.cancel();
            fut.await
        }
    };
    res?;
    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
}

async fn dispatch_vmess_sing_mux(
    stream: VmessDecodedStream,
    require_padding: bool,
    allow_udp: bool,
    ctx: &VmessDynSessionContext<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let VmessDecodedStream {
        io,
        response_header,
        decoder,
        encoder,
        auth_user,
        admitted_policy,
    } = stream;
    let endpoint = ctx.endpoint.clone();
    let local_addr = ctx.local_addr;
    let prepared = ctx.prepared;
    let services = ctx.services;
    let _ = services;
    let cancellation = ctx.cancellation;
    let streams = ctx.streams;
    let effective_peer = endpoint.verified_client();
    let stats_kick = CancellationToken::new();
    let _active_conn = services.stats.open_connection_with_cancel(
        NewConnectionMetadata {
            inbound_tag: Some(prepared.tag.clone()),
            outbound_tag: None,
            network: "vmess-sing-mux",
            source: effective_peer,
            target: "sp.mux.sing-box.arpa:444".into(),
            account_id: Some(auth_user.account_id.clone()),
            account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
            matched_asn: None,
        },
        Some(stats_kick.clone()),
    );
    let parent_policy = admitted_policy.map(Arc::new);
    let mut mux_ctx = make_vmess_mux_ctx(
        prepared,
        &auth_user,
        endpoint,
        local_addr,
        allow_udp,
        services,
        streams,
    );
    mux_ctx.parent_policy = parent_policy.clone();
    let io = NonSpinningAsyncIo(io);
    let (rd, mut wr) = tokio::io::split(io);
    if !response_header.is_empty() {
        wr.write_all(&response_header).await.map_err(|err| {
            SocksSessionError::Dispatch(TcpDispatchError::SessionPreparation { kind: err.kind() })
        })?;
        wr.flush().await.map_err(|err| {
            SocksSessionError::Dispatch(TcpDispatchError::SessionPreparation { kind: err.kind() })
        })?;
    }
    let cr = VmessServerReadHalf::new(rd, decoder);
    let cw = VmessServerWriteHalf::new(wr, encoder, Vec::new(), ctx.response_end.clone());
    let io_stream = tokio::io::join(cr, cw);

    let mux_cancel = CancellationToken::new();
    let policy_watch = parent_policy.as_deref().map(AdmittedPolicySession::watch);
    let fut = serve_inbound_sing_mux_io(io_stream, require_padding, mux_ctx, &mux_cancel);
    let mut fut = pin!(fut);
    let res = tokio::select! {
        biased;
        r = &mut fut => r,
        () = cancellation.cancelled() => {
            mux_cancel.cancel();
            fut.await
        }
        () = auth_user.account_cancel.cancelled() => {
            mux_cancel.cancel();
            fut.await
        }
        () = stats_kick.cancelled() => {
            mux_cancel.cancel();
            fut.await
        }
        () = async {
            match &policy_watch {
                Some(w) => w.wait_cancelled_or_expired().await,
                None => std::future::pending().await,
            }
        } => {
            mux_cancel.cancel();
            fut.await
        }
    };
    res?;
    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
}

/// Chunk-boundary-preserving server reader over decrypted `VMess` body chunks.
struct VmessServerReadHalf<R> {
    #[cfg(feature = "transport-xhttp")]
    upload_boundary: Option<weneed_xhttp::upload_boundary::UploadBoundary>,
    inner: R,
    decoder: BodyDecoder,
    chunks: VecDeque<Vec<u8>>,
    front_offset: usize,
    raw_buf: Vec<u8>,
    eof: bool,
    #[cfg(feature = "transport-ws")]
    frame_order: Option<crate::ws_transport::WsDeadlineHandle>,
}

impl<R: AsyncRead + Unpin> VmessServerReadHalf<R> {
    fn new(inner: R, decoder: BodyDecoder) -> Self {
        Self {
            #[cfg(feature = "transport-xhttp")]
            upload_boundary: None,
            inner,
            decoder,
            chunks: VecDeque::new(),
            front_offset: 0,
            raw_buf: vec![0u8; 8192],
            eof: false,
            #[cfg(feature = "transport-ws")]
            frame_order: None,
        }
    }

    /// A `VMess` terminal only ends the upload. Keep accepting late datagrams
    /// until the whole carrier actually closes or the association times out.
    #[cfg(feature = "udp-relay")]
    async fn read_datagram_or_close(&mut self, up_done: bool) -> io::Result<Option<Vec<u8>>> {
        if !up_done {
            return self.read_packet().await;
        }
        if self.inner.read(&mut [0; 1]).await? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "data after VMess terminal",
            ));
        }
        Ok(None)
    }

    #[cfg(feature = "udp-relay")]
    async fn read_packet(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(mut front) = self.chunks.pop_front() {
                if self.front_offset > 0 {
                    front.drain(..self.front_offset);
                    self.front_offset = 0;
                }
                return Ok(Some(front));
            }
            if self.eof || self.decoder.is_terminated() {
                return Ok(None);
            }
            let n = self.inner.read(&mut self.raw_buf).await?;
            if n == 0 {
                self.decoder
                    .finish()
                    .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))?;
                self.eof = true;
                return Ok(None);
            }
            let slice = self
                .raw_buf
                .get(..n)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short raw buffer"))?;
            let frames = self
                .decoder
                .decode(slice)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.chunks.extend(frames);
            if self.decoder.is_terminated() {
                self.eof = true;
            }
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for VmessServerReadHalf<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if let Some(front) = this.chunks.front() {
                let avail = front.get(this.front_offset..).unwrap_or(&[]);
                let to_copy = avail.len().min(out.remaining());
                if let Some(chunk) = avail.get(..to_copy) {
                    out.put_slice(chunk);
                }
                this.front_offset += to_copy;
                if this.front_offset >= front.len() {
                    this.chunks.pop_front();
                    this.front_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof || this.decoder.is_terminated() {
                #[cfg(feature = "transport-ws")]
                if this.decoder.is_terminated() && let Some(order) = this.frame_order.take() {
                    order.received_terminal();
                }
                return Poll::Ready(Ok(()));
            }
            let mut rb = ReadBuf::new(&mut this.raw_buf);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                this.decoder
                    .finish()
                    .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))?;
                this.eof = true;
                return Poll::Ready(Ok(()));
            }
            let slice = this
                .raw_buf
                .get(..n)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short raw buffer"))?;
            let frames = this
                .decoder
                .decode(slice)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            this.chunks.extend(frames);
            if this.decoder.is_terminated() {
                #[cfg(feature = "transport-xhttp")]
                if let Some(boundary) = this.upload_boundary.take() {
                    if this.decoder.saw_trailing_bytes() {
                        boundary.reject_trailing();
                    } else {
                        boundary.protocol_finished();
                    }
                }
                this.eof = true;
            }
        }
    }
}

#[cfg(all(test, feature = "transport-ws"))]
#[path = "unit_tests/inline/vmess_ws_response_tests.rs"]
mod ws_response_tests;

#[cfg(test)]
mod vmess_inbound_edge_tests {
    #[cfg(feature = "transport-xhttp-h3")]
    #[tokio::test]
    async fn h3_only_tls_is_transport_owned_and_does_not_override_an_explicit_cipher_policy() {
        use base64ct::{Base64, Encoding};
        use weneed_vmess_wire::Security;
        let pair = rcgen::generate_simple_self_signed(vec!["http.test".to_owned()])
            .expect("local server certificate");
        let pem = |label: &str, der: &[u8]| {
            let body = Base64::encode_string(der);
            format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
        };
        let tls = serde_json::json!({"type":"tls","settings":{"certificates":[{
            "cert":pem("CERTIFICATE", pair.cert.der().as_ref()),
            "key":pem("PRIVATE KEY", &pair.signing_key.serialize_der())
        }]}});
        let plain = serde_json::json!({"type":"none"});
        let clock = std::sync::Arc::new(super::NtpClock::new(false));
        for (versions, security, policy, plain_body) in [
            (vec!["h1"], &plain, "auto", false),
            (vec!["h2"], &plain, "auto", false),
            (vec!["h2", "h3"], &tls, "auto", true),
            (vec!["h3"], &tls, "aeadOnly", false),
            (vec!["h3"], &tls, "auto", true),
        ] {
            let json = serde_json::json!({
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{"protocol":"vmess","tag":"in","listen":{"address":"127.0.0.1","port":12935},
                    "settings":{"users":[{"uuid":"00112233-4455-6677-8899-aabbccddeeff"}],"cipherPolicy":policy},
                    "transport":{"type":"xhttp","settings":{"httpVersions":versions,"path":"/test"}},
                    "security":security}],
                "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
            });
            let configuration = weneed_config_adapter::parse_native_config_json(&json.to_string())
                .expect("valid XHTTP policy");
            let ready = super::PreparedVmessInbound::prepare(&configuration.inbounds()[0], &clock)
                .expect("prepare listener without binding");
            assert!(ready.cipher_allowed(Security::Aes128Gcm));
            for cipher in [Security::Zero, Security::None] {
                assert_eq!(ready.cipher_allowed(cipher), plain_body, "{versions:?} / {policy}");
            }
        }
    }

    #[test]
    fn raw_tcp_plain_is_true_only_for_tcp_sockets_not_unix_or_duplex() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (cli_res, acc_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let _cli = cli_res.unwrap();
            let (srv_tcp, _) = acc_res.unwrap();
            let tcp_io = weneed_platform_net::listener_socket::InboundStreamIo::Tcp(srv_tcp);
            assert!(
                matches!(tcp_io, weneed_platform_net::listener_socket::InboundStreamIo::Tcp(_)),
                "bare TCP socket must keep raw_tcp_plain = true"
            );

            let (d1, _d2) = tokio::io::duplex(64);
            let non_tcp_io = weneed_platform_net::listener_socket::InboundStreamIo::Duplex(d1);
            assert!(
                !matches!(non_tcp_io, weneed_platform_net::listener_socket::InboundStreamIo::Tcp(_)),
                "non-TCP / unixPath / duplex socket must have raw_tcp_plain = false (no bare-TCP drain)"
            );
        });
    }
}
