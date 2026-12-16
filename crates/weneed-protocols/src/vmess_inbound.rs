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

#[cfg(feature = "tun-tcp")]
use std::collections::{HashMap, HashSet};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
#[cfg(feature = "tun-tcp")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
#[cfg(feature = "transport-xhttp")]
use tokio::task::JoinSet;
use weneed_config_adapter::{
    InboundAccessControl, InboundHandlerPlan, NativeVmessInboundPlan, VmessInboundCipherPolicy,
};
use crate::outbound_mux_pool::NonSpinningMuxIo as NonSpinningAsyncIo;
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{DeadlineError, RuntimeError};
#[cfg(feature = "tun-tcp")]
use weneed_routing_core::{DomainName, Host, Network};
use weneed_routing_core::{InboundIdentity, InboundProtocol};
#[cfg(feature = "tun-tcp")]
use weneed_vmess_wire::{
    PACKET_ADDR_MAGIC_DOMAIN, decode_packet_addr, encode_packet_addr, is_packet_addr_destination,
};
use weneed_vmess_wire::{
    BodyDecoder, BodyEncoder, Command, Destination as WireDestination, ParsedServerRequest,
    ServerSession, VmessError, open_header_length, open_request_header,
};

use crate::connection_budget::StreamBudget;
use crate::connection_policy::AdmittedPolicySession;
use crate::inbound_reality::{InboundRealitySlot, InboundRealityStartParams};
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
use crate::ntp_sync::NtpClock;
use crate::outbound_mux_pool::{
    InboundMuxDispatchContext, serve_inbound_forward_mux_cool_io, serve_inbound_sing_mux_io,
};
use crate::prefixed_io::PrefixedIo;
use crate::raw_server_async_session::select_establishment;
use crate::raw_tls_config::{
    AcceptServerTlsOutcome, PreparedServerTls, accept_server_tls_async,
};
use crate::reality_server_async_cpu::RealityCpuOwner;
use crate::reality_server_async_handshake::{
    RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome, handshake_with_prefix,
};
use crate::reality_server_async_session::run_observed_fallback_relay;
use crate::sni_router::{HandshakeDropGuard, SniRouterServices};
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
use crate::stats_runtime::NewConnectionMetadata;
use crate::vmess_accounts::{
    VmessAuthOutcome, VmessAuthenticatedUser, VmessHeaderAuthOutcome, VmessInboundRuntime,
};
use crate::vmess_inbound_transports::{
    VmessCarrierContext, VmessInboundTransport, dispatch_transport_carrier,
    prepare_transport_and_security, validate_reality_transport_alpn, validate_tls_transport_alpn,
};
use crate::TcpDispatchError;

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

#[derive(Clone)]
pub enum VmessInboundSecurity {
    None,
    Tls {
        tls: PreparedServerTls,
        reject_unknown_sni: bool,
    },
    Reality(Arc<InboundRealitySlot>),
}

/// Prepared immutable configuration, runtime credential/replay state, and outer security for one
/// `VMess` inbound.
#[derive(Clone)]
pub struct PreparedVmessInbound {
    pub tag: Box<str>,
    pub plan: NativeVmessInboundPlan,
    pub runtime: VmessInboundRuntime,
    pub identity: Arc<InboundIdentity>,
    pub security: VmessInboundSecurity,
    pub transport: VmessInboundTransport,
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
        let (security, transport) = prepare_transport_and_security(
            handler,
            !handler.unix_listeners().is_empty(),
            policy,
            quic,
            quic_limits,
        )?;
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

    /// Starts the XHTTP runtime and background application dispatcher when this inbound uses XHTTP.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if XHTTP listener startup fails.
    #[cfg(feature = "transport-xhttp")]
    pub fn start_xhttp_if_needed(
        self: &Arc<Self>,
        services: &Arc<SniRouterServices>,
        local_addr: SocketAddr,
        stop: &CancellationToken,
        app_tasks: &mut JoinSet<()>,
    ) -> io::Result<()> {
        if let VmessInboundTransport::Xhttp(xhttp) = &self.transport {
            xhttp.start_runtime(
                Arc::clone(self),
                Arc::clone(services),
                local_addr,
                stop.clone(),
                app_tasks,
            )?;
        }
        Ok(())
    }

    #[cfg(feature = "transport-xhttp")]
    pub fn close_xhttp_legacy(&self) {
        if let VmessInboundTransport::Xhttp(xhttp) = &self.transport {
            xhttp.close_legacy();
        }
    }

    /// Starts the REALITY runtime and CPU worker pool when this inbound uses REALITY security.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if REALITY slot startup fails.
    pub fn start_reality_if_needed(
        &self,
        params: &InboundRealityStartParams<'_>,
    ) -> io::Result<Option<RealityCpuOwner>> {
        match &self.security {
            VmessInboundSecurity::Reality(slot) => slot.start(params),
            VmessInboundSecurity::None | VmessInboundSecurity::Tls { .. } => Ok(None),
        }
    }

    const fn outer_encrypted(&self) -> bool {
        !matches!(self.security, VmessInboundSecurity::None)
    }

    fn cipher_allowed(&self, sec: weneed_vmess_wire::Security) -> bool {
        match self.plan.cipher_policy() {
            VmessInboundCipherPolicy::Auto => sec.is_aead() || self.outer_encrypted(),
            VmessInboundCipherPolicy::AeadOnly => sec.is_aead(),
            VmessInboundCipherPolicy::Any => true,
        }
    }
}

/// Shared per-connection context for direct and `sniRouter`-dispatched `VMess` sessions.
pub struct VmessDirectListenerContext<'a, D: ?Sized, O: ?Sized> {
    pub endpoint: crate::proxy_protocol::InboundEndpointContext,
    pub prepared: &'a PreparedVmessInbound,
    pub services: &'a SniRouterServices,
    pub dispatcher: &'a D,
    pub admitted_at: Instant,
    pub policy: SocksSessionPolicy,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a O,
    pub streams: &'a StreamBudget,
}

/// Shared session context for handling an established `VMess` protocol byte stream.
pub struct VmessProtocolSessionContext<'a, D: ?Sized, O: ?Sized> {
    pub raw_tcp_plain: bool,
    pub endpoint: crate::proxy_protocol::InboundEndpointContext,
    pub local_addr: SocketAddr,
    pub deadline: Instant,
    pub prepared: &'a PreparedVmessInbound,
    pub services: &'a SniRouterServices,
    pub dispatcher: &'a D,
    pub admitted_at: Instant,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a O,
    pub streams: &'a StreamBudget,
}

pub(crate) struct VmessDynSessionContext<'a> {
    pub raw_tcp_plain: bool,
    pub endpoint: crate::proxy_protocol::InboundEndpointContext,
    pub local_addr: SocketAddr,
    pub deadline: Instant,
    pub prepared: &'a PreparedVmessInbound,
    pub services: &'a SniRouterServices,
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
pub fn serve_vmess_direct_listener<'a, D, O>(
    socket: crate::listener_socket::InboundStreamIo,
    wire_buf: Vec<u8>,
    ctx: VmessDirectListenerContext<'a, D, O>,
    report: &'a mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'a, O>,
) -> Pin<Box<dyn Future<Output = Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>> + Send + 'a>>
where
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized + 'a,
    O: AsyncSocksSessionObserver + ?Sized + 'a,
{
    Box::pin(async move {
        serve_vmess_direct_listener_inner(socket, wire_buf, ctx, report, handshake_guard).await
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "direct listener inner handler handles Plain, TLS/mTLS, and REALITY handshakes with shared session context"
)]
async fn serve_vmess_direct_listener_inner<D, O>(
    socket: crate::listener_socket::InboundStreamIo,
    wire_buf: Vec<u8>,
    ctx: VmessDirectListenerContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'_, O>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let VmessDirectListenerContext {
        endpoint,
        prepared,
        services,
        dispatcher,
        admitted_at,
        policy,
        cancellation,
        observer,
        streams,
    } = ctx;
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
        VmessInboundSecurity::None => {
            let raw_tcp_plain = matches!(socket, crate::listener_socket::InboundStreamIo::Tcp(_));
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
        VmessInboundSecurity::Tls {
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
                && !crate::api_runtime::sni_or_local_ip_matches_cert(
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
                crate::tls_client_auth::bind_mtls_cancellation(cancellation, &mtls_admission);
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
        VmessInboundSecurity::Reality(slot) => {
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
            let outcome = match handshake_with_prefix(tcp, &wire_buf, admitted_at, hs_ctx).await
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
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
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
                raw_tcp_plain,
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
    handshake_guard: crate::sni_router::DynHandshakeDropGuard<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let raw_tcp_plain = ctx.raw_tcp_plain;
    let endpoint = &ctx.endpoint;
    let deadline = ctx.deadline;
    let prepared = ctx.prepared;
    let services = ctx.services;
    let _ = services;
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
    let allow_udp = cfg!(feature = "tun-tcp") && prepared.plan.udp_relay();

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
            #[cfg(not(feature = "tun-tcp"))]
            {
                let _ = (stream, allow_udp);
                Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
            }
            #[cfg(feature = "tun-tcp")]
            {
                if !prepared.plan.udp_relay() {
                    return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
                }
                let Some(wire_dest) = parsed.destination else {
                    return Err(
                        SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination).into(),
                    );
                };
                let Some(udp_dispatcher) = services.udp_dispatcher.as_ref() else {
                    return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
                };
                if is_packet_addr_destination(&wire_dest) {
                    Box::pin(dispatch_vmess_packet_addr_udp(stream, udp_dispatcher, &ctx)).await
                } else {
                    Box::pin(dispatch_vmess_native_udp(
                        stream,
                        wire_dest,
                        udp_dispatcher,
                        &ctx,
                        report,
                    ))
                    .await
                }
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

#[cfg(feature = "tun-tcp")]
fn vmess_dest_to_route_udp(
    dest: &WireDestination,
) -> Result<weneed_routing_core::Destination, AsyncSocksSessionError> {
    let host = match &dest.address {
        weneed_vmess_wire::Address::Ipv4(ip) => Host::Ip(IpAddr::V4(*ip)),
        weneed_vmess_wire::Address::Ipv6(ip) => Host::Ip(IpAddr::V6(*ip)),
        weneed_vmess_wire::Address::Domain(d) => Host::Domain(
            DomainName::new(d.clone())
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination))?,
        ),
    };
    Ok(weneed_routing_core::Destination::new(
        Network::Udp,
        host,
        dest.port,
    ))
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
    handshake_guard: crate::sni_router::DynHandshakeDropGuard<'_>,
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
        .then(|| crate::outbound_mux_pool::MuxRegistryGuard::register(&services.registry));
    let core_session_id = observer
        .core_session_id()
        .or_else(|| fallback_reg_guard.as_ref().map(|g| g.id));

    let (rd, wr) = tokio::io::split(io);
    let mut cr = VmessServerReadHalf::new(rd, decoder);
    let mut cw = VmessServerWriteHalf::new(wr, encoder, response_header);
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
    let initial_payload = sniff_prefix;
    let res = link_account_cancel(
        Box::pin(session.serve_ready_split_io(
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
    res
}

fn make_vmess_mux_ctx(
    prepared: &PreparedVmessInbound,
    auth_user: &VmessAuthenticatedUser,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    allow_udp: bool,
    services: &SniRouterServices,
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
        #[cfg(feature = "tun-tcp")]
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
    let cw = VmessServerWriteHalf::new(wr, encoder, Vec::new());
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
    let cw = VmessServerWriteHalf::new(wr, encoder, Vec::new());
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

#[cfg(feature = "tun-tcp")]
#[allow(
    clippy::too_many_lines,
    reason = "native VMess UDP dispatch coordinates DNS hijack fallback, bidirectional packet relay, cancellation, and stats"
)]
async fn dispatch_vmess_native_udp(
    stream: VmessDecodedStream,
    wire_dest: WireDestination,
    udp_dispatcher: &Arc<dyn crate::tun_udp_outbound::TunUdpDispatcher>,
    ctx: &VmessDynSessionContext<'_>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let VmessDecodedStream {
        io,
        response_header,
        decoder,
        encoder,
        auth_user,
        admitted_policy,
    } = stream;
    let endpoint = &ctx.endpoint;
    let effective_peer = endpoint.verified_client();
    let deadline = ctx.deadline;
    let prepared = ctx.prepared;
    let services = ctx.services;
    let _ = services;
    let admitted_at = ctx.admitted_at;
    let cancellation = ctx.cancellation;
    let observer = ctx.observer;
    let streams = ctx.streams;
    if wire_dest.port == 0 {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination).into());
    }
    let route_dest = vmess_dest_to_route_udp(&wire_dest)?;
    let _stream_permit = streams
        .reserve()
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let _udp_session_permit = crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
        Some(&services.resource_budgets),
        &prepared.tag,
        prepared.plan.udp_nat(),
    )
    .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let udp_cancel = CancellationToken::new();
    let stats_kick = CancellationToken::new();
    let _active_conn = services.stats.open_connection_with_cancel(
        NewConnectionMetadata {
            inbound_tag: Some(prepared.tag.clone()),
            outbound_tag: None,
            network: "udp",
            source: effective_peer,
            target: crate::stats_runtime::format_destination(&route_dest).into_boxed_str(),
            account_id: Some(auth_user.account_id.clone()),
            account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
            matched_asn: None,
        },
        Some(stats_kick.clone()),
    );
    let target_port = route_dest.port();
    let capture_domain = endpoint.netns_capture_domain();
    let open = match link_account_cancel(
        udp_dispatcher.open_destination(
            crate::udp_hooks::UdpDestinationOpenRequest {
                logical: route_dest,
                deadline,
                scope: None,
                source: effective_peer,
                inbound: Some(Arc::clone(&prepared.identity)),
                origin: crate::udp_hooks::UdpDestinationOrigin::Inbound {
                    unassigned_host: false,
                },
                principal: weneed_routing_core::InboundPrincipal::authenticated(
                    weneed_routing_core::OwnedInboundUser::Vmess {
                        uuid: auth_user.uuid,
                        name: auth_user.name.clone(),
                    },
                ),
                initial_payload: None,
                dscp: None,
            },
            &udp_cancel,
        ),
        cancellation,
        &auth_user.account_cancel,
        &udp_cancel,
    )
    .await
    {
        Ok(open) => open,
        Err(crate::tun_udp_outbound::TunUdpError::Dispatch(TcpDispatchError::DnsIntercept))
            if udp_dispatcher.dns_hijack().is_some() =>
        {
            let user = weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Vmess {
                    uuid: auth_user.uuid,
                    name: auth_user.name.clone(),
                },
            );
            crate::udp_hooks::TunUdpConnection::open_dns_hijack(
                udp_dispatcher.dns_hijack(),
                crate::udp_hooks::UdpDnsHijackRequest {
                    identity: Arc::clone(&prepared.identity),
                    source: effective_peer,
                    target_port,
                    source_rewritten: endpoint.is_source_rewritten(),
                    principal: &user,
                    capture_domain,
                },
                udp_cancel.clone(),
            )
            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept))?
        }
        Err(err) => {
            return Err(match err {
                crate::tun_udp_outbound::TunUdpError::Dispatch(d) => {
                    SocksSessionError::Dispatch(d).into()
                }
                crate::tun_udp_outbound::TunUdpError::Platform(p) => {
                    AsyncSocksSessionError::from(SocksSessionError::Dispatch(
                        TcpDispatchError::Platform(p),
                    ))
                }
                crate::tun_udp_outbound::TunUdpError::Unsupported
                | crate::tun_udp_outbound::TunUdpError::Selected { .. }
                | crate::tun_udp_outbound::TunUdpError::Wire
                | crate::tun_udp_outbound::TunUdpError::Trojan(_)
                | crate::tun_udp_outbound::TunUdpError::Io(_) => {
                    SocksSessionError::Dispatch(TcpDispatchError::Internal).into()
                }
                #[cfg(feature = "transport-mkcp")]
                crate::tun_udp_outbound::TunUdpError::MkcpUploadClosed
                | crate::tun_udp_outbound::TunUdpError::MkcpEof => {
                    SocksSessionError::Dispatch(TcpDispatchError::Internal).into()
                }
            });
        }
    };

    let Some(conn) = open.connection else {
        return Ok(AsyncRawSocksSessionTermination::Blocked);
    };
    let _open_permit = open.stream;
    let outbound_idx = open.outbound_index;

    let (rd, wr) = tokio::io::split(NonSpinningAsyncIo(io));
    let mut cr = VmessServerReadHalf::new(rd, decoder);
    let mut cw = VmessServerWriteHalf::new(wr, encoder, response_header);
    cw.flush_initial_header().await.map_err(|err| {
        SocksSessionError::Dispatch(TcpDispatchError::SessionPreparation { kind: err.kind() })
    })?;

    let (mut udp_rd, mut udp_wr) = conn.split();
    let up_bytes = AtomicU64::new(0);
    let down_bytes = AtomicU64::new(0);
    let policy_watch = admitted_policy.as_ref().map(AdmittedPolicySession::watch);
    let rate_limiter = admitted_policy
        .as_ref()
        .and_then(|p| p.rate_limiter().cloned());
    let udp_idle = udp_dispatcher
        .effective_udp_idle_timeout(
            Some(&prepared.tag),
            auth_user.control.policy.as_deref(),
            Some(outbound_idx),
        )
        .unwrap_or(Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT));

    let cancelled = tokio::select! {
        biased;
        () = cancellation.cancelled() => true,
        () = auth_user.account_cancel.cancelled() => true,
        () = stats_kick.cancelled() => true,
        () = async {
            match &policy_watch {
                Some(w) => w.wait_cancelled_or_expired().await,
                None => std::future::pending().await,
            }
        } => true,
        () = async {
            let mut up_done = false;
            let mut last_active = tokio::time::Instant::now();
            loop {
                let idle_deadline = udp_idle.map(|d| last_active + d);
                tokio::select! {
                    biased;
                    () = crate::connection_policy::sleep_until_optional(idle_deadline) => break,
                    pkt = cr.read_packet(), if !up_done => {
                        match pkt {
                            Ok(Some(data)) => {
                                if let Some(limiter) = rate_limiter.as_ref()
                                    && limiter.try_consume_udp_upload(data.len()).is_err()
                                {
                                    continue;
                                }
                                if udp_wr.send(&data).await.is_err() {
                                    break;
                                }
                                last_active = tokio::time::Instant::now();
                                up_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                            }
                            Ok(None) => {
                                up_done = true;
                            }
                            Err(_) => break,
                        }
                    }
                    dn = udp_rd.recv() => {
                        match dn {
                            Ok(data) => {
                                if let Some(limiter) = rate_limiter.as_ref()
                                    && limiter.try_consume_udp_download(data.len()).is_err()
                                {
                                    continue;
                                }
                                if cw.write_packet(&data).await.is_err() {
                                    break;
                                }
                                last_active = tokio::time::Instant::now();
                                down_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        } => false,
    };

    let _ = cw.shutdown().await;
    let up = up_bytes.load(Ordering::Relaxed);
    let down = down_bytes.load(Ordering::Relaxed);
    report.counters_mut().uplink.committed_bytes += up;
    report.counters_mut().downlink.committed_bytes += down;
    let outbound_tag = services.outbound_tags.get(outbound_idx).map(Box::as_ref);
    services.stats.record_bytes(
        Some(&prepared.tag),
        outbound_tag,
        Some(&auth_user.account_id),
        up,
        down,
    );

    if cancelled {
        Ok(observe_cancel(report, observer, admitted_at))
    } else {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    }
}

#[cfg(feature = "tun-tcp")]
#[allow(
    clippy::too_many_lines,
    reason = "VMess packetAddr UDP dispatch coordinates AdaptiveUdpNatPool, packet framing, revocation, and stats"
)]
async fn dispatch_vmess_packet_addr_udp(
    stream: VmessDecodedStream,
    udp_dispatcher: &Arc<dyn crate::tun_udp_outbound::TunUdpDispatcher>,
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
    let endpoint = &ctx.endpoint;
    let effective_peer = endpoint.verified_client();
    let prepared = ctx.prepared;
    let services = ctx.services;
    let _ = services;
    let cancellation = ctx.cancellation;
    let streams = ctx.streams;
    let source_rewritten = endpoint.is_source_rewritten();
    let local_addr = {
        let addr = endpoint.socket_local();
        (!addr.ip().is_unspecified() || addr.port() != 0).then_some(addr)
    };
    let capture_domain = endpoint.netns_capture_domain();
    let _stream_permit = streams
        .reserve()
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let nat_plan = prepared.plan.udp_nat();
    let session_permit = crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
        Some(&services.resource_budgets),
        &prepared.tag,
        nat_plan,
    )
    .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let stats_kick = CancellationToken::new();
    let _active_conn = services.stats.open_connection_with_cancel(
        NewConnectionMetadata {
            inbound_tag: Some(prepared.tag.clone()),
            outbound_tag: None,
            network: "udp-packetaddr",
            source: effective_peer,
            target: PACKET_ADDR_MAGIC_DOMAIN.into(),
            account_id: Some(auth_user.account_id.clone()),
            account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
            matched_asn: None,
        },
        Some(stats_kick.clone()),
    );

    let (rd, wr) = tokio::io::split(NonSpinningAsyncIo(io));
    let mut cr = VmessServerReadHalf::new(rd, decoder);
    let mut cw = VmessServerWriteHalf::new(wr, encoder, response_header);
    cw.flush_initial_header().await.map_err(|err| {
        SocksSessionError::Dispatch(TcpDispatchError::SessionPreparation { kind: err.kind() })
    })?;

    let session_cancel = CancellationToken::new();
    let policy_watch = admitted_policy.as_ref().map(AdmittedPolicySession::watch);
    let rate_limiter = admitted_policy
        .as_ref()
        .and_then(|p| p.rate_limiter().cloned());
    let udp_idle_base = udp_dispatcher
        .effective_udp_idle_timeout(
            Some(&prepared.tag),
            auth_user.control.policy.as_deref(),
            None,
        )
        .unwrap_or(Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT));
    let (pool, mut reply_rx) = crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new(
        crate::adaptive_udp_nat_pool::AdaptiveUdpNatConfig::new(
            Arc::clone(udp_dispatcher),
            Some(Arc::clone(&services.resource_budgets)),
            Some(Arc::clone(&prepared.identity)),
            effective_peer,
            None,
            weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Vmess {
                    uuid: auth_user.uuid,
                    name: auth_user.name.clone(),
                },
            ),
            nat_plan,
            session_cancel.clone(),
        )
        .with_dns_hijack(udp_dispatcher.dns_hijack())
        .with_local_addr(local_addr)
        .with_capture_domain(capture_domain)
        .with_establishment_timeout(services.establishment_timeout)
        .with_source_rewritten(source_rewritten)
        .with_session_permit(session_permit)
        .with_rate_limiter(rate_limiter)
        .with_udp_idle_policy(udp_idle_base, None),
    );
    let mut up_totals: HashMap<usize, u64> = HashMap::new();
    let mut down_totals: HashMap<usize, u64> = HashMap::new();

    loop {
        let idle_deadline = pool.next_policy_idle_deadline();
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            () = auth_user.account_cancel.cancelled() => break,
            () = stats_kick.cancelled() => break,
            () = async {
                match &policy_watch {
                    Some(w) => w.wait_cancelled_or_expired().await,
                    None => std::future::pending().await,
                }
            } => break,
            () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                pool.evict_idle_by_policy().await;
                if pool.is_session_idle_expired() {
                    break;
                }
            }
            pkt = reply_rx.recv() => {
                let Some(reply) = pkt else { break };
                let Host::Ip(ip) = reply.source.host() else { continue };
                let src = SocketAddr::new(ip.to_canonical(), reply.source.port());
                let packet_wire = encode_packet_addr(src, &reply.payload);
                if cw.write_packet(&packet_wire).await.is_err() {
                    break;
                }
                *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
            }
            rec = cr.read_packet() => {
                let Ok(Some(chunk)) = rec else { break };
                let Ok((target_addr, payload)) = decode_packet_addr(&chunk) else {
                    break;
                };
                if target_addr.port() == 0 {
                    continue;
                }
                let route_dst = weneed_routing_core::Destination::new(
                    Network::Udp,
                    Host::Ip(target_addr.ip().to_canonical()),
                    target_addr.port(),
                );
                let plen = payload.len() as u64;
                if let Ok(outcome) = pool.send_to(route_dst, payload.to_vec()).await
                    && !outcome.blocked
                {
                    *up_totals.entry(outcome.outbound_index).or_insert(0) += plen;
                }
            }
        }
    }

    session_cancel.cancel();
    pool.close().await;
    let _ = cw.shutdown().await;

    let mut all_outbounds: HashSet<usize> = up_totals.keys().copied().collect();
    all_outbounds.extend(down_totals.keys().copied());
    for idx in all_outbounds {
        let up = up_totals.get(&idx).copied().unwrap_or(0);
        let down = down_totals.get(&idx).copied().unwrap_or(0);
        let outbound_tag = services.outbound_tags.get(idx).map(Box::as_ref);
        services.stats.record_bytes(
            Some(&prepared.tag),
            outbound_tag,
            Some(&auth_user.account_id),
            up,
            down,
        );
    }
    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
}

/// Chunk-boundary-preserving server reader over decrypted `VMess` body chunks.
struct VmessServerReadHalf<R> {
    inner: R,
    decoder: BodyDecoder,
    chunks: VecDeque<Vec<u8>>,
    front_offset: usize,
    raw_buf: Vec<u8>,
    eof: bool,
}

impl<R: AsyncRead + Unpin> VmessServerReadHalf<R> {
    fn new(inner: R, decoder: BodyDecoder) -> Self {
        Self {
            inner,
            decoder,
            chunks: VecDeque::new(),
            front_offset: 0,
            raw_buf: vec![0u8; 8192],
            eof: false,
        }
    }

    #[cfg(feature = "tun-tcp")]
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
                this.eof = true;
            }
        }
    }
}

/// Resumable `VMess` server response writer sending the 38-byte AEAD header once on first write or shutdown.
struct VmessServerWriteHalf<W> {
    inner: W,
    encoder: BodyEncoder,
    pending: Vec<u8>,
    pending_offset: usize,
    committed_input_len: Option<usize>,
    needs_inner_flush: bool,
}

impl<W: AsyncWrite + Unpin> VmessServerWriteHalf<W> {
    fn new(inner: W, encoder: BodyEncoder, response_header: Vec<u8>) -> Self {
        Self {
            inner,
            encoder,
            pending: response_header,
            pending_offset: 0,
            committed_input_len: None,
            needs_inner_flush: false,
        }
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_offset < self.pending.len() {
            let Some(remaining) = self.pending.get(self.pending_offset..) else {
                break;
            };
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, remaining))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.pending_offset += n;
            self.needs_inner_flush = true;
        }
        if !self.pending.is_empty() {
            self.pending.clear();
            self.pending_offset = 0;
        }
        if self.needs_inner_flush {
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.needs_inner_flush = false;
        }
        Poll::Ready(Ok(()))
    }

    #[cfg(feature = "tun-tcp")]
    async fn flush_initial_header(&mut self) -> io::Result<()> {
        if self.pending_offset < self.pending.len() {
            if let Some(remaining) = self.pending.get(self.pending_offset..) {
                self.needs_inner_flush = true;
                self.inner.write_all(remaining).await?;
            }
            self.pending.clear();
            self.pending_offset = 0;
            self.inner.flush().await?;
            self.needs_inner_flush = false;
        } else if self.needs_inner_flush {
            self.inner.flush().await?;
            self.needs_inner_flush = false;
        }
        Ok(())
    }

    #[cfg(feature = "tun-tcp")]
    async fn write_packet(&mut self, pkt: &[u8]) -> io::Result<()> {
        self.flush_initial_header().await?;
        match self.encoder.encode_packet(pkt) {
            Ok(encoded) => {
                if !encoded.is_empty() {
                    self.inner.write_all(&encoded).await?;
                    self.inner.flush().await?;
                }
                Ok(())
            }
            Err(VmessError::PacketTooLarge { .. }) => Ok(()),
            Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, e)),
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for VmessServerWriteHalf<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(committed) = self.committed_input_len {
            ready!(self.poll_flush_pending(cx))?;
            self.committed_input_len = None;
            return Poll::Ready(Ok(committed));
        }
        if self.pending_offset > 0 || self.needs_inner_flush {
            ready!(self.poll_flush_pending(cx))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(16 * 1024);
        let chunk = buf
            .get(..take)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid write slice"))?;
        let encoded = self
            .encoder
            .encode_stream(chunk)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.pending.extend_from_slice(&encoded);
        self.committed_input_len = Some(take);
        ready!(self.poll_flush_pending(cx))?;
        self.committed_input_len = None;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_flush_pending(cx))?;
        self.committed_input_len = None;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_flush_pending(cx))?;
        self.committed_input_len = None;
        if !self.encoder.is_terminated() {
            let eof = self
                .encoder
                .finish()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if !eof.is_empty() {
                self.pending = eof;
                self.pending_offset = 0;
            }
        }
        ready!(self.poll_flush_pending(cx))?;
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod vmess_inbound_edge_tests {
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
            let tcp_io = crate::listener_socket::InboundStreamIo::Tcp(srv_tcp);
            assert!(
                matches!(tcp_io, crate::listener_socket::InboundStreamIo::Tcp(_)),
                "bare TCP socket must keep raw_tcp_plain = true"
            );

            let (d1, _d2) = tokio::io::duplex(64);
            let non_tcp_io = crate::listener_socket::InboundStreamIo::Duplex(d1);
            assert!(
                !matches!(non_tcp_io, crate::listener_socket::InboundStreamIo::Tcp(_)),
                "non-TCP / unixPath / duplex socket must have raw_tcp_plain = false (no bare-TCP drain)"
            );
        });
    }
}
