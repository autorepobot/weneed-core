// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io;
#[cfg(feature = "transport-xhttp")]
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(feature = "transport-xhttp")]
use tokio::task::JoinSet;
use weneed_config_adapter::{
    AnyTlsFallbackPlan, InboundAccessControl, InboundHandlerPlan, NativeInboundMultiplexPlan,
    StreamNetwork, VlessFlow,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{DeadlineError, RuntimeError};
use weneed_routing_core::{InboundIdentity, InboundProtocol};

use crate::connection_budget::StreamBudget;
use crate::listener_socket::InboundStreamIo;
use crate::native_socks_transport::NativeSocksDispatcher;
use crate::ntp_sync::NtpClock;
use crate::prefixed_io::PrefixedIo;
use crate::proxy_protocol::InboundEndpointContext;
use crate::raw_server_async_session::select_establishment;
use crate::raw_tls_config::{AcceptServerTlsOutcome, accept_server_tls_async_with_vision};
use crate::reality_server_async_cpu::RealityCpuOwner;
use crate::reality_server_async_handshake::{
    RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome, handshake_with_prefix,
};
use crate::reality_server_async_session::relay_fallback;
use crate::sni_router::{HandshakeDropGuard, SniRouterServices};
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionObserver};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady,
};
use crate::socks_session::{SocksSessionError, SocksSessionPolicy};
use crate::vless_reverse::PortalRegistry;
use crate::vmess_inbound::{VmessInboundSecurity, handshake_read_err, observe_cancel};
use crate::vmess_inbound_transports::{
    VmessInboundTransport, prepare_transport_and_security_with_options,
    validate_reality_transport_alpn, validate_tls_transport_alpn,
};
use crate::{TcpDispatchError, VlessInboundRuntime};

#[cfg(feature = "transport-grpc")]
use super::carriers::serve_vless_grpc_h2;
#[cfg(feature = "transport-legacy-http")]
use super::carriers::serve_vless_legacy_h2;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
use super::carriers::VlessH2CarrierContext;
use super::protocol_tcp::{VlessCarrierMeta, VlessSessionContext, serve_vless_protocol_io};

pub(super) const MAX_VLESS_HEADER_BOUND: usize = 4 * 1024;
pub(super) const HEADER_READ_CHUNK_BYTES: usize = 1024;

#[derive(Clone)]
pub struct PreparedVlessInbound {
    pub state: Arc<super::VlessInboundState>,
    pub tag: Box<str>,
    pub identity: Arc<InboundIdentity>,
    pub runtime: Arc<VlessInboundRuntime>,
    pub udp_relay: bool,
    pub udp_nat: weneed_config_adapter::NativeTunUdpNatPlan,
    pub multiplex: Option<NativeInboundMultiplexPlan>,
    pub fallbacks: Box<[AnyTlsFallbackPlan]>,
    pub access_control: Option<Arc<InboundAccessControl>>,
    pub trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    pub is_pure_tcp: bool,
    pub security: VmessInboundSecurity,
    pub transport: VmessInboundTransport,
}

impl PreparedVlessInbound {
    /// Prepares one validated VLESS inbound handler and its outer security/transport stack.
    ///
    /// # Errors
    /// Returns a typed TLS or transport configuration failure for this inbound.
    pub fn prepare(
        handler: &InboundHandlerPlan,
        policy: crate::CoreHostPolicy,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        quic_limits: weneed_config_adapter::GeneralQuicLimits,
        ntp_clock: &Arc<NtpClock>,
        portal_registry: &Arc<PortalRegistry>,
    ) -> Result<Self, crate::vmess_inbound_transports::InboundTransportError> {
        let vless_plan = handler.vless().ok_or("expected validated VLESS inbound plan")?;
        let runtime = VlessInboundRuntime::from_plan(vless_plan)
            .map_err(|_| "VLESS inbound runtime configuration failed")?
            .with_clock(Arc::clone(ntp_clock));
        let kick_reg = Arc::clone(portal_registry);
        runtime.set_reverse_revocation_hook(Arc::new(move |uid| {
            kick_reg.kick_user(&uid);
        }));
        let has_vision = vless_plan.default_flow() == Some(VlessFlow::Vision)
            || vless_plan
                .users()
                .iter()
                .any(|u| u.flow() == VlessFlow::Vision);
        let has_alpn_fallback = vless_plan.fallbacks().iter().any(|fb| !fb.alpn.is_empty());
        let (security, transport) = prepare_transport_and_security_with_options(
            handler,
            !handler.unix_listeners().is_empty(),
            policy,
            quic,
            quic_limits,
            has_vision,
            has_alpn_fallback,
        )?;
        let tag: Box<str> = handler.tag().into();
        let identity = Arc::new(InboundIdentity::new(tag.clone(), InboundProtocol::Vless));
        let access_control = handler.access_control().cloned();
        let trusted_proxies = handler.stream().and_then(|s| s.trusted_proxies().cloned());
        let is_pure_tcp = handler
            .stream()
            .is_none_or(|s| s.network() == StreamNetwork::Tcp && s.tcp_header().is_none());
        Ok(Self {
            state: Arc::new(super::VlessInboundState::new(policy, &transport)),
            tag,
            identity,
            runtime: Arc::new(runtime),
            udp_relay: vless_plan.udp_relay(),
            udp_nat: vless_plan.udp_nat(),
            multiplex: vless_plan.multiplex().copied(),
            fallbacks: vless_plan.fallbacks().into(),
            access_control,
            trusted_proxies,
            is_pure_tcp,
            security,
            transport,
        })
    }

    /// Starts the Reality pure-CPU worker pool when this inbound uses Reality security.
    ///
    /// # Errors
    /// Returns an I/O error if Reality CPU worker threads fail to spawn or start.
    pub fn start_reality_if_needed(
        &self,
        params: &crate::inbound_reality::InboundRealityStartParams<'_>,
    ) -> io::Result<Option<RealityCpuOwner>> {
        match &self.security {
            VmessInboundSecurity::Reality(slot) => {
                let cpu = slot.start(params)?;
                if let Some(live) = slot.get() {
                    self.state.raw.install_reality(live.reality_observer.clone());
                }
                Ok(cpu)
            }
            VmessInboundSecurity::None | VmessInboundSecurity::Tls { .. } => Ok(None),
        }
    }

    /// Starts the background XHTTP application queue pump when this inbound uses XHTTP transport.
    ///
    /// # Errors
    /// Returns an I/O error if the XHTTP runtime fails to initialize.
    #[cfg(feature = "transport-xhttp")]
    pub fn start_xhttp_if_needed(
        self: &Arc<Self>,
        services: &Arc<SniRouterServices>,
        local_addr: SocketAddr,
        stop: &CancellationToken,
        app_tasks: &mut JoinSet<()>,
    ) -> io::Result<()> {
        if let VmessInboundTransport::Xhttp(xhttp) = &self.transport {
            xhttp.start_vless_runtime(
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
}

/// Serves one accepted TCP socket (direct listener, Unix socket, or `sniRouter` handoff) on VLESS.
/// Shared inbound configuration, services, policy, cancellation, and budgets for direct VLESS listeners.
pub struct VlessListenerContext<'a, D: ?Sized, O: ?Sized> {
    pub prepared: &'a PreparedVlessInbound,
    pub services: &'a SniRouterServices,
    pub dispatcher: &'a D,
    pub admitted_at: Instant,
    pub policy: SocksSessionPolicy,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a O,
    pub streams: &'a StreamBudget,
}

impl<D: ?Sized, O: ?Sized> Clone for VlessListenerContext<'_, D, O> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<D: ?Sized, O: ?Sized> Copy for VlessListenerContext<'_, D, O> {}

pub fn serve_vless_direct_listener<'a, D, O>(
    socket: InboundStreamIo,
    wire_buf: Vec<u8>,
    endpoint: InboundEndpointContext,
    ctx: VlessListenerContext<'a, D, O>,
    report: &'a mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'a, O>,
) -> Pin<
    Box<dyn Future<Output = Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>> + Send + 'a>,
>
where
    D: NativeSocksDispatcher<Session = RawUploadReady> + ?Sized + 'a,
    O: AsyncSocksSessionObserver + ?Sized + 'a,
{
    Box::pin(async move {
        serve_vless_direct_listener_inner(socket, wire_buf, endpoint, ctx, report, handshake_guard)
            .await
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "Handles None, TLS, and REALITY outer security handshakes uniformly for one accepted connection"
)]
pub(super) async fn serve_vless_direct_listener_inner<D, O>(
    socket: InboundStreamIo,
    wire_buf: Vec<u8>,
    endpoint: InboundEndpointContext,
    ctx: VlessListenerContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'_, O>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    D: NativeSocksDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let VlessListenerContext {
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
    // The handshake can have a shorter bound. It never extends the shared
    // acceptance-to-dispatch budget used by TLS, DNS and the outbound dial.
    let Some(deadline) = admitted_at.checked_add(policy.establishment_timeout())
    else {
        drop(handshake_guard);
        return Err(SocksSessionError::EstablishmentDeadlineOverflow.into());
    };
    let session_ctx = VlessSessionContext {
        local_addr: route_local,
        deadline,
        prepared,
        services,
        dispatcher,
        admitted_at,
        cancellation,
        observer,
        streams,
    };

    match &prepared.security {
        VmessInboundSecurity::None => {
            let io = PrefixedIo {
                io: socket,
                prefix: Bytes::from(wire_buf),
            };
            dispatch_vless_carrier(
                io,
                None,
                VlessCarrierMeta {
                    outer_is_tls13_or_reality: false,
                    reality_direct: None,
                    conn_sni: String::new(),
                    conn_alpn: String::new(),
                    endpoint,
                },
                session_ctx,
                policy,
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
            let has_vision_users = prepared.runtime.has_vision_users();
            let hs = match Box::pin(select_establishment(
                accept_server_tls_async_with_vision(
                    prefixed,
                    &tls_endpoint,
                    verified_ip,
                    Some(socket_local.ip()),
                    Some(socket_local),
                    has_vision_users,
                ),
                Some(admitted_at + hs_timeout.min(policy.establishment_timeout())),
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
                    prepared.state.raw.handshake_failure(err.to_string());
                    prepared.state.raw.tls_handshake_failure();
                    return Err(handshake_read_err(err.kind()));
                }
            };
            let mut tls_stream = match hs {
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
            if let Err(reason) = validate_tls_transport_alpn(&prepared.transport, alpn.as_deref()) {
                #[cfg(feature = "transport-grpc")]
                let reason = if matches!(prepared.transport, VmessInboundTransport::Grpc { .. }) {
                    "gRPC requires TLS1.3 and h2 ALPN"
                } else {
                    reason
                };
                prepared.state.raw.tls_handshake_failure();
                prepared.state.raw.handshake_failure(reason.into());
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
            let (mtls_cancel, _mtls_guard) =
                crate::tls_client_auth::bind_mtls_cancellation(cancellation, &mtls_admission);
            let outer_is_tls13 =
                tls_stream.negotiated_protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
            let reality_direct = if outer_is_tls13
                && prepared.is_pure_tcp
                && prepared.runtime.server_encryption().is_none()
            {
                match tls_stream.tls_server_direct_control() {
                    Ok(ctrl) => Some(ctrl),
                    Err(err) => {
                        if has_vision_users {
                            prepared.state.raw.handshake_failure(err.to_string());
                            drop(handshake_guard);
                            return Err(handshake_read_err(err.kind()));
                        }
                        None
                    }
                }
            } else {
                None
            };
            prepared.state.raw.record_alpn(alpn.as_deref());
            prepared.state.raw.tls_handshake_completed_with_version(outer_is_tls13);
            let conn_sni = tls_stream
                .requested_server_name()
                .unwrap_or_default()
                .to_owned();
            let conn_alpn = alpn
                .as_deref()
                .map_or_else(String::new, |raw| String::from_utf8_lossy(raw).into_owned());
            dispatch_vless_carrier(
                super::observation::ServerTlsIo {
                    stream: tls_stream,
                    observer: prepared.state.raw.clone(),
                },
                alpn.as_deref(),
                VlessCarrierMeta {
                    outer_is_tls13_or_reality: outer_is_tls13,
                    reality_direct,
                    conn_sni,
                    conn_alpn,
                    endpoint,
                },
                VlessSessionContext {
                    cancellation: &mtls_cancel,
                    ..session_ctx
                },
                policy,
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
            let has_vision_users = prepared.runtime.has_vision_users();
            let hs_ctx = RealityAsyncHandshakeContext::new(
                Arc::clone(&live.runtime),
                Arc::clone(&live.network),
                live.cpu.clone(),
                cancellation.clone(),
                prepared.state.raw.clone(),
                live.reality_observer.buffers(),
            )
            .with_target_endpoint(live.target_endpoint.clone())
            .with_proxy_endpoints(Some((verified_client, route_local)))
            .with_vision_flow_override(has_vision_users);
            // The parent deadline starts at accept. It must not continue into a
            // successfully established fallback or business stream.
            let capture = handshake_with_prefix(tcp, &wire_buf, admitted_at, hs_ctx);
            #[cfg(feature = "transport-grpc")]
            let handshake = if matches!(prepared.transport, VmessInboundTransport::Grpc { .. }) {
                let Ok(result) = tokio::time::timeout_at(deadline.into(), capture).await else {
                    prepared.state.raw.handshake_failure("gRPC REALITY absolute establishment deadline expired".into());
                    return Err(handshake_read_err(io::ErrorKind::TimedOut));
                };
                result
            } else {
                capture.await
            };
            #[cfg(not(feature = "transport-grpc"))]
            let handshake = capture.await;
            let outcome = match handshake {
                Ok(outcome) => outcome,
                Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. }))
                    if cancellation.is_cancelled() =>
                {
                    prepared.state.raw.handshakes_cancelled();
                    drop(handshake_guard);
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                Err(error) => {
                    prepared.state.raw.handshake_failure(error.to_string());
                    drop(handshake_guard);
                    return Err(handshake_read_err(io::ErrorKind::InvalidData));
                }
            };
            match outcome {
                RealityAsyncHandshakeOutcome::Fallback(handoff) => {
                    // Publish fallback_started before releasing the handshake
                    // permit so snapshots observing handshakes == 0 always see it.
                    live.reality_observer.started(true);
                    drop(handshake_guard);
                    match Box::pin(relay_fallback(handoff, &live.reality_observer)).await {
                        Ok(_) if cancellation.is_cancelled() => live.reality_observer.cancelled(true),
                        Ok(_) => live.reality_observer.completed(true),
                        Err(error) => live.reality_observer.failed(true, &error.to_string()),
                    }
                    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
                }
                RealityAsyncHandshakeOutcome::Authenticated(handoff) => {
                    let (mut tls_stream, _, proof, boundary) = handoff.into_parts();
                    let alpn = tls_stream.negotiated_server_alpn().map(<[u8]>::to_vec);
                    if validate_reality_transport_alpn(&prepared.transport, alpn.as_deref()).is_err()
                    {
                        drop(handshake_guard);
                        return Err(handshake_read_err(io::ErrorKind::InvalidData));
                    }
                    let reality_direct =
                        if prepared.is_pure_tcp && prepared.runtime.server_encryption().is_none() {
                            match tls_stream.server_direct_control(proof) {
                                Ok(ctrl) => Some(ctrl),
                                Err(err) => {
                                    if has_vision_users {
                                        prepared.state.raw.handshake_failure(err.to_string());
                                        drop(handshake_guard);
                                        return Err(handshake_read_err(err.kind()));
                                    }
                                    None
                                }
                            }
                        } else {
                            None
                        };
                    let conn_sni = tls_stream
                        .requested_server_name()
                        .unwrap_or_default()
                        .to_owned();
                    let conn_alpn = alpn
                        .as_deref()
                        .map_or_else(String::new, |raw| String::from_utf8_lossy(raw).into_owned());
                    live.reality_observer.started(false);
                    if prepared.is_pure_tcp {
                        // The authenticated carrier has finished the outer handshake
                        // and published authenticated_started before releasing the permit.
                        // The session lease releases its semaphore only once.
                        observer.observe(crate::socks_async_session::AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
                    }
                    let result = dispatch_vless_carrier(
                        super::observation::ServerTlsIo {
                            stream: tls_stream,
                            observer: prepared.state.raw.clone(),
                        },
                        alpn.as_deref(),
                        VlessCarrierMeta {
                            outer_is_tls13_or_reality: true,
                            reality_direct,
                            conn_sni,
                            conn_alpn,
                            endpoint,
                        },
                        session_ctx,
                        policy,
                        report,
                        handshake_guard,
                    )
                    .await;
                    match &result {
                        Ok(AsyncRawSocksSessionTermination::Cancelled) => live.reality_observer.cancelled(false),
                        Ok(_) => live.reality_observer.completed(false),
                        Err(error) => live.reality_observer.failed(false, &format!("{error:?}")),
                    }
                    if prepared.is_pure_tcp {
                        use crate::raw_server_async_session::RawAsyncServerEof;
                        use crate::SocksHandshakeIoError;
                        match &result {
                            Err(AsyncSocksSessionError::Session(SocksSessionError::Handshake(error))) => {
                                let reason = match error {
                                    SocksHandshakeIoError::UnexpectedEof | SocksHandshakeIoError::Read { kind: io::ErrorKind::UnexpectedEof } =>
                                        RawAsyncServerEof::MissingCloseNotify.to_string(),
                                    _ => error.to_string(),
                                };
                                prepared.state.raw.dispatch_failure(reason);
                            }
                            Err(AsyncSocksSessionError::Session(SocksSessionError::RelayIo { kind: io::ErrorKind::UnexpectedEof, .. })) => {
                                let eof = if boundary.is_at_record_boundary() {
                                    RawAsyncServerEof::MissingCloseNotify
                                } else {
                                    RawAsyncServerEof::TruncatedRecord
                                };
                                prepared.state.raw.relay_failure(eof.to_string());
                            }
                            _ => prepared.state.observe_result(&result),
                        }
                    }
                    result
                }
            }
        }
    }
}

pub(super) trait VlessCarrierIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> VlessCarrierIo for T {}
pub(super) type BoxVlessCarrierIo = Box<dyn VlessCarrierIo>;

pub(super) trait VlessSyncCarrierIo: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> VlessSyncCarrierIo for T {}
pub(super) type BoxVlessSyncCarrierIo = Box<dyn VlessSyncCarrierIo>;

/// Dispatches an outer `None`/`TLS`/`REALITY` stream across VLESS TCP-stream carriers.
pub(super) fn dispatch_vless_carrier<'a, IO, D, O>(
    carrier: IO,
    negotiated_alpn: Option<&'a [u8]>,
    meta: VlessCarrierMeta,
    ctx: VlessSessionContext<'a, D, O>,
    policy: SocksSessionPolicy,
    report: &'a mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'a, O>,
) -> Pin<
    Box<dyn Future<Output = Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>> + Send + 'a>,
>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    D: NativeSocksDispatcher<Session = RawUploadReady> + ?Sized + 'a,
    O: AsyncSocksSessionObserver + ?Sized + 'a,
{
    let carrier: BoxVlessSyncCarrierIo = Box::new(
        crate::raw_server_async_observe::ObservedAsyncIo::client(carrier, &ctx.prepared.state.raw),
    );
    dispatch_vless_carrier_boxed(
        carrier,
        negotiated_alpn,
        meta,
        ctx,
        policy,
        report,
        handshake_guard,
    )
}

#[allow(
    clippy::too_many_lines,
    reason = "Selects a single VLESS carrier future after outer security negotiation"
)]
pub(super) fn dispatch_vless_carrier_boxed<'a, D, O>(
    carrier: BoxVlessSyncCarrierIo,
    negotiated_alpn: Option<&'a [u8]>,
    meta: VlessCarrierMeta,
    ctx: VlessSessionContext<'a, D, O>,
    policy: SocksSessionPolicy,
    report: &'a mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'a, O>,
) -> Pin<
    Box<dyn Future<Output = Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>> + Send + 'a>,
>
where
    D: NativeSocksDispatcher<Session = RawUploadReady> + ?Sized + 'a,
    O: AsyncSocksSessionObserver + ?Sized + 'a,
{
    let VlessCarrierMeta {
        outer_is_tls13_or_reality,
        reality_direct,
        conn_sni,
        conn_alpn,
        endpoint,
    } = meta;
    let VlessSessionContext {
        local_addr,
        deadline,
        prepared,
        services,
        admitted_at,
        cancellation,
        observer,
        streams,
        ..
    } = ctx;
    let _ = (&policy, negotiated_alpn, local_addr, services, streams);
    // Select before allocating the future. A plain TCP stream can return
    // the protocol future directly without retaining unrelated carrier state.
    match &prepared.transport {
        VmessInboundTransport::Tcp(Some(tcp_header)) => Box::pin(async move {
            let prefixed = match select_establishment(
                crate::tcp_http_header::accept_server(carrier, tcp_header),
                Some(deadline),
                cancellation,
            )
            .await
            {
                Ok(stream) => stream,
                Err(err) => {
                    drop(handshake_guard);
                    if cancellation.is_cancelled() {
                        return Ok(observe_cancel(report, observer, admitted_at));
                    }
                    return Err(handshake_read_err(err.kind()));
                }
            };
            serve_vless_protocol_io(
                prefixed,
                VlessCarrierMeta {
                    outer_is_tls13_or_reality,
                    reality_direct: None,
                    conn_sni,
                    conn_alpn,
                    endpoint,
                },
                ctx,
                report,
                handshake_guard,
            )
            .await
        }),
        VmessInboundTransport::Tcp(None) => serve_vless_protocol_io(
            carrier,
            VlessCarrierMeta {
                outer_is_tls13_or_reality,
                reality_direct,
                conn_sni,
                conn_alpn,
                endpoint,
            },
            ctx,
            report,
            handshake_guard,
        ),
        #[cfg(feature = "transport-ws")]
        VmessInboundTransport::Ws(options) => Box::pin(async move {
            let Ok(ws_stream) = crate::ws_transport::server_upgrade(
                carrier,
                options.clone(),
                deadline,
                cancellation.clone(),
            )
            .await
            else {
                drop(handshake_guard);
                if cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                prepared.state.raw.handshake_failure("WebSocket upgrade failed".into());
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            };
            let endpoint = endpoint.with_resolved_http_xff(
                prepared.trusted_proxies.as_deref(),
                ws_stream.xff_headers().iter().map(String::as_bytes),
                Some((&services.log_runtime, &prepared.tag)),
            );
            let (shared, maintenance) = crate::ws_transport::shared_with_maintenance(ws_stream);
            let serve = serve_vless_protocol_io(
                shared,
                VlessCarrierMeta {
                    outer_is_tls13_or_reality,
                    reality_direct: None,
                    conn_sni,
                    conn_alpn,
                    endpoint,
                },
                ctx,
                report,
                handshake_guard,
            );
            tokio::pin!(serve, maintenance);
            let res = tokio::select! {
                biased;
                r = &mut serve => r,
                () = &mut maintenance => {
                    if cancellation.is_cancelled() {
                        Ok(AsyncRawSocksSessionTermination::Cancelled)
                    } else {
                        Err(handshake_read_err(io::ErrorKind::ConnectionAborted))
                    }
                }
            };
            let retirement = maintenance.as_mut().get_mut().join_retirement().await;
            prepared.state.raw.record_ws_retirement(retirement);
            res
        }),
        #[cfg(feature = "transport-httpupgrade")]
        VmessInboundTransport::HttpUpgrade(plan) => Box::pin(async move {
            let (stream, xff_headers) = match select_establishment(
                crate::http_upgrade::accept_with_xff(carrier, plan),
                Some(deadline),
                cancellation,
            )
            .await
            {
                Ok(accepted) => accepted,
                Err(err) => {
                    drop(handshake_guard);
                    if cancellation.is_cancelled() {
                        return Ok(observe_cancel(report, observer, admitted_at));
                    }
                    return Err(handshake_read_err(err.kind()));
                }
            };
            let endpoint = endpoint.with_resolved_http_xff(
                prepared.trusted_proxies.as_deref(),
                xff_headers.iter().map(String::as_bytes),
                Some((&services.log_runtime, &prepared.tag)),
            );
            serve_vless_protocol_io(
                stream,
                VlessCarrierMeta {
                    outer_is_tls13_or_reality,
                    reality_direct: None,
                    conn_sni,
                    conn_alpn,
                    endpoint,
                },
                ctx,
                report,
                handshake_guard,
            )
            .await
        }),
        #[cfg(feature = "transport-legacy-http")]
        VmessInboundTransport::Http1(plan) | VmessInboundTransport::H2(plan) => Box::pin(async move {
            use weneed_config_adapter::LegacyHttpVersions;
            let is_ordinary_tls =
                matches!(prepared.security, VmessInboundSecurity::Tls { .. });
            let use_h2 = match plan.versions() {
                LegacyHttpVersions::H1Only => false,
                LegacyHttpVersions::H2Only => true,
                LegacyHttpVersions::H1AndH2 if is_ordinary_tls => {
                    negotiated_alpn == Some(b"h2")
                }
                LegacyHttpVersions::H1AndH2 => {
                    let (is_h2, prefixed) = match select_establishment(
                        crate::legacy_http::peek_is_h2c_preface(carrier),
                        Some(deadline),
                        cancellation,
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(err) => {
                            drop(handshake_guard);
                            if cancellation.is_cancelled() {
                                return Ok(observe_cancel(report, observer, admitted_at));
                            }
                            return Err(handshake_read_err(err.kind()));
                        }
                    };
                    let prefixed: BoxVlessSyncCarrierIo = Box::new(prefixed);
                    if is_h2 {
                        drop(handshake_guard);
                        return serve_vless_legacy_h2(
                            prefixed,
                            plan,
                            VlessH2CarrierContext {
                                outer_is_tls13_or_reality,
                                conn_sni: &conn_sni,
                                conn_alpn: &conn_alpn,
                                endpoint,
                                local_addr,
                                deadline,
                                prepared,
                                services,
                                policy,
                                cancellation,
                                streams,
                            },
                        )
                        .await;
                    }
                    let (stream, xff_headers) = match select_establishment(
                        crate::legacy_http::accept_h1_with_xff(prefixed, plan),
                        Some(deadline),
                        cancellation,
                    )
                    .await
                    {
                        Ok(accepted) => accepted,
                        Err(err) => {
                            drop(handshake_guard);
                            if cancellation.is_cancelled() {
                                return Ok(observe_cancel(report, observer, admitted_at));
                            }
                            return Err(handshake_read_err(err.kind()));
                        }
                    };
                    let endpoint = endpoint.with_resolved_http_xff(
                        prepared.trusted_proxies.as_deref(),
                        xff_headers.iter().map(String::as_bytes),
                        Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
                    );
                    return serve_vless_protocol_io(
                        stream,
                        VlessCarrierMeta {
                            outer_is_tls13_or_reality,
                            reality_direct: None,
                            conn_sni,
                            conn_alpn,
                            endpoint,
                        },
                        ctx,
                        report,
                        handshake_guard,
                    )
                    .await;
                }
            };
            if use_h2 {
                drop(handshake_guard);
                serve_vless_legacy_h2(
                    carrier,
                    plan,
                    VlessH2CarrierContext {
                        outer_is_tls13_or_reality,
                        conn_sni: &conn_sni,
                        conn_alpn: &conn_alpn,
                        endpoint,
                        local_addr,
                        deadline,
                        prepared,
                        services,
                        policy,
                        cancellation,
                        streams,
                    },
                )
                .await
            } else {
                let (stream, xff_headers) = match select_establishment(
                    crate::legacy_http::accept_h1_with_xff(carrier, plan),
                    Some(deadline),
                    cancellation,
                )
                .await
                {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        drop(handshake_guard);
                        if cancellation.is_cancelled() {
                            return Ok(observe_cancel(report, observer, admitted_at));
                        }
                        return Err(handshake_read_err(err.kind()));
                    }
                };
                let endpoint = endpoint.with_resolved_http_xff(
                    prepared.trusted_proxies.as_deref(),
                    xff_headers.iter().map(String::as_bytes),
                    Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
                );
                serve_vless_protocol_io(
                    stream,
                    VlessCarrierMeta {
                        outer_is_tls13_or_reality,
                        reality_direct: None,
                        conn_sni,
                        conn_alpn,
                        endpoint,
                    },
                    ctx,
                    report,
                    handshake_guard,
                )
                .await
            }
        }),
        #[cfg(feature = "transport-grpc")]
        VmessInboundTransport::Grpc {
            options,
            limits,
            drain_budget,
        } => Box::pin(async move {
            drop(handshake_guard);
            serve_vless_grpc_h2(
                carrier,
                observer.core_session_id().unwrap_or_default(),
                options,
                *limits,
                *drain_budget,
                VlessH2CarrierContext {
                    outer_is_tls13_or_reality,
                    conn_sni: &conn_sni,
                    conn_alpn: &conn_alpn,
                    endpoint,
                    local_addr,
                    deadline,
                    prepared,
                    services,
                    policy,
                    cancellation,
                    streams,
                },
            )
            .await
        }),
        #[cfg(feature = "transport-xhttp")]
        VmessInboundTransport::Xhttp(xhttp) => Box::pin(async move {
            drop(handshake_guard);
            crate::vmess_inbound_transports::serve_xhttp_tcp(
                carrier,
                xhttp,
                negotiated_alpn,
                endpoint,
                deadline,
                cancellation,
            )
            .await
        }),
        #[cfg(feature = "transport-mkcp")]
        VmessInboundTransport::Mkcp { .. } => Box::pin(async move {
            drop(handshake_guard);
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }),
        #[cfg(feature = "transport-quic")]
        VmessInboundTransport::Quic(_) => Box::pin(async move {
            drop(handshake_guard);
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }),
    }
}

