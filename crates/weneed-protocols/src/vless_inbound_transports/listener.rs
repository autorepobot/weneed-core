// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use weneed_config_adapter::{
    AnyTlsFallbackPlan, InboundAccessControl, InboundHandlerPlan, NativeInboundMultiplexPlan,
    VlessFlow,
};
use weneed_reality_server_runtime::{DeadlineError, RuntimeError};
use weneed_routing_core::{InboundIdentity, InboundProtocol};

use crate::native_socks_transport::NativeTcpDispatcher;
use weneed_platform_net::ntp_clock::NtpClock;
use weneed_platform_net::prefixed_io::PrefixedIo;
use crate::raw_server_async_session::select_establishment;
use crate::tls_bridge::{AcceptServerTlsOutcome, accept_server_tls_async_with_vision};
use crate::reality_server_async_cpu::RealityCpuOwner;
use crate::reality_server_async_handshake::{
    RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome, handshake_accepted,
};
use crate::reality_server_async_session::run_observed_fallback_relay;
use crate::inbound::{HandshakeDropGuard, InboundServices, InboundStream, PendingStream};
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionObserver};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady,
};
use crate::socks_session::{SocksSessionError, SocksSessionPolicy};
use crate::vless_reverse::PortalRegistry;
use crate::vmess_inbound::{handshake_read_err, observe_cancel};
use crate::inbound::InboundSecurity;
use crate::inbound::transport::{
    InboundTransport, PreparedTransport, TransportRequirements,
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
    pub security: InboundSecurity,
    pub transport: InboundTransport,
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
    ) -> Result<Self, crate::inbound::transport::InboundTransportError> {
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
        let requirements = TransportRequirements {
            vision: has_vision,
            alpn_fallback: has_alpn_fallback,
            ..TransportRequirements::default()
        };
        let PreparedTransport { security, transport, .. } = PreparedTransport::prepare(
            handler, policy, quic, quic_limits, requirements,
        )?;
        let tag: Box<str> = handler.tag().into();
        let identity = Arc::new(InboundIdentity::new(tag.clone(), InboundProtocol::Vless));
        let access_control = handler.access_control().cloned();
        let trusted_proxies = handler.stream().and_then(|s| s.trusted_proxies().cloned());
        let is_pure_tcp = matches!(transport, InboundTransport::Tcp(None));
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
            InboundSecurity::Reality(slot) => {
                let cpu = slot.start(params)?;
                if let Some(live) = slot.get() {
                    self.state.raw.install_reality(live.reality_observer.clone());
                }
                Ok(cpu)
            }
            InboundSecurity::None | InboundSecurity::Tls { .. } => Ok(None),
        }
    }
}

#[cfg(feature = "transport-mkcp")]
impl crate::inbound::transport::MkcpHandler for PreparedVlessInbound {}

#[cfg(any(feature = "transport-xhttp", feature = "transport-quic", feature = "transport-mkcp"))]
impl<IO: crate::hooks::BoxedAsyncIo> crate::inbound::transport::StreamHandler<IO> for PreparedVlessInbound {
    fn serve<'a>(&'a self, app: crate::inbound::transport::StreamRequest<'a, IO>)
        -> crate::inbound::transport::SessionFuture<'a>
    {
        #[cfg(feature = "transport-quic")]
        let quic = matches!(self.transport, InboundTransport::Quic(_));
        #[cfg(not(feature = "transport-quic"))]
        let quic = false;
        let outer_is_tls13_or_reality = quic || app.negotiated.tls13 || match &self.security {
            InboundSecurity::Reality(_) => true,
            #[cfg(feature = "transport-xhttp-h3")]
            InboundSecurity::None => matches!(&self.transport, InboundTransport::Xhttp(x) if x.supports_h3()),
            InboundSecurity::Tls { .. } => false,
            #[cfg(not(feature = "transport-xhttp-h3"))]
            InboundSecurity::None => false,
        };
        let meta = VlessCarrierMeta {
            outer_is_tls13_or_reality,
            reality_direct: None,
            conn_sni: app.negotiated.server_name,
            conn_alpn: app.negotiated.alpn,
            endpoint: app.endpoint,
        };
        let context = VlessSessionContext {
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
        serve_vless_protocol_io(app.io, meta, context, app.report, app.guard)
    }
}

/// Serves one accepted TCP socket (direct listener, Unix socket, or `sniRouter` handoff) on VLESS.
#[allow(
    clippy::too_many_lines,
    reason = "The three security branches retain one admission through carrier handoff"
)]
pub(crate) async fn serve_vless_direct_listener(
    request: PendingStream<'_>,
    prepared: &PreparedVlessInbound,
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
        InboundSecurity::None => {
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
        InboundSecurity::Tls {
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
            if let Err(reason) = validate_tls_transport_alpn(&prepared.transport, alpn.as_deref()) {
                #[cfg(feature = "transport-grpc")]
                let reason = if matches!(prepared.transport, InboundTransport::Grpc { .. }) {
                    "gRPC requires TLS1.3 and h2 ALPN"
                } else {
                    reason
                };
                prepared.state.raw.tls_handshake_failure();
                prepared.state.raw.handshake_failure(reason.into());
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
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
            #[cfg(feature = "transport-xhttp")]
            let tls_stream = prepared.transport.prepare_server_writes(tls_stream);
            let carrier = super::observation::ServerTlsIo {
                stream: tls_stream,
                observer: prepared.state.raw.clone(),
            };
            #[cfg(feature = "transport-xhttp")]
            if let InboundTransport::Xhttp(xhttp) = &prepared.transport {
                drop(handshake_guard);
                let io = crate::raw_server_async_observe::ObservedAsyncIo::client(
                    carrier, &prepared.state.raw,
                );
                return Box::pin(xhttp.serve_tls(
                    Box::new(io), alpn.as_deref(), endpoint, cancellation, mtls_admission,
                )).await;
            }
            let (mtls_cancel, _mtls_guard) =
                weneed_tls_certs::tls_client_auth::bind_mtls_cancellation(cancellation, &mtls_admission);
            dispatch_vless_carrier(
                carrier,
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
            let has_vision_users = prepared.runtime.has_vision_users();
            let hs_ctx = RealityAsyncHandshakeContext::new(
                Arc::clone(&live.runtime),
                Arc::clone(&live.network),
                live.cpu.clone(),
                cancellation.clone(),
                prepared.state.raw.clone(),
                live.reality_observer.buffers(),
            )
            .with_reality_observer(live.reality_observer.clone())
            .with_target_endpoint(live.target_endpoint.clone())
            .with_proxy_endpoints(Some((verified_client, route_local)))
            .with_vision_flow_override(has_vision_users);
            // The parent deadline starts at accept. It must not continue into a
            // successfully established fallback or business stream.
            let capture = handshake_accepted(tcp, &wire_buf, admitted_at, hs_ctx);
            #[cfg(feature = "transport-grpc")]
            let handshake = if matches!(prepared.transport, InboundTransport::Grpc { .. }) {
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
                    Box::pin(run_observed_fallback_relay(
                        handoff,
                        &live.reality_observer,
                        || drop(handshake_guard),
                    ))
                    .await;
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

pub(super) trait VlessCarrierIo:
    AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send
{
}
impl<T: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send>
    VlessCarrierIo for T
{
}
pub(super) type BoxVlessCarrierIo = Box<dyn VlessCarrierIo>;

pub(super) type BoxVlessSyncCarrierIo = Box<dyn crate::hooks::BoxedSyncAsyncIo>;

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
    IO: AsyncRead
        + AsyncWrite
        + weneed_platform_net::RecordPlaintextBudget
        + Unpin
        + Send
        + Sync
        + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized + 'a,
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
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized + 'a,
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
        InboundTransport::Tcp(Some(tcp_header)) => Box::pin(async move {
            let prefixed = match select_establishment(
                weneed_stream_transport::tcp_http_header::accept_server(carrier, tcp_header),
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
        InboundTransport::Tcp(None) => serve_vless_protocol_io(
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
        InboundTransport::Ws(options) => Box::pin(async move {
            let admission = crate::inbound_carrier::Admission::new(
                &endpoint,
                prepared.trusted_proxies.as_deref(),
                (&services.log_runtime, &prepared.tag),
                deadline,
                cancellation,
            );
            let Ok(crate::inbound_carrier::Upgraded { shared, maintenance, endpoint }) =
                admission.websocket(carrier, options).await
            else {
                drop(handshake_guard);
                if cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                prepared.state.raw.handshake_failure("WebSocket upgrade failed".into());
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            };
            let mut reverse = None;
            let mut maintenance = maintenance;
            let serve = super::protocol_tcp::serve_with_handoff(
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
                Some(super::protocol_tcp::ReverseSessionHandoff {
                    session: &mut reverse,
                    cancellation,
                    acquire_parent: None,
                }),
            );
            let result = tokio::select! {
                biased;
                result = serve => Some(result),
                () = &mut maintenance => None,
            };
            if let Some(worker) = reverse {
                let raw = prepared.state.raw.clone();
                worker.supervise(move |session| async move {
                    tokio::select! {
                        biased;
                        () = session => {}
                        () = &mut maintenance => {}
                    }
                    raw.record_ws_closure(maintenance.join_retirement().await.into_snapshot());
                });
            } else {
                let closure = maintenance.join_retirement().await.into_snapshot();
                observer.observe_inbound_ws(&closure);
                prepared.state.raw.record_ws_closure(closure);
            }
            result.unwrap_or_else(|| {
                if cancellation.is_cancelled() {
                    Ok(AsyncRawSocksSessionTermination::Cancelled)
                } else {
                    Err(handshake_read_err(io::ErrorKind::ConnectionAborted))
                }
            })
        }),
        #[cfg(feature = "transport-httpupgrade")]
        InboundTransport::HttpUpgrade(plan) => Box::pin(async move {
            let admission = crate::inbound_carrier::Admission::new(
                &endpoint,
                prepared.trusted_proxies.as_deref(),
                (&services.log_runtime, &prepared.tag),
                deadline,
                cancellation,
            );
            let (stream, endpoint) = match admission.http_upgrade(carrier, plan).await {
                Ok(accepted) => accepted,
                Err(err) => {
                    drop(handshake_guard);
                    if cancellation.is_cancelled() {
                        return Ok(observe_cancel(report, observer, admitted_at));
                    }
                    return Err(handshake_read_err(err.kind()));
                }
            };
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
        InboundTransport::Http1(plan) | InboundTransport::H2(plan) => Box::pin(async move {
            use weneed_config_adapter::LegacyHttpVersions;
            let is_ordinary_tls =
                matches!(prepared.security, InboundSecurity::Tls { .. });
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
        InboundTransport::Grpc {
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
        InboundTransport::Xhttp(xhttp) => Box::pin(async move {
            drop(handshake_guard);
            crate::inbound::transport::serve_xhttp_tcp(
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
        InboundTransport::Mkcp(_) => Box::pin(async move {
            drop(handshake_guard);
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }),
        #[cfg(feature = "transport-quic")]
        InboundTransport::Quic(_) => Box::pin(async move {
            drop(handshake_guard);
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }),
    }
}

