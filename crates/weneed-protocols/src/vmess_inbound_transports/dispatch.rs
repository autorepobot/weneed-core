// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
#[cfg(any(
    feature = "transport-ws",
    feature = "transport-grpc",
))]
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
#[cfg(feature = "transport-grpc")]
use std::time::Duration;
use std::time::Instant;
#[cfg(feature = "transport-legacy-http")]
use crate::legacy_http::h2_server::{self, Exit};
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
))]
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;
use weneed_platform_net::connection_budget::StreamBudget;
use crate::native_socks_transport::NativeTcpDispatcher;
use crate::raw_server_async_session::select_establishment;
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionObserver};
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady};
use crate::socks_session::SocksSessionPolicy;
use crate::inbound::{HandshakeDropGuard, InboundServices};
use crate::vmess_inbound::{
    PreparedVmessInbound, VmessDynSessionContext, handshake_read_err, observe_cancel,
};
#[cfg(any(
feature = "transport-grpc",
feature = "transport-mkcp",
feature = "transport-quic"
))]
use crate::{TcpDispatchError, socks_session::SocksSessionError};
use crate::inbound::transport::InboundTransport;

#[cfg(all(test, feature = "transport-xhttp"))]
#[path = "../unit_tests/vmess_xhttp_direct_tls.rs"]
mod direct_xhttp_tls;
#[cfg(any(
feature = "transport-legacy-http",
feature = "transport-grpc",
))]
use crate::native_socks_transport::NativeFrontendReport;
#[cfg(feature = "transport-grpc")]
use crate::vmess_inbound::{VmessProtocolSessionContext, serve_vmess_protocol_io};
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
))]
use crate::inbound::child_session::ChildSession;

/// Shared session parameters for dispatching an outer `VMess` stream transport carrier.
pub struct VmessCarrierContext<'a, D: ?Sized, O: ?Sized> {
    pub raw_tcp_plain: bool,
    pub endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    pub local_addr: SocketAddr,
    pub deadline: Instant,
    pub prepared: &'a PreparedVmessInbound,
    pub services: &'a InboundServices,
    pub dispatcher: &'a D,
    pub admitted_at: Instant,
    pub policy: SocksSessionPolicy,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a O,
    pub streams: &'a StreamBudget,
}

pub(super) struct VmessDynCarrierContext<'a> {
    raw_tcp_plain: bool,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &'a PreparedVmessInbound,
    services: &'a InboundServices,
    dispatcher: &'a dyn NativeTcpDispatcher<Session = RawUploadReady>,
    admitted_at: Instant,
    #[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
    policy: SocksSessionPolicy,
    cancellation: &'a CancellationToken,
    observer: &'a dyn AsyncSocksSessionObserver,
    streams: &'a StreamBudget,
}

impl<'a> VmessDynCarrierContext<'a> {
    fn into_protocol_ctx(
        self,
        raw_tcp_plain: bool,
        endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    ) -> VmessDynSessionContext<'a> {
        VmessDynSessionContext {
            #[cfg(all(feature = "transport-legacy-http", feature = "udp-relay"))]
            legacy_h2_closed: None,
            #[cfg(feature = "transport-xhttp")]
            upload_boundary: None,
            raw_tcp_plain,
            response_end: crate::vmess_inbound::ResponseEnd::Stream,
            endpoint: endpoint.unwrap_or(self.endpoint),
            local_addr: self.local_addr,
            deadline: self.deadline,
            prepared: self.prepared,
            services: self.services,
            dispatcher: self.dispatcher,
            admitted_at: self.admitted_at,
            cancellation: self.cancellation,
            observer: self.observer,
            streams: self.streams,
        }
    }
}

/// Dispatches an outer Plain / TLS / REALITY TCP stream through the configured `VMess` transport framing.
/// For XHTTP, only server-only TLS can enter here after a caller-owned handshake.
/// Client-certificate policies require the admission held by the native TLS listener.
pub fn dispatch_transport_carrier<'a, IO, D, O>(
    carrier: IO,
    negotiated_alpn: Option<&'a [u8]>,
    ctx: VmessCarrierContext<'a, D, O>,
    report: &'a mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'a, O>,
) -> Pin<
    Box<dyn Future<Output = Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>> + Send + 'a>,
>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized + 'a,
    O: AsyncSocksSessionObserver + ?Sized + 'a,
{
    let carrier: Box<dyn crate::hooks::BoxedAsyncIo> = Box::new(carrier);
    Box::pin(async move {
        let VmessCarrierContext {
            raw_tcp_plain,
            endpoint,
            local_addr,
            deadline,
            prepared,
            services,
            dispatcher,
            admitted_at,
            policy,
            cancellation,
            observer,
            streams,
        } = ctx;
        #[cfg(not(any(feature = "transport-legacy-http", feature = "transport-grpc")))]
        let _ = policy;
        Box::pin(dispatch_transport_carrier_dyn(
            carrier,
            negotiated_alpn,
            VmessDynCarrierContext {
                raw_tcp_plain,
                endpoint,
                local_addr,
                deadline,
                prepared,
                services,
                dispatcher: &dispatcher,
                admitted_at,
                #[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
                policy,
                cancellation,
                observer: observer.as_dyn_observer(),
                streams,
            },
            report,
            handshake_guard.into_dyn(),
        ))
        .await
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "dyn-erased VMess transport carrier dispatcher handles all stream transports with shared session context"
)]
async fn dispatch_transport_carrier_dyn(
    carrier: Box<dyn crate::hooks::BoxedAsyncIo>,
    negotiated_alpn: Option<&[u8]>,
    ctx: VmessDynCarrierContext<'_>,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: crate::inbound::DynHandshakeDropGuard<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let negotiated_alpn_owned = negotiated_alpn.map(<[u8]>::to_vec);
    let _ = &negotiated_alpn_owned;
    match &ctx.prepared.transport {
        InboundTransport::Tcp(Some(tcp_header)) => {
            let prefixed = match select_establishment(
                weneed_stream_transport::tcp_http_header::accept_server(carrier, tcp_header),
                Some(ctx.deadline),
                ctx.cancellation,
            )
            .await
            {
                Ok(stream) => stream,
                Err(err) => {
                    drop(handshake_guard);
                    if ctx.cancellation.is_cancelled() {
                        return Ok(observe_cancel(report, ctx.observer, ctx.admitted_at));
                    }
                    return Err(handshake_read_err(err.kind()));
                }
            };
            crate::vmess_inbound::serve_vmess_protocol_io_inner(
                Box::new(prefixed),
                ctx.into_protocol_ctx(false, None),
                report,
                handshake_guard,
            )
            .await
        }
        InboundTransport::Tcp(None) => {
            let raw_tcp_plain = ctx.raw_tcp_plain;
            crate::vmess_inbound::serve_vmess_protocol_io_inner(
                carrier,
                ctx.into_protocol_ctx(raw_tcp_plain, None),
                report,
                handshake_guard,
            )
            .await
        }
        #[cfg(feature = "transport-ws")]
        InboundTransport::Ws(options) => {
            let admission = crate::inbound_carrier::Admission::new(
                &ctx.endpoint,
                ctx.prepared.trusted_proxies.as_deref(),
                (&ctx.services.log_runtime, &ctx.prepared.tag),
                ctx.deadline,
                ctx.cancellation,
            );
            let Ok(crate::inbound_carrier::Upgraded { shared, maintenance, endpoint }) =
                admission.websocket(carrier, options).await
            else {
                drop(handshake_guard);
                if ctx.cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, ctx.observer, ctx.admitted_at));
                }
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            };
            let cancellation = ctx.cancellation;
            let observer = ctx.observer;
            let mut protocol = ctx.into_protocol_ctx(false, Some(endpoint));
            protocol.response_end =
                crate::vmess_inbound::ResponseEnd::WebSocket(maintenance.peer_close());
            let serve = crate::vmess_inbound::serve_vmess_protocol_io_inner(
                Box::new(shared),
                protocol,
                report,
                handshake_guard,
            );
            let (result, _closure) =
                crate::inbound_carrier::supervise(maintenance, serve, observer).await;
            result.unwrap_or_else(|| {
                if cancellation.is_cancelled() {
                    Ok(AsyncRawSocksSessionTermination::Cancelled)
                } else {
                    Err(handshake_read_err(io::ErrorKind::ConnectionAborted))
                }
            })
        }
        #[cfg(feature = "transport-httpupgrade")]
        InboundTransport::HttpUpgrade(plan) => {
            let admission = crate::inbound_carrier::Admission::new(
                &ctx.endpoint,
                ctx.prepared.trusted_proxies.as_deref(),
                (&ctx.services.log_runtime, &ctx.prepared.tag),
                ctx.deadline,
                ctx.cancellation,
            );
            let (stream, endpoint) = match admission.http_upgrade(carrier, plan).await {
                Ok(accepted) => accepted,
                Err(err) => {
                    drop(handshake_guard);
                    if ctx.cancellation.is_cancelled() {
                        return Ok(observe_cancel(report, ctx.observer, ctx.admitted_at));
                    }
                    return Err(handshake_read_err(err.kind()));
                }
            };
            crate::vmess_inbound::serve_vmess_protocol_io_inner(
                Box::new(stream),
                ctx.into_protocol_ctx(false, Some(endpoint)),
                report,
                handshake_guard,
            )
            .await
        }
        #[cfg(feature = "transport-legacy-http")]
        InboundTransport::Http1(plan) | InboundTransport::H2(plan) => {
            use weneed_config_adapter::LegacyHttpVersions;
            let is_ordinary_tls = matches!(
                ctx.prepared.security,
                crate::inbound::InboundSecurity::Tls { .. }
            );
            let use_h2 = match plan.versions() {
                LegacyHttpVersions::H1Only => false,
                LegacyHttpVersions::H2Only => true,
                LegacyHttpVersions::H1AndH2 if is_ordinary_tls => {
                    negotiated_alpn_owned.as_deref() == Some(b"h2")
                }
                LegacyHttpVersions::H1AndH2 => {
                    let (is_h2, prefixed) = match select_establishment(
                        crate::legacy_http::peek_is_h2c_preface(carrier),
                        Some(ctx.deadline),
                        ctx.cancellation,
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(err) => {
                            drop(handshake_guard);
                            if ctx.cancellation.is_cancelled() {
                                return Ok(observe_cancel(report, ctx.observer, ctx.admitted_at));
                            }
                            return Err(handshake_read_err(err.kind()));
                        }
                    };
                    if is_h2 {
                        drop(handshake_guard);
                        return serve_legacy_h2(Box::new(prefixed), plan, &ctx).await;
                    }
                    let (stream, xff_headers) = match select_establishment(
                        crate::legacy_http::accept_h1_with_xff(prefixed, plan),
                        Some(ctx.deadline),
                        ctx.cancellation,
                    )
                    .await
                    {
                        Ok(accepted) => accepted,
                        Err(err) => {
                            drop(handshake_guard);
                            if ctx.cancellation.is_cancelled() {
                                return Ok(observe_cancel(report, ctx.observer, ctx.admitted_at));
                            }
                            return Err(handshake_read_err(err.kind()));
                        }
                    };
                    let endpoint = ctx.endpoint.with_resolved_http_xff(
                        ctx.prepared.trusted_proxies.as_deref(),
                        xff_headers.iter().map(String::as_bytes),
                        Some((ctx.services.log_runtime.as_ref(), ctx.prepared.tag.as_ref())),
                    );
                    return crate::vmess_inbound::serve_vmess_protocol_io_inner(
                        Box::new(stream),
                        ctx.into_protocol_ctx(false, Some(endpoint)),
                        report,
                        handshake_guard,
                    )
                    .await;
                }
            };
            if use_h2 {
                drop(handshake_guard);
                serve_legacy_h2(carrier, plan, &ctx).await
            } else {
                let (stream, xff_headers) = match select_establishment(
                    crate::legacy_http::accept_h1_with_xff(carrier, plan),
                    Some(ctx.deadline),
                    ctx.cancellation,
                )
                .await
                {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        drop(handshake_guard);
                        if ctx.cancellation.is_cancelled() {
                            return Ok(observe_cancel(report, ctx.observer, ctx.admitted_at));
                        }
                        return Err(handshake_read_err(err.kind()));
                    }
                };
                let endpoint = ctx.endpoint.with_resolved_http_xff(
                    ctx.prepared.trusted_proxies.as_deref(),
                    xff_headers.iter().map(String::as_bytes),
                    Some((ctx.services.log_runtime.as_ref(), ctx.prepared.tag.as_ref())),
                );
                crate::vmess_inbound::serve_vmess_protocol_io_inner(
                    Box::new(stream),
                    ctx.into_protocol_ctx(false, Some(endpoint)),
                    report,
                    handshake_guard,
                )
                .await
            }
        }
        #[cfg(feature = "transport-grpc")]
        InboundTransport::Grpc {
            options,
            limits,
            drain_budget,
        } => {
            drop(handshake_guard);
            serve_grpc_h2(carrier, options, *limits, *drain_budget, &ctx).await
        }
        #[cfg(feature = "transport-xhttp")]
        InboundTransport::Xhttp(xhttp) => {
            drop(handshake_guard);
            if let crate::inbound::InboundSecurity::Tls { tls, .. } = &ctx.prepared.security {
                // The generic adapter has no peer chain. Even an optional
                // policy needs the original native handshake admission.
                let missing = || handshake_read_err(std::io::ErrorKind::PermissionDenied);
                if tls.client_auth.is_some() {
                    return Err(missing());
                }
                let admission = tls.client_admission(None).map_err(|_| missing())?;
                return Box::pin(xhttp.serve_tls(
                    carrier,
                    negotiated_alpn_owned.as_deref(),
                    ctx.endpoint,
                    ctx.cancellation,
                    admission,
                )).await;
            }
            Box::pin(crate::inbound::transport::serve_xhttp_tcp(
                carrier,
                xhttp,
                negotiated_alpn_owned.as_deref(),
                ctx.endpoint,
                ctx.deadline,
                ctx.cancellation,
            ))
            .await
        }
        #[cfg(feature = "transport-mkcp")]
        InboundTransport::Mkcp(_) => {
            drop(handshake_guard);
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }
        #[cfg(feature = "transport-quic")]
        InboundTransport::Quic(_) => {
            drop(handshake_guard);
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }
    }
}

#[cfg(feature = "transport-legacy-http")]
#[allow(
    clippy::too_many_lines,
    reason = "legacy HTTP/2 server loop coordinates h2 handshake, request validation, idle shutdown, and per-stream dispatch"
)]
pub(super) async fn serve_legacy_h2(
    carrier: Box<dyn crate::hooks::BoxedAsyncIo>,
    plan: &weneed_config_adapter::LegacyHttpPlan,
    ctx: &VmessDynCarrierContext<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    use bytes::Bytes;
    use http::{Response, StatusCode};

    let endpoint = &ctx.endpoint;
    let local_addr = ctx.local_addr;
    let deadline = ctx.deadline;
    let prepared = ctx.prepared;
    let services = ctx.services;
    let policy = ctx.policy;
    let cancellation = ctx.cancellation;
    let streams = ctx.streams;

    let outer_plaintext =
        weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&carrier);
    let max_data_frame = crate::h2_receive_windows::h2_aligned_data_payload(outer_plaintext);
    let max_streams = if services.max_streams_per_connection != 0 {
        services.max_streams_per_connection
    } else {
        64
    };
    let handshake = async {
        let mut builder = h2::server::Builder::new();
        crate::h2_receive_windows::configure_data_plane_server(&mut builder)
            .max_concurrent_streams(max_streams)
            .max_header_list_size(16 * 1024);
        if let Some(cap) =
            crate::h2_receive_windows::h2_max_send_frame_for_record_budget(outer_plaintext)
        {
            builder.max_send_frame_size(cap);
        }
        builder
            .handshake::<_, Bytes>(carrier)
            .await
            .map_err(crate::legacy_http::h2_stream::h2_error)
    };
    let mut connection = match select_establishment(handshake, Some(deadline), cancellation).await {
        Ok(conn) => conn,
        Err(err) => {
            if cancellation.is_cancelled() {
                return Ok(AsyncRawSocksSessionTermination::Cancelled);
            }
            return Err(handshake_read_err(err.kind()));
        }
    };

    let hs_timeout = services
        .tcp_dispatcher
        .inbound_handshake_timeout(Some(&prepared.tag))
        .unwrap_or_else(|| policy.handshake().timeout());
    let stream_budget_timeout = policy.establishment_timeout().max(hs_timeout);
    let is_plain_security = matches!(
        prepared.security,
        crate::inbound::InboundSecurity::None
    );
    let child_cancel = CancellationToken::new();
    #[cfg(feature = "udp-relay")]
    let carrier_closed = CancellationToken::new();
    let idle_timeout = crate::legacy_http::h2_idle_timeout(plan);
    let mut tasks = JoinSet::new();
    let exit = loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break Exit::Local,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = joined {
                    break Exit::Child(error);
                }
            }
            req = h2_server::accept(&mut connection) => match req {
                Ok((request, mut send)) => {
                    let status = crate::legacy_http::validate_h2_request(
                        plan,
                        &request,
                        is_plain_security,
                    );
                    if status != StatusCode::OK {
                        let mut headers = Response::new(());
                        *headers.status_mut() = status;
                        let _ = send.send_response(headers, true);
                        continue;
                    }
                    let Some(stream_dl) = Instant::now().checked_add(stream_budget_timeout) else {
                        send.send_reset(h2::Reason::INTERNAL_ERROR);
                        continue;
                    };
                    let stream_endpoint = endpoint.with_resolved_header_map_xff(
                        prepared.trusted_proxies.as_deref(),
                        request.headers(),
                        Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
                    );
                    let headers = crate::legacy_http::build_h2_ok_response(plan);
                    let Ok(send_stream) = send.send_response(headers, false) else {
                        continue;
                    };
                    let body_io = crate::legacy_http::h2_stream::BodyIo::server_with_max_frame(
                        request.into_body(),
                        send_stream,
                        max_data_frame,
                    );
                    let prep = prepared.clone();
                    let svc = services.clone();
                    let cancel = child_cancel.clone();
                    #[cfg(feature = "udp-relay")]
                    let closed = carrier_closed.clone();
                    let st = streams.clone();
                    let admitted = Instant::now();
                    tasks.spawn(async move {
                        let obs = ChildSession::register(&svc.registry);
                        let mut rep = AsyncRawSocksSessionReport::new_report();
                        let guard = HandshakeDropGuard::new(&obs);
                        let session = crate::vmess_inbound::serve_vmess_protocol_io_inner(
                            Box::new(body_io),
                            VmessDynSessionContext {
                                #[cfg(feature = "udp-relay")]
                                legacy_h2_closed: Some(&closed),
                                #[cfg(feature = "transport-xhttp")]
                                upload_boundary: None,
                                response_end: crate::vmess_inbound::ResponseEnd::Stream,
                                raw_tcp_plain: false,
                                endpoint: stream_endpoint,
                                local_addr,
                                deadline: stream_dl,
                                prepared: &prep,
                                services: &svc,
                                dispatcher: svc.tcp_dispatcher.as_ref(),
                                admitted_at: admitted,
                                cancellation: &cancel,
                                observer: &obs,
                                streams: &st,
                            },
                            &mut rep,
                            guard.into_dyn(),
                        )
                        .await;
                        if session.is_err() {
                            svc.log_runtime.emit_runtime(
                                weneed_config_adapter::NativeLogLevel::Debug,
                                "vmess",
                                "legacy HTTP/2 stream ended with a session error",
                            );
                        }
                    });
                }
                Err(exit) => break exit,
            },
            () = crate::legacy_http::wait_h2_idle(idle_timeout), if tasks.is_empty() && idle_timeout.is_some() => break Exit::Local,
        }
    };
    #[cfg(feature = "udp-relay")]
    if matches!(exit, Exit::Peer) {
        carrier_closed.cancel();
    }
    h2_server::finish(connection, &mut tasks, &child_cancel, cancellation, exit, None).await
}

#[cfg(feature = "transport-grpc")]
#[allow(
    clippy::too_many_lines,
    reason = "gRPC HTTP/2 server loop coordinates keepalive, request validation, and per-RPC VMess session lifecycle"
)]
pub(super) async fn serve_grpc_h2(
    carrier: Box<dyn crate::hooks::BoxedAsyncIo>,
    options: &crate::grpc_server::GrpcServerOptions,
    limits: crate::plain_vless_server::PlainVlessServerPolicy,
    drain_budget: Duration,
    ctx: &VmessDynCarrierContext<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    use std::future::poll_fn;
    use bytes::Bytes;
    use weneed_stream_transport::grpc_activity::{H2ActivityIo, H2Keepalive, H2ReadRole};
    use crate::raw_server_async_session::wait_optional_deadline;

    let endpoint = &ctx.endpoint;
    let local_addr = ctx.local_addr;
    let deadline = ctx.deadline;
    let prepared = ctx.prepared;
    let services = ctx.services;
    let policy = ctx.policy;
    let cancellation = ctx.cancellation;
    let streams = ctx.streams;

    let outer_plaintext =
        weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&carrier);
    let max_h2_send_frame = crate::h2_receive_windows::h2_aligned_data_payload(outer_plaintext);
    let (io, activity) = H2ActivityIo::new(carrier, H2ReadRole::Server);
    let max_streams = if services.max_streams_per_connection > 0 {
        services.max_streams_per_connection
    } else {
        options.max_streams_per_parent
    };
    let mut builder = h2::server::Builder::new();
    crate::h2_receive_windows::configure_data_plane_server(&mut builder)
        .max_concurrent_streams(max_streams.max(1))
        .max_header_list_size(16 * 1024)
        .max_send_buffer_size(64 * 1024);
    if let Some(cap) =
        crate::h2_receive_windows::h2_max_send_frame_for_record_budget(outer_plaintext)
    {
        builder.max_send_frame_size(cap);
    }
    let handshake = async {
        builder
            .handshake::<_, Bytes>(io)
            .await
            .map_err(io::Error::other)
    };
    let mut connection = match select_establishment(handshake, Some(deadline), cancellation).await {
        Ok(conn) => conn,
        Err(err) => {
            if cancellation.is_cancelled() {
                return Ok(AsyncRawSocksSessionTermination::Cancelled);
            }
            return Err(handshake_read_err(err.kind()));
        }
    };
    let Some(ping) = connection.ping_pong() else {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
    };
    let Ok(mut keepalive) = H2Keepalive::new(
        ping,
        activity,
        options.keepalive,
        options.ping_timeout,
    ) else {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
    };

    let hs_timeout = limits
        .handshake_timeout()
        .unwrap_or_else(|| policy.handshake().timeout());
    let rpc_budget = policy.establishment_timeout().max(hs_timeout);
    let conn_cancel = CancellationToken::new();
    let mut rpcs = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            _ = rpcs.join_next(), if !rpcs.is_empty() => {}
            () = cancellation.cancelled() => {
                connection.graceful_shutdown();
                break;
            }
            event = poll_fn(|cx| keepalive.poll_event(cx, true)) => {
                if event.is_err() {
                    break;
                }
            }
            incoming = connection.accept() => {
                let Some(Ok((request, mut response))) = incoming else {
                    break;
                };
                let started = Instant::now();
                let (mode, rpc_deadline) = match crate::grpc_server::request_specification(&request, options, started) {
                    Ok(spec) => spec,
                    Err(status) => {
                        crate::grpc_server::send_grpc_rejection(&mut response, status);
                        continue;
                    }
                };
                let Some(mut stream_dl) = started.checked_add(rpc_budget) else {
                    crate::grpc_server::send_grpc_rejection(&mut response, 4);
                    continue;
                };
                if let Some(rpc_dl) = rpc_deadline {
                    stream_dl = stream_dl.min(rpc_dl);
                }
                let rpc_endpoint = endpoint.with_resolved_header_map_xff(
                    prepared.trusted_proxies.as_deref(),
                    request.headers(),
                    Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
                );
                let mut headers = http::Response::new(());
                headers.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/grpc"),
                );
                let Ok(send) = response.send_response(headers, false) else {
                    continue;
                };
                let stream = crate::grpc_transport::GrpcStream::server(
                    request.into_body(),
                    send,
                    mode,
                    rpc_deadline,
                )
                .with_max_h2_frame_size(max_h2_send_frame);
                let (rpc_io, control) = crate::grpc_server_session::GrpcRpcIo::new(stream);
                let prep = prepared.clone();
                let svc = services.clone();
                let st = streams.clone();
                let parent_cancel = conn_cancel.clone();
                rpcs.spawn(async move {
                    let rpc_cancel = CancellationToken::new();
                    let obs = ChildSession::register(&svc.registry);
                    let mut rep = AsyncRawSocksSessionReport::new_report();
                    let guard = HandshakeDropGuard::new(&obs);
                    let sess = serve_vmess_protocol_io(
                        rpc_io,
                        VmessProtocolSessionContext {
                            raw_tcp_plain: false,
                            endpoint: rpc_endpoint,
                            local_addr,
                            deadline: stream_dl,
                            prepared: &prep,
                            services: &svc,
                            dispatcher: svc.tcp_dispatcher.as_ref(),
                            admitted_at: started,
                            cancellation: &rpc_cancel,
                            observer: &obs,
                            streams: &st,
                        },
                        &mut rep,
                        guard,
                    );
                    tokio::pin!(sess);
                    tokio::select! {
                        biased;
                        _ = &mut sess => {}
                        _ = poll_fn(|cx| control.poll_reset(cx)) => {
                            rpc_cancel.cancel();
                            control.cancel();
                            let _ = sess.await;
                        }
                        () = wait_optional_deadline(rpc_deadline) => {
                            rpc_cancel.cancel();
                            control.cancel();
                            let _ = sess.await;
                        }
                        () = parent_cancel.cancelled() => {
                            rpc_cancel.cancel();
                            control.cancel();
                            let _ = sess.await;
                        }
                    }
                });
            }
        }
    }

    conn_cancel.cancel();
    connection.graceful_shutdown();
    let drain = async {
        let mut closed = false;
        while !rpcs.is_empty() {
            tokio::select! {
                _ = rpcs.join_next() => {}
                _ = poll_fn(|cx| connection.poll_closed(cx)), if !closed => { closed = true; }
            }
        }
    };
    if tokio::time::timeout(drain_budget, drain).await.is_err() {
        rpcs.abort_all();
        while rpcs.join_next().await.is_some() {}
    }
    if cancellation.is_cancelled() {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    }
}
