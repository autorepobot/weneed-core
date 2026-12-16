// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
#[cfg(any(
    feature = "transport-ws",
    feature = "transport-grpc",
    feature = "transport-xhttp"
))]
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use std::sync::Arc;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp"
))]
use std::time::Duration;
use std::time::Instant;
#[cfg(feature = "transport-xhttp")]
use tokio::io::AsyncWriteExt;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp"
))]
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;
use crate::connection_budget::StreamBudget;
use crate::native_socks_transport::NativeTcpDispatcher;
#[cfg(feature = "transport-xhttp")]
use crate::prefixed_io::PrefixedIo;
use crate::raw_server_async_session::select_establishment;
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionObserver};
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady};
use crate::socks_session::SocksSessionPolicy;
use crate::sni_router::{HandshakeDropGuard, SniRouterServices};
use crate::vmess_inbound::{
    PreparedVmessInbound, VmessDynSessionContext, handshake_read_err, observe_cancel,
};
#[cfg(any(
feature = "transport-grpc",
feature = "transport-xhttp",
feature = "transport-mkcp",
feature = "transport-quic"
))]
use crate::{TcpDispatchError, socks_session::SocksSessionError};
#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
use super::types::UdpCarrierListenerContext;
use super::types::VmessInboundTransport;
#[cfg(any(
feature = "transport-legacy-http",
feature = "transport-grpc",
feature = "transport-xhttp",
feature = "transport-mkcp",
feature = "transport-quic"
))]
use crate::{
    native_socks_transport::NativeFrontendReport,
    vmess_inbound::{VmessProtocolSessionContext, serve_vmess_protocol_io},
};
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use super::types::VmessStreamObserver;
#[cfg(feature = "transport-quic")]
use super::types::VmessQuicInbound;
#[cfg(feature = "transport-xhttp")]
use super::types::{VmessXhttpTcpMode, VmessXhttpInbound, VmessXhttpLive};

/// Shared session parameters for dispatching an outer `VMess` stream transport carrier.
pub struct VmessCarrierContext<'a, D: ?Sized, O: ?Sized> {
    pub raw_tcp_plain: bool,
    pub endpoint: crate::proxy_protocol::InboundEndpointContext,
    pub local_addr: SocketAddr,
    pub deadline: Instant,
    pub prepared: &'a PreparedVmessInbound,
    pub services: &'a SniRouterServices,
    pub dispatcher: &'a D,
    pub admitted_at: Instant,
    pub policy: SocksSessionPolicy,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a O,
    pub streams: &'a StreamBudget,
}

pub(super) struct VmessDynCarrierContext<'a> {
    raw_tcp_plain: bool,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &'a PreparedVmessInbound,
    services: &'a SniRouterServices,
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
        endpoint: Option<crate::proxy_protocol::InboundEndpointContext>,
    ) -> VmessDynSessionContext<'a> {
        VmessDynSessionContext {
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
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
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
    handshake_guard: crate::sni_router::DynHandshakeDropGuard<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let negotiated_alpn_owned = negotiated_alpn.map(<[u8]>::to_vec);
    let _ = &negotiated_alpn_owned;
    match &ctx.prepared.transport {
        VmessInboundTransport::Tcp(Some(tcp_header)) => {
            let prefixed = match select_establishment(
                crate::tcp_http_header::accept_server(carrier, tcp_header),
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
        VmessInboundTransport::Tcp(None) => {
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
        VmessInboundTransport::Ws(options) => {
            let Ok(ws_stream) = crate::ws_transport::server_upgrade(
                carrier,
                options.clone(),
                ctx.deadline,
                ctx.cancellation.clone(),
            )
            .await
            else {
                drop(handshake_guard);
                if ctx.cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, ctx.observer, ctx.admitted_at));
                }
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            };
            let endpoint = ctx.endpoint.with_resolved_http_xff(
                ctx.prepared.trusted_proxies.as_deref(),
                ws_stream.xff_headers().iter().map(String::as_bytes),
                Some((&ctx.services.log_runtime, &ctx.prepared.tag)),
            );
            let cancellation = ctx.cancellation;
            let (shared, maintenance) = crate::ws_transport::shared_with_maintenance(ws_stream);
            let mut protocol = ctx.into_protocol_ctx(false, Some(endpoint));
            protocol.response_end =
                crate::vmess_inbound::ResponseEnd::WebSocket(maintenance.peer_close());
            let serve = crate::vmess_inbound::serve_vmess_protocol_io_inner(
                Box::new(shared),
                protocol,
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
            let _retirement = maintenance.as_mut().get_mut().join_retirement().await;
            res
        }
        #[cfg(feature = "transport-httpupgrade")]
        VmessInboundTransport::HttpUpgrade(plan) => {
            let (stream, xff_headers) = match select_establishment(
                crate::http_upgrade::accept_with_xff(carrier, plan),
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
                Some((&ctx.services.log_runtime, &ctx.prepared.tag)),
            );
            crate::vmess_inbound::serve_vmess_protocol_io_inner(
                Box::new(stream),
                ctx.into_protocol_ctx(false, Some(endpoint)),
                report,
                handshake_guard,
            )
            .await
        }
        #[cfg(feature = "transport-legacy-http")]
        VmessInboundTransport::Http1(plan) | VmessInboundTransport::H2(plan) => {
            use weneed_config_adapter::LegacyHttpVersions;
            let is_ordinary_tls = matches!(
                ctx.prepared.security,
                crate::vmess_inbound::VmessInboundSecurity::Tls { .. }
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
        VmessInboundTransport::Grpc {
            options,
            limits,
            drain_budget,
        } => {
            drop(handshake_guard);
            serve_grpc_h2(carrier, options, *limits, *drain_budget, &ctx).await
        }
        #[cfg(feature = "transport-xhttp")]
        VmessInboundTransport::Xhttp(xhttp) => {
            drop(handshake_guard);
            Box::pin(serve_xhttp_tcp_dyn(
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
        VmessInboundTransport::Mkcp { .. } => {
            drop(handshake_guard);
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }
        #[cfg(feature = "transport-quic")]
        VmessInboundTransport::Quic(_) => {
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

    let max_streams = if services.max_streams_per_connection != 0 {
        services.max_streams_per_connection
    } else {
        64
    };
    let handshake = async {
        h2::server::Builder::new()
            .max_concurrent_streams(max_streams)
            .max_header_list_size(16 * 1024)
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
        crate::vmess_inbound::VmessInboundSecurity::None
    );
    let child_cancel = CancellationToken::new();
    let idle_timeout = crate::legacy_http::h2_idle_timeout(plan);
    let mut tasks = JoinSet::new();
    let graceful = loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break true,
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            req = connection.accept() => match req {
                Some(Ok((request, mut send))) => {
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
                    let body_io = crate::legacy_http::h2_stream::BodyIo::server(
                        request.into_body(),
                        send_stream,
                    );
                    let prep = prepared.clone();
                    let svc = services.clone();
                    let cancel = child_cancel.clone();
                    let st = streams.clone();
                    let admitted = Instant::now();
                    tasks.spawn(async move {
                        let obs = VmessStreamObserver::empty(&svc.registry);
                        let mut rep = AsyncRawSocksSessionReport::new_report();
                        let guard = HandshakeDropGuard(&obs);
                        let _ = serve_vmess_protocol_io(
                            body_io,
                            VmessProtocolSessionContext {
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
                            guard,
                        )
                        .await;
                    });
                }
                Some(Err(_)) | None => break false,
            },
            () = crate::legacy_http::wait_h2_idle(idle_timeout), if tasks.is_empty() && idle_timeout.is_some() => break true,
        }
    };
    child_cancel.cancel();
    if graceful {
        connection.abrupt_shutdown(h2::Reason::NO_ERROR);
        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            std::future::poll_fn(|cx| connection.poll_closed(cx)),
        )
        .await;
    }
    drop(connection);
    while tasks.join_next().await.is_some() {}
    if cancellation.is_cancelled() {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    }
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
    use crate::grpc_activity::{H2ActivityIo, H2Keepalive, H2ReadRole};
    use crate::raw_server_async_session::wait_optional_deadline;

    let endpoint = &ctx.endpoint;
    let local_addr = ctx.local_addr;
    let deadline = ctx.deadline;
    let prepared = ctx.prepared;
    let services = ctx.services;
    let policy = ctx.policy;
    let cancellation = ctx.cancellation;
    let streams = ctx.streams;

    let (io, activity) = H2ActivityIo::new(carrier, H2ReadRole::Server);
    let max_streams = if services.max_streams_per_connection > 0 {
        services.max_streams_per_connection
    } else {
        options.max_streams_per_parent
    };
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(max_streams.max(1))
        .max_header_list_size(16 * 1024)
        .max_send_buffer_size(64 * 1024);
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
                );
                let (rpc_io, control) = crate::grpc_server_session::GrpcRpcIo::new(stream);
                let prep = prepared.clone();
                let svc = services.clone();
                let st = streams.clone();
                let parent_cancel = conn_cancel.clone();
                rpcs.spawn(async move {
                    let rpc_cancel = CancellationToken::new();
                    let obs = VmessStreamObserver::empty(&svc.registry);
                    let mut rep = AsyncRawSocksSessionReport::new_report();
                    let guard = HandshakeDropGuard(&obs);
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

#[cfg(feature = "transport-xhttp")]
pub(super) async fn run_vmess_xhttp_h1(
    mut io: Box<dyn crate::hooks::BoxedAsyncIo>,
    router: Arc<crate::XhttpH1PacketApplicationRouter>,
    live: &VmessXhttpLive,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    cancellation: &CancellationToken,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let verified_peer = endpoint.verified_client();
    Box::pin(crate::xhttp_h1_server::serve_h1_connection_from_endpoint(
        &mut io,
        router,
        cancellation.clone(),
        cancellation.clone(),
        live.h1_policy,
        verified_peer,
        Some(endpoint),
    ))
    .await;
    let _ = tokio::time::timeout(
        live.drain.min(Duration::from_millis(250)),
        io.shutdown(),
    )
    .await;
    if cancellation.is_cancelled() {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    }
}

#[cfg(feature = "transport-xhttp")]
pub(super) async fn run_vmess_xhttp_h2(
    io: Box<dyn crate::hooks::BoxedAsyncIo>,
    live: &VmessXhttpLive,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    cancellation: &CancellationToken,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let legacy = live.legacy.clone();
    let res = live
        .h2
        .serve_with_connection_cancellation_and_endpoint(
            io,
            move |request| {
                let legacy = legacy.clone();
                async move { legacy.handle(request).await }
            },
            cancellation.clone(),
            live.h2.policy().cancellation_poll_interval(),
            Some(endpoint),
        )
        .await;
    if cancellation.is_cancelled() {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else if res.is_ok() {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    } else {
        Err(handshake_read_err(io::ErrorKind::ConnectionAborted))
    }
}

/// Serves one TCP stream over an initialized XHTTP inbound using negotiated ALPN or preface detection.
///
/// # Errors
///
/// Returns an `AsyncSocksSessionError` if the XHTTP runtime is uninitialized, ALPN/preface validation fails,
/// or the underlying HTTP/1.1 or HTTP/2 connection terminates with a protocol error.
#[cfg(feature = "transport-xhttp")]
pub async fn serve_xhttp_tcp<IO>(
    carrier: IO,
    xhttp: &VmessXhttpInbound,
    negotiated_alpn: Option<&[u8]>,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    Box::pin(serve_xhttp_tcp_dyn(
        Box::new(carrier),
        xhttp,
        negotiated_alpn,
        endpoint,
        deadline,
        cancellation,
    ))
    .await
}

#[cfg(feature = "transport-xhttp")]
async fn serve_xhttp_tcp_dyn(
    mut carrier: Box<dyn crate::hooks::BoxedAsyncIo>,
    xhttp: &VmessXhttpInbound,
    negotiated_alpn: Option<&[u8]>,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let live = xhttp
        .live
        .get()
        .ok_or(SocksSessionError::Dispatch(TcpDispatchError::Internal))?;

    match xhttp.tcp_mode {
        VmessXhttpTcpMode::PlainH1 => {
            let Some(router) = live.h1.as_ref() else {
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            };
            Box::pin(run_vmess_xhttp_h1(
                carrier,
                Arc::clone(router),
                live,
                endpoint,
                cancellation,
            ))
            .await
        }
        VmessXhttpTcpMode::PlainH2 => {
            run_vmess_xhttp_h2(carrier, live, endpoint, cancellation).await
        }
        VmessXhttpTcpMode::PlainBoth | VmessXhttpTcpMode::Reality => {
            let preface = async {
                if xhttp.tcp_mode == VmessXhttpTcpMode::Reality {
                    crate::xhttp_server::read_reality_preface(
                        &mut carrier,
                        negotiated_alpn,
                        xhttp.options.has_h1,
                        xhttp.options.allows_h2,
                    )
                    .await
                } else {
                    crate::xhttp_server::read_http_preface(&mut carrier).await
                }
            };
            let (is_h2, prefix) = match select_establishment(preface, Some(deadline), cancellation)
                .await
            {
                Ok(preface) => preface,
                Err(err) => {
                    if cancellation.is_cancelled() {
                        return Ok(AsyncRawSocksSessionTermination::Cancelled);
                    }
                    return Err(handshake_read_err(err.kind()));
                }
            };
            let io: Box<dyn crate::hooks::BoxedAsyncIo> = Box::new(PrefixedIo {
                io: carrier,
                prefix,
            });
            if is_h2 {
                run_vmess_xhttp_h2(io, live, endpoint, cancellation).await
            } else if let Some(router) = live.h1.as_ref() {
                Box::pin(run_vmess_xhttp_h1(
                    io,
                    Arc::clone(router),
                    live,
                    endpoint,
                    cancellation,
                ))
                .await
            } else {
                Err(handshake_read_err(io::ErrorKind::InvalidData))
            }
        }
        VmessXhttpTcpMode::Tls => match (negotiated_alpn, live.h1.as_ref()) {
            (Some(b"h2"), _) if xhttp.options.allows_h2 => {
                run_vmess_xhttp_h2(carrier, live, endpoint, cancellation).await
            }
            (Some(b"http/1.1") | None, Some(router)) => {
                Box::pin(run_vmess_xhttp_h1(
                    carrier,
                    Arc::clone(router),
                    live,
                    endpoint,
                    cancellation,
                ))
                .await
            }
            _ => Err(handshake_read_err(io::ErrorKind::InvalidData)),
        },
        VmessXhttpTcpMode::H3Only => {
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }
    }
}

#[cfg(feature = "transport-xhttp")]
pub(super) struct VmessXhttpAppConfig {
    pub local_addr: SocketAddr,
    pub handshake: Duration,
    pub drain: Duration,
    pub stop: CancellationToken,
    pub raw_observer: crate::raw_server_async_observe::RawServerAsyncObserver,
}

#[cfg(feature = "transport-xhttp")]
#[allow(
    clippy::too_many_lines,
    reason = "XHTTP application queue loop manages per-stream task lifecycle, first-byte prefetch, and drain timeouts"
)]
pub(super) async fn run_vmess_xhttp_applications(
    mut queue: tokio::sync::mpsc::Receiver<crate::xhttp_server::QueuedApplication>,
    prepared: Arc<PreparedVmessInbound>,
    services: Arc<SniRouterServices>,
    cfg: VmessXhttpAppConfig,
) {
    let VmessXhttpAppConfig {
        local_addr,
        handshake,
        drain,
        stop,
        raw_observer,
    } = cfg;
    let streams = services.resource_budgets.streams.clone();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            Some(application) = queue.recv() => {
                let crate::xhttp_server::QueuedApplication {
                    mut io,
                    admitted_at,
                    _permit: app_permit,
                    handshake: pending,
                } = application;
                let Some(deadline) = admitted_at.checked_add(handshake) else {
                    raw_observer.handshake_failure("XHTTP application deadline overflow".to_owned());
                    continue;
                };
                let prep = Arc::clone(&prepared);
                let svc = Arc::clone(&services);
                let st = streams.clone();
                let cancel = stop.clone();
                let raw_obs = raw_observer.clone();
                tasks.spawn(async move {
                    let _active_permit = app_permit;
                    let obs = VmessStreamObserver::with_xhttp_handshake(
                        &svc.registry,
                        pending,
                        Some(raw_obs),
                    );
                    let mut rep = AsyncRawSocksSessionReport::new_report();
                    let guard = HandshakeDropGuard(&obs);
                    let mut first_byte = [0u8; 1];
                    let first_read = match select_establishment(
                        tokio::io::AsyncReadExt::read(&mut io, &mut first_byte),
                        Some(deadline),
                        &cancel,
                    )
                    .await
                    {
                        Ok(n) if n > 0 => n,
                        _ => {
                            drop(guard);
                            return;
                        }
                    };
                    let peer = io.application_peer().address();
                    let endpoint = if let Some(addr) = peer {
                        crate::proxy_protocol::InboundEndpointContext::direct_tcp(local_addr, addr)
                    } else {
                        let mut ep =
                            crate::proxy_protocol::InboundEndpointContext::unix_local(local_addr, false);
                        if prep.trusted_proxies.is_some() {
                            ep.provenance =
                                crate::proxy_protocol::ClientProvenance::UnverifiedProxy;
                        }
                        ep
                    };
                    let prefixed = PrefixedIo {
                        io,
                        prefix: bytes::Bytes::copy_from_slice(
                            first_byte.get(..first_read).unwrap_or(&first_byte),
                        ),
                    };
                    let _ = serve_vmess_protocol_io(
                        prefixed,
                        VmessProtocolSessionContext {
                            raw_tcp_plain: false,
                            endpoint,
                            local_addr,
                            deadline,
                            prepared: &prep,
                            services: &svc,
                            dispatcher: svc.tcp_dispatcher.as_ref(),
                            admitted_at,
                            cancellation: &cancel,
                            observer: &obs,
                            streams: &st,
                        },
                        &mut rep,
                        guard,
                    )
                    .await;
                });
            }
        }
    }
    drop(queue);
    if tokio::time::timeout(drain, async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        raw_observer.frontend_drain_timed_out();
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

#[cfg(feature = "transport-mkcp")]
#[allow(
    clippy::too_many_lines,
    reason = "public mKCP listener entrypoint coordinates socket setup, optional TLS/mTLS handshake, and VMess session dispatch"
)]
pub async fn serve_vmess_mkcp_listener(
    std_socket: std::net::UdpSocket,
    options: crate::mkcp::Options,
    max_active_sessions: usize,
    drain: Duration,
    prepared: Arc<PreparedVmessInbound>,
    ctx: UdpCarrierListenerContext,
) {
    let UdpCarrierListenerContext {
        establishment_timeout,
        local_addr,
        services,
        listener_budget,
        access_control,
        stop,
    } = ctx;
    options.apply_udp_socket_buffers(&std_socket);
    if std_socket.set_nonblocking(true).is_err() {
        return;
    }
    let Ok(socket) = tokio::net::UdpSocket::from_std(std_socket) else {
        return;
    };
    let streams = services.resource_budgets.streams.clone();
    let budgets = Some((Arc::clone(&services.resource_budgets), listener_budget));
    let _ = crate::raw_server_async::serve_mkcp_streams_async(
        socket,
        options,
        max_active_sessions,
        drain,
        stop,
        access_control,
        budgets,
        move |stream, peer, local_stop| {
            let prep = Arc::clone(&prepared);
            let svc = Arc::clone(&services);
            let st = streams.clone();
            async move {
                let admitted_at = Instant::now();
                let Some(deadline) = admitted_at.checked_add(establishment_timeout) else {
                    return;
                };
                let obs = VmessStreamObserver::empty(&svc.registry);
                let mut rep = AsyncRawSocksSessionReport::new_report();
                let guard = HandshakeDropGuard(&obs);
                let endpoint = crate::proxy_protocol::InboundEndpointContext::direct_udp_or_detour(
                    local_addr, peer,
                );
                let tls_peer_ip = endpoint.verified_client_ip();
                let tls_local = endpoint.route_local();
                match &prep.security {
                    crate::vmess_inbound::VmessInboundSecurity::None => {
                        let _ = serve_vmess_protocol_io(
                            stream,
                            VmessProtocolSessionContext {
                                raw_tcp_plain: false,
                                endpoint,
                                local_addr,
                                deadline,
                                prepared: &prep,
                                services: &svc,
                                dispatcher: svc.tcp_dispatcher.as_ref(),
                                admitted_at,
                                cancellation: &local_stop,
                                observer: &obs,
                                streams: &st,
                            },
                            &mut rep,
                            guard,
                        )
                        .await;
                    }
                    crate::vmess_inbound::VmessInboundSecurity::Tls {
                        tls,
                        reject_unknown_sni,
                    } => {
                        let tls_endpoint = tls.endpoint();
                        let Ok(crate::raw_tls_config::AcceptServerTlsOutcome::Established(
                            tls_stream,
                        )) = Box::pin(select_establishment(
                            crate::raw_tls_config::accept_server_tls_async(
                                stream,
                                &tls_endpoint,
                                tls_peer_ip,
                                Some(tls_local.ip()),
                                Some(tls_local),
                            ),
                            Some(deadline),
                            &local_stop,
                        ))
                        .await
                        else {
                            drop(guard);
                            return;
                        };
                        let Ok(mtls_admission) =
                            tls.client_admission(tls_stream.peer_certificates())
                        else {
                            drop(guard);
                            return;
                        };
                        if *reject_unknown_sni
                            && !crate::api_runtime::sni_or_local_ip_matches_cert(
                                tls,
                                tls_stream.requested_server_name(),
                                Some(local_addr.ip()),
                            )
                        {
                            drop(guard);
                            return;
                        }
                        let (mtls_cancel, _mtls_guard) =
                            crate::tls_client_auth::bind_mtls_cancellation(
                                &local_stop,
                                &mtls_admission,
                            );
                        let _ = serve_vmess_protocol_io(
                            tls_stream,
                            VmessProtocolSessionContext {
                                raw_tcp_plain: false,
                                endpoint,
                                local_addr,
                                deadline,
                                prepared: &prep,
                                services: &svc,
                                dispatcher: svc.tcp_dispatcher.as_ref(),
                                admitted_at,
                                cancellation: &mtls_cancel,
                                observer: &obs,
                                streams: &st,
                            },
                            &mut rep,
                            guard,
                        )
                        .await;
                    }
                    crate::vmess_inbound::VmessInboundSecurity::Reality(_) => {
                        drop(guard);
                    }
                }
            }
        },
    )
    .await;
}

#[cfg(feature = "transport-quic")]
pub async fn serve_vmess_quic_listener(
    std_socket: std::net::UdpSocket,
    quic: Arc<VmessQuicInbound>,
    prepared: Arc<PreparedVmessInbound>,
    ctx: UdpCarrierListenerContext,
) {
    let UdpCarrierListenerContext {
        establishment_timeout,
        local_addr,
        services,
        listener_budget,
        access_control,
        stop,
    } = ctx;
    let Ok(config) = crate::vless_quic::server::Config::new_with_prepared_tls_and_limits(
        quic.tls.clone(),
        &quic.quic_plan,
        quic.limits,
        true,
        access_control,
        quic.general_quic,
        services.resource_budgets.quic_limits(),
        services.max_streams_per_connection,
        Some(Arc::clone(&services.resource_budgets)),
    ) else {
        return;
    };
    let config = config.with_listener_budget(listener_budget);
    let raw_observer = crate::raw_server_async_observe::RawServerAsyncObserver::new(
        quic.limits.max_active_connections(),
        quic.limits.max_pending_handshakes(),
    );
    let streams = services.resource_budgets.streams.clone();
    let _ = crate::vless_quic::server::serve_accepted_streams(
        std_socket,
        config,
        quic.limits,
        quic.drain_budget,
        stop,
        raw_observer,
        move |stream, peer, permits, admitted_at, cancel| {
            let prep = Arc::clone(&prepared);
            let svc = Arc::clone(&services);
            let st = streams.clone();
            async move {
                let Some(deadline) = admitted_at.checked_add(establishment_timeout) else {
                    return;
                };
                let obs = VmessStreamObserver::with_permits(&svc.registry, permits);
                let mut rep = AsyncRawSocksSessionReport::new_report();
                let guard = HandshakeDropGuard(&obs);
                let endpoint = crate::proxy_protocol::InboundEndpointContext::direct_udp_or_detour(
                    local_addr, peer,
                );
                let _ = serve_vmess_protocol_io(
                    stream,
                    VmessProtocolSessionContext {
                        raw_tcp_plain: false,
                        endpoint,
                        local_addr,
                        deadline,
                        prepared: &prep,
                        services: &svc,
                        dispatcher: svc.tcp_dispatcher.as_ref(),
                        admitted_at,
                        cancellation: &cancel,
                        observer: &obs,
                        streams: &st,
                    },
                    &mut rep,
                    guard,
                )
                .await;
            }
        },
    )
    .await;
}
