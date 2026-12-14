// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "transport-grpc")]
use std::io;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp"
))]
use std::net::SocketAddr;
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
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-mkcp"
))]
use std::time::Instant;

#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp"
))]
use bytes::Bytes;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(feature = "transport-xhttp")]
use tokio::io::AsyncReadExt;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp"
))]
use tokio::task::JoinSet;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp"
))]
use weneed_reality_server_flight::CancellationToken;

#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
use crate::connection_budget::StreamBudget;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use crate::native_socks_transport::NativeFrontendReport;
#[cfg(feature = "transport-xhttp")]
use crate::prefixed_io::PrefixedIo;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use crate::proxy_protocol::InboundEndpointContext;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp"
))]
use crate::raw_server_async_session::select_establishment;
#[cfg(feature = "transport-mkcp")]
use crate::raw_tls_config::{AcceptServerTlsOutcome, accept_server_tls_async};
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use crate::sni_router::HandshakeDropGuard;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp"
))]
use crate::sni_router::SniRouterServices;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
use crate::socks_async_session::AsyncSocksSessionError;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
use crate::socks_raw_async_session::AsyncRawSocksSessionTermination;
#[cfg(feature = "transport-grpc")]
use crate::socks_session::SocksSessionError;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
use crate::socks_session::SocksSessionPolicy;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-xhttp",
    feature = "transport-mkcp"
))]
use crate::vmess_inbound::VmessInboundSecurity;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
use crate::vmess_inbound::handshake_read_err;
#[cfg(feature = "transport-xhttp")]
use crate::vmess_inbound_transports::VmessInboundTransport;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use crate::vmess_inbound_transports::VmessStreamObserver;
#[cfg(feature = "transport-grpc")]
use crate::TcpDispatchError;

#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use super::listener::PreparedVlessInbound;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use super::protocol_tcp::{VlessCarrierMeta, VlessSessionContext, serve_vless_protocol_io};

#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
pub(super) struct VlessH2CarrierContext<'a> {
    pub outer_is_tls13_or_reality: bool,
    pub conn_sni: &'a str,
    pub conn_alpn: &'a str,
    pub endpoint: InboundEndpointContext,
    pub local_addr: SocketAddr,
    pub deadline: Instant,
    pub prepared: &'a PreparedVlessInbound,
    pub services: &'a SniRouterServices,
    pub policy: SocksSessionPolicy,
    pub cancellation: &'a CancellationToken,
    pub streams: &'a StreamBudget,
}

#[cfg(feature = "transport-xhttp")]
pub struct VlessXhttpAppConfig {
    pub local_addr: SocketAddr,
    pub handshake: Duration,
    pub drain: Duration,
    pub stop: CancellationToken,
    pub raw_observer: crate::raw_server_async_observe::RawServerAsyncObserver,
}

#[cfg(feature = "transport-legacy-http")]
#[allow(
    clippy::too_many_lines,
    reason = "Legacy HTTP/2 carrier keeps handshake, per-stream accept loop, idle shutdown, and task drain in one owner"
)]
pub(super) async fn serve_vless_legacy_h2<IO>(
    carrier: IO,
    plan: &weneed_config_adapter::LegacyHttpPlan,
    ctx: VlessH2CarrierContext<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use http::{Response, StatusCode};

    let VlessH2CarrierContext {
        outer_is_tls13_or_reality,
        conn_sni,
        conn_alpn,
        endpoint,
        local_addr,
        deadline,
        prepared,
        services,
        policy,
        cancellation,
        streams,
    } = ctx;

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
    let is_plain_security = matches!(prepared.security, VmessInboundSecurity::None);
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
                    let sni = conn_sni.to_owned();
                    let alpn = conn_alpn.to_owned();
                    let admitted = Instant::now();
                    tasks.spawn(async move {
                        let obs = VmessStreamObserver::empty(&svc.registry);
                        let mut rep = AsyncRawSocksSessionReport::new_report();
                        let guard = HandshakeDropGuard(&obs);
                        let _ = serve_vless_protocol_io(
                            body_io,
                            VlessCarrierMeta {
                                outer_is_tls13_or_reality,
                                reality_direct: None,
                                conn_sni: sni,
                                conn_alpn: alpn,
                                endpoint: stream_endpoint,
                            },
                            VlessSessionContext {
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
    reason = "gRPC H2 carrier keeps handshake, keepalive loop, RPC spawn, and bounded drain in one owner"
)]
pub(super) async fn serve_vless_grpc_h2<IO>(
    carrier: IO,
    parent_id: usize,
    options: &crate::grpc_server::GrpcServerOptions,
    limits: crate::plain_vless_server::PlainVlessServerPolicy,
    drain_budget: Duration,
    ctx: VlessH2CarrierContext<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use std::future::poll_fn;
    use crate::grpc_activity::{H2ActivityIo, H2Keepalive, H2ReadRole};
    use crate::raw_server_async_session::wait_optional_deadline;

    let VlessH2CarrierContext {
        outer_is_tls13_or_reality,
        conn_sni,
        conn_alpn,
        endpoint,
        local_addr,
        deadline,
        prepared,
        services,
        policy,
        cancellation,
        streams,
    } = ctx;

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
    let grpc = &prepared.state.grpc;
    let raw = &prepared.state.raw;
    let Some(capacity) = prepared.state.rpc_capacity.as_ref() else {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
    };
    let mut rpcs = capacity.tasks();

    loop {
        tokio::select! {
            biased;
            joined = rpcs.join_next(), if !rpcs.is_empty() => { if let Some(joined) = joined { grpc.rpc_joined(joined, raw); } }
            () = cancellation.cancelled() => {
                connection.graceful_shutdown();
                break;
            }
            event = poll_fn(|cx| keepalive.poll_event(cx, true)) => {
                if let Err(error) = grpc.keepalive(event) {
                    raw.relay_failure(error.to_string());
                    break;
                }
            }
            incoming = connection.accept() => {
                let Some(Ok((request, mut response))) = incoming else {
                    break;
                };
                grpc.request(parent_id, request.body().stream_id().as_u32());
                let started = Instant::now();
                let (mode, rpc_deadline) = match crate::grpc_server::request_specification(&request, options, started) {
                    Ok(spec) => spec,
                    Err(status) => {
                        crate::grpc_server::reject(&mut response, status, grpc);
                        continue;
                    }
                };
                let Some(mut stream_dl) = started.checked_add(rpc_budget) else {
                    crate::grpc_server::reject(&mut response, 4, grpc);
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
                let Some(queued) = capacity.queue(grpc) else {
                    crate::grpc_server::reject(&mut response, 8, grpc);
                    continue;
                };
                let guard = grpc.rpc_started(raw);
                let capacity = capacity.clone();
                let prep = prepared.clone();
                let svc = services.clone();
                let st = streams.clone();
                let sni = conn_sni.to_owned();
                let alpn = conn_alpn.to_owned();
                let parent_cancel = conn_cancel.clone();
                rpcs.spawn(async move {
                    let _task = guard;
                    let Some(permits) = queued.admit(&mut response, &capacity, &prep.state.raw, stream_dl, &parent_cancel).await else {
                        return;
                    };
                    let mut headers = http::Response::new(());
                    headers.headers_mut().insert(
                        http::header::CONTENT_TYPE,
                        http::header::HeaderValue::from_static("application/grpc"),
                    );
                    let Ok(send) = response.send_response(headers, false) else {
                        return;
                    };
                    let stream = crate::grpc_transport::GrpcStream::server(
                        request.into_body(),
                        send,
                        mode,
                        rpc_deadline,
                    );
                    let (rpc_io, control) = crate::grpc_server_session::GrpcRpcIo::new(stream);
                    let rpc_cancel = CancellationToken::new();
                    let obs = VmessStreamObserver::with_permits(&svc.registry, permits);
                    let mut rep = AsyncRawSocksSessionReport::new_report();
                    let guard = HandshakeDropGuard(&obs);
                    let sess = serve_vless_protocol_io(
                        rpc_io,
                        VlessCarrierMeta {
                            outer_is_tls13_or_reality,
                            reality_direct: None,
                            conn_sni: sni,
                            conn_alpn: alpn,
                            endpoint: rpc_endpoint,
                        },
                        VlessSessionContext {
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
                        reset = poll_fn(|cx| control.poll_reset(cx)) => {
                            prep.state.raw.relay_failure(format!("gRPC peer reset: {reset:?}"));
                            rpc_cancel.cancel();
                            control.cancel();
                            let _ = sess.await;
                        }
                        () = wait_optional_deadline(rpc_deadline) => {
                            prep.state.raw.relay_failure("gRPC total RPC deadline expired".into());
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
                    prep.state.grpc.completed(&control);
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
                joined = rpcs.join_next() => { if let Some(joined) = joined { grpc.rpc_joined(joined, raw); } }
                _ = poll_fn(|cx| connection.poll_closed(cx)), if !closed => { closed = true; }
            }
        }
    };
    if tokio::time::timeout(drain_budget, drain).await.is_err() {
        rpcs.abort_all();
        raw.frontend_drain_timed_out();
        while let Some(joined) = rpcs.join_next().await { grpc.rpc_joined(joined, raw); }
    }
    if cancellation.is_cancelled() {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    }
}

#[cfg(feature = "transport-xhttp")]
#[allow(
    clippy::too_many_lines,
    reason = "Public XHTTP application pump owns queue intake, per-stream dispatch, and bounded drain"
)]
pub async fn run_vless_xhttp_applications(
    mut queue: tokio::sync::mpsc::Receiver<crate::xhttp_server::QueuedApplication>,
    prepared: Arc<PreparedVlessInbound>,
    services: Arc<SniRouterServices>,
    config: VlessXhttpAppConfig,
) {
    let VlessXhttpAppConfig {
        local_addr,
        handshake,
        drain,
        stop,
        raw_observer,
    } = config;
    let streams = services.resource_budgets.streams.clone();
    let mut tasks = JoinSet::new();
    let xhttp_tls13 = match (&prepared.security, &prepared.transport) {
        (VmessInboundSecurity::Reality(_), _) => true,
        (VmessInboundSecurity::None, VmessInboundTransport::Xhttp(xhttp)) => {
            #[cfg(feature = "transport-xhttp-h3")]
            {
                xhttp.h3_config.is_some()
            }
            #[cfg(not(feature = "transport-xhttp-h3"))]
            {
                let _ = xhttp;
                false
            }
        }
        _ => false,
    };
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            Some(application) = queue.recv() => {
                let crate::xhttp_server::QueuedApplication {
                    mut io,
                    admitted_at,
                    _permit: active_permit,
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
                tasks.spawn(async move {
                    let _active_permit = active_permit;
                    let obs = VmessStreamObserver::with_xhttp_handshake(
                        &svc.registry,
                        pending,
                        None,
                    );
                    let mut rep = AsyncRawSocksSessionReport::new_report();
                    let guard = HandshakeDropGuard(&obs);
                    let mut first_byte = [0u8; 1];
                    let first_read = match select_establishment(
                        io.read(&mut first_byte),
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
                        InboundEndpointContext::direct_tcp(local_addr, addr)
                    } else {
                        let mut ep = InboundEndpointContext::unix_local(local_addr, false);
                        if prep.trusted_proxies.is_some() {
                            ep.provenance =
                                crate::proxy_protocol::ClientProvenance::UnverifiedProxy;
                        }
                        ep
                    };
                    let prefixed = PrefixedIo {
                        io,
                        prefix: Bytes::copy_from_slice(
                            first_byte.get(..first_read).unwrap_or(&first_byte),
                        ),
                    };
                    let _ = serve_vless_protocol_io(
                        prefixed,
                        VlessCarrierMeta {
                            outer_is_tls13_or_reality: xhttp_tls13,
                            reality_direct: None,
                            conn_sni: String::new(),
                            conn_alpn: String::new(),
                            endpoint,
                        },
                        VlessSessionContext {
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
    reason = "Public mKCP listener entrypoint drives per-stream None/TLS dispatch"
)]
pub async fn serve_vless_mkcp_listener(
    std_socket: std::net::UdpSocket,
    options: crate::mkcp::Options,
    max_active_sessions: usize,
    drain: Duration,
    prepared: Arc<PreparedVlessInbound>,
    ctx: crate::vmess_inbound_transports::UdpCarrierListenerContext,
) {
    let crate::vmess_inbound_transports::UdpCarrierListenerContext {
        establishment_timeout,
        local_addr,
        services,
        listener_budget,
        access_control,
        stop,
    } = ctx;
    let _lease = prepared.state.listener();
    options.apply_udp_socket_buffers(&std_socket);
    if std_socket.set_nonblocking(true).is_err() {
        return;
    }
    let Ok(socket) = tokio::net::UdpSocket::from_std(std_socket) else {
        return;
    };
    let streams = services.resource_budgets.streams.clone();
    let budgets = Some((Arc::clone(&services.resource_budgets), listener_budget));
    let state = prepared.state.clone();
    let failure = crate::raw_server_async::serve_mkcp_streams_async(
        socket,
        options,
        max_active_sessions,
        drain,
        stop,
        access_control,
        budgets,
        move |stream, peer, local_stop| {
            prepared.state.raw.connection_accepted();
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
                let endpoint = InboundEndpointContext::direct_udp_or_detour(local_addr, peer);
                let tls_peer_ip = endpoint.verified_client_ip();
                let tls_local = endpoint.route_local();
                match &prep.security {
                    VmessInboundSecurity::None => {
                        let _ = serve_vless_protocol_io(
                            stream,
                            VlessCarrierMeta {
                                outer_is_tls13_or_reality: false,
                                reality_direct: None,
                                conn_sni: String::new(),
                                conn_alpn: String::new(),
                                endpoint,
                            },
                            VlessSessionContext {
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
                    VmessInboundSecurity::Tls {
                        tls,
                        reject_unknown_sni,
                    } => {
                        let tls_endpoint = tls.endpoint();
                        let Ok(AcceptServerTlsOutcome::Established(tls_stream)) =
                            Box::pin(select_establishment(
                                accept_server_tls_async(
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
                        let outer_is_tls13 = tls_stream.negotiated_protocol_version()
                            == Some(rustls::ProtocolVersion::TLSv1_3);
                        let conn_sni = tls_stream
                            .requested_server_name()
                            .unwrap_or_default()
                            .to_owned();
                        let conn_alpn = tls_stream
                            .negotiated_server_alpn()
                            .map_or_else(String::new, |raw| {
                                String::from_utf8_lossy(raw).into_owned()
                            });
                        let _ = serve_vless_protocol_io(
                            tls_stream,
                            VlessCarrierMeta {
                                outer_is_tls13_or_reality: outer_is_tls13,
                                reality_direct: None,
                                conn_sni,
                                conn_alpn,
                                endpoint,
                            },
                            VlessSessionContext {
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
                    VmessInboundSecurity::Reality(_) => {
                        drop(guard);
                    }
                }
            }
        },
    )
    .await;
    if failure.is_some() { state.raw.accept_failed(); }
}

#[cfg(feature = "transport-quic")]
pub async fn serve_vless_quic_listener(
    std_socket: std::net::UdpSocket,
    quic: Arc<crate::vmess_inbound_transports::VmessQuicInbound>,
    prepared: Arc<PreparedVlessInbound>,
    ctx: crate::vmess_inbound_transports::UdpCarrierListenerContext,
) {
    let crate::vmess_inbound_transports::UdpCarrierListenerContext {
        establishment_timeout,
        local_addr,
        services,
        listener_budget,
        access_control,
        stop,
    } = ctx;
    let state = prepared.state.clone();
    let _lease = state.listener();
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
        state.raw.accept_failed();
        return;
    };
    let config = config.with_listener_budget(listener_budget);
    let monitor = config.monitor();
    let raw_observer = state.raw.clone();
    let streams = services.resource_budgets.streams.clone();
    let failure = crate::vless_quic::server::serve_accepted_streams(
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
                let endpoint = InboundEndpointContext::direct_udp_or_detour(local_addr, peer);
                let _ = serve_vless_protocol_io(
                    stream,
                    VlessCarrierMeta {
                        outer_is_tls13_or_reality: true,
                        reality_direct: None,
                        conn_sni: String::new(),
                        conn_alpn: String::new(),
                        endpoint,
                    },
                    VlessSessionContext {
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
    if failure.is_some() { state.raw.accept_failed(); }
    let terminal = monitor();
    let mut total = state.quic.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    total.include_pool(terminal);
    total.streams += terminal.streams;
    total.streams_opened += terminal.streams_opened;
    total.workers_started += terminal.workers_started;
    total.workers_joined += terminal.workers_joined;
    total.worker_budget_exceeded |= terminal.worker_budget_exceeded;
    total.last_local_port = terminal.last_local_port;
    total.h3_driver_failures += terminal.h3_driver_failures;
}

