// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "transport-mkcp")]
use std::collections::HashMap;
#[cfg(any(feature = "transport-quic", feature = "transport-mkcp"))]
use std::io;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-mkcp"
))]
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp"
))]
use std::time::Duration;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-mkcp"
))]
use std::time::Instant;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
use bytes::Bytes;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp"
))]
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(feature = "transport-xhttp")]
use tokio::io::AsyncWriteExt;
#[cfg(feature = "transport-mkcp")]
use tokio::sync::mpsc;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-mkcp"
))]
use tokio::task::JoinSet;
#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
use weneed_config_adapter::InboundAccessControl;
use weneed_reality_server_flight::CancellationToken;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use crate::{
    connection_budget::StreamBudget, native_socks_transport::NativeFrontendReport,
    sni_router::SniRouterServices, socks_raw_async_session::AsyncRawSocksSessionReport,
};
#[cfg(feature = "transport-quic")]
use crate::raw_server_async_observe::RawServerAsyncObserver;
#[cfg(feature = "transport-mkcp")]
use crate::raw_server_async_session::select_establishment;
#[cfg(feature = "transport-mkcp")]
use crate::raw_tls_config::{AcceptServerTlsOutcome, accept_server_tls_async};
#[cfg(feature = "transport-xhttp")]
use super::prepare::ShadowsocksXhttpRuntime;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use super::{
    carriers::RegisteredShadowsocksObserver, prepare::PreparedShadowsocksInbound,
    wire_tcp::serve_shadowsocks_wire_io,
};
#[cfg(any(feature = "transport-quic", feature = "transport-mkcp", feature = "transport-legacy-http"))]
use super::prepare::ShadowsocksInboundSecurity;
#[cfg(any(feature = "transport-quic", feature = "transport-mkcp", feature = "transport-legacy-http"))]
use super::prepare::ShadowsocksInboundCarrier;
#[cfg(feature = "transport-grpc")]
use super::prepare::ShadowsocksGrpcConfig;

#[cfg(feature = "transport-legacy-http")]
#[allow(
    clippy::too_many_arguments,
    reason = "internal H2 carrier loop receives unpacked inbound session context"
)]
pub(super) async fn run_shadowsocks_legacy_http_h2<IO>(
    io: IO,
    conn_sni: String,
    conn_alpn: String,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    prepared: &Arc<PreparedShadowsocksInbound>,
    services: &Arc<SniRouterServices>,
    streams: &StreamBudget,
    cancellation: &CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ShadowsocksInboundCarrier::LegacyHttp(http_plan) = &prepared.carrier else {
        return;
    };
    let mut builder = h2::server::Builder::new();
    builder.initial_window_size(256 * 1024);
    builder.initial_connection_window_size(512 * 1024);
    let Ok(mut connection) = builder.handshake::<_, Bytes>(io).await else {
        return;
    };
    let active = Arc::new(tokio::sync::Semaphore::new(
        prepared.limits.max_active_connections().max(1),
    ));
    let idle_timeout = crate::legacy_http::h2_idle_timeout(http_plan);
    let is_plain_security = matches!(prepared.security, ShadowsocksInboundSecurity::None);
    let mut tasks = JoinSet::new();
    let local_stop = CancellationToken::new();
    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            () = local_stop.cancelled() => break,
            joined = tasks.join_next(), if !tasks.is_empty() => { let _ = joined; }
            accepted = connection.accept() => {
                let Some(Ok((request, mut send))) = accepted else { break };
                let status = crate::legacy_http::validate_h2_request(
                    http_plan,
                    &request,
                    is_plain_security,
                );
                if status != http::StatusCode::OK {
                    let mut headers = http::Response::new(());
                    *headers.status_mut() = status;
                    let _ = send.send_response(headers, true);
                    continue;
                }
                let Ok(permit) = Arc::clone(&active).try_acquire_owned() else {
                    send.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                };
                let stream_endpoint = endpoint.with_resolved_header_map_xff(
                    prepared.trusted_proxies.as_deref(),
                    request.headers(),
                    Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
                );
                let headers = crate::legacy_http::build_h2_ok_response(http_plan);
                let Ok(send_stream) = send.send_response(headers, false) else {
                    continue;
                };
                let body_io = crate::legacy_http::h2_stream::BodyIo::server(
                    request.into_body(),
                    send_stream,
                );
                let prep = Arc::clone(prepared);
                let svcs = Arc::clone(services);
                let st = streams.clone();
                let cancel = cancellation.clone();
                let _ = (&conn_sni, &conn_alpn);
                let hs = prepared.establishment_timeout;
                tasks.spawn(async move {
                    let _permit = permit;
                    let now = Instant::now();
                    let Some(deadline) = now.checked_add(hs) else { return };
                    let obs = RegisteredShadowsocksObserver(
                        crate::outbound_mux_pool::MuxRegistryGuard::register(&svcs.registry),
                    );
                    let mut rep = AsyncRawSocksSessionReport::new_report();
                    let _ = Box::pin(serve_shadowsocks_wire_io(
                        body_io,
                        false,
                        None,
                        stream_endpoint,
                        local_addr,
                        deadline,
                        &prep,
                        &svcs,
                        svcs.tcp_dispatcher.as_ref(),
                        now,
                        &cancel,
                        &obs,
                        &st,
                        &mut rep,
                        None,
                    ))
                    .await;
                });
            }
            () = crate::legacy_http::wait_h2_idle(idle_timeout), if tasks.is_empty() && idle_timeout.is_some() => break,
        }
    }
    local_stop.cancel();
    connection.abrupt_shutdown(h2::Reason::NO_ERROR);
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        std::future::poll_fn(|cx| connection.poll_closed(cx)),
    )
    .await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[cfg(feature = "transport-grpc")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "internal gRPC H2 carrier loop keeps keepalive, timeout, and stream spawn handling cohesive"
)]
pub(super) async fn run_shadowsocks_grpc_h2<IO>(
    io: IO,
    grpc_cfg: &ShadowsocksGrpcConfig,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    prepared: &Arc<PreparedShadowsocksInbound>,
    services: &Arc<SniRouterServices>,
    streams: &StreamBudget,
    cancellation: &CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (act_io, activity) =
        crate::grpc_activity::H2ActivityIo::new(io, crate::grpc_activity::H2ReadRole::Server);
    let max_streams = if services.max_streams_per_connection > 0 {
        services.max_streams_per_connection
    } else {
        grpc_cfg.max_streams_per_parent
    };
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(max_streams.max(1));
    builder.initial_window_size(256 * 1024);
    builder.initial_connection_window_size(512 * 1024);
    let Ok(mut connection) = builder.handshake::<_, Bytes>(act_io).await else {
        return;
    };
    let Some(ping) = connection.ping_pong() else {
        return;
    };
    let Ok(mut keepalive) = crate::grpc_activity::H2Keepalive::new(
        ping,
        activity,
        grpc_cfg.keepalive,
        grpc_cfg.ping_timeout,
    ) else {
        return;
    };
    let active = Arc::new(tokio::sync::Semaphore::new(
        prepared.limits.max_active_connections().max(1),
    ));
    let mut tasks = JoinSet::new();
    let local_stop = CancellationToken::new();
    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            () = local_stop.cancelled() => break,
            joined = tasks.join_next(), if !tasks.is_empty() => { let _ = joined; }
            event = std::future::poll_fn(|cx| keepalive.poll_event(cx, true)) => {
                if event.is_err() {
                    break;
                }
            }
            accepted = connection.accept() => {
                let Some(Ok((request, mut send))) = accepted else { break };
                let Some(mode) = (if request.method() == http::Method::POST {
                    grpc_cfg.mode(request.uri().path())
                } else {
                    None
                }) else {
                    let mut resp = http::Response::new(());
                    *resp.status_mut() = http::StatusCode::NOT_FOUND;
                    let _ = send.send_response(resp, true);
                    continue;
                };
                if crate::grpc_wire::validate_grpc_headers(request.headers()).is_err() {
                    let mut resp = http::Response::new(());
                    *resp.status_mut() = http::StatusCode::BAD_REQUEST;
                    let _ = send.send_response(resp, true);
                    continue;
                }
                let mut stream_budget = prepared.establishment_timeout;
                let mut rpc_deadline = None;
                if let Some(val) = request.headers().get("grpc-timeout")
                    && let Ok(dur) = crate::grpc_wire::decode_timeout(val.as_bytes())
                {
                    stream_budget = stream_budget.min(dur);
                    rpc_deadline = Instant::now().checked_add(dur);
                }
                let Ok(permit) = Arc::clone(&active).try_acquire_owned() else {
                    send.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                };
                let rpc_endpoint = endpoint.with_resolved_header_map_xff(
                    prepared.trusted_proxies.as_deref(),
                    request.headers(),
                    Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
                );
                let mut resp = http::Response::new(());
                *resp.status_mut() = http::StatusCode::OK;
                resp.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/grpc"),
                );
                let Ok(send_stream) = send.send_response(resp, false) else {
                    continue;
                };
                let grpc_stream = crate::grpc_transport::GrpcStream::server(
                    request.into_body(),
                    send_stream,
                    mode,
                    rpc_deadline,
                );
                let (rpc_io, rpc_ctrl) = crate::grpc_server_session::GrpcRpcIo::new(grpc_stream);
                let prep = Arc::clone(prepared);
                let svcs = Arc::clone(services);
                let st = streams.clone();
                let rpc_cancel = CancellationToken::new();
                let parent_cancel = cancellation.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let now = Instant::now();
                    let Some(deadline) = now.checked_add(stream_budget) else { return };
                    let obs = RegisteredShadowsocksObserver(
                        crate::outbound_mux_pool::MuxRegistryGuard::register(&svcs.registry),
                    );
                    let mut report = AsyncRawSocksSessionReport::new_report();
                    let fut = serve_shadowsocks_wire_io(
                        rpc_io,
                        false,
                        None,
                        rpc_endpoint,
                        local_addr,
                        deadline,
                        &prep,
                        &svcs,
                        svcs.tcp_dispatcher.as_ref(),
                        now,
                        &rpc_cancel,
                        &obs,
                        &st,
                        &mut report,
                        None,
                    );
                    tokio::pin!(fut);
                    tokio::select! {
                        biased;
                        _ = &mut fut => {},
                        _ = std::future::poll_fn(|cx| rpc_ctrl.poll_reset(cx)) => {
                            rpc_cancel.cancel();
                            rpc_ctrl.cancel();
                            let _ = fut.await;
                        }
                        () = parent_cancel.cancelled() => {
                            rpc_cancel.cancel();
                            rpc_ctrl.cancel();
                            let _ = fut.await;
                        }
                    }
                });
            }
        }
    }
    local_stop.cancel();
    connection.abrupt_shutdown(h2::Reason::NO_ERROR);
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        std::future::poll_fn(|cx| connection.poll_closed(cx)),
    )
    .await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[cfg(feature = "transport-xhttp")]
pub(super) async fn run_shadowsocks_xhttp_h1<IO>(
    mut io: IO,
    rt: &ShadowsocksXhttpRuntime,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    cancellation: &CancellationToken,
    drain: Duration,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Some(router) = rt.h1.as_ref() else {
        return;
    };
    let peer = endpoint.verified_client();
    Box::pin(crate::xhttp_h1_server::serve_h1_connection_from_endpoint(
        &mut io,
        Arc::clone(router),
        cancellation.clone(),
        cancellation.clone(),
        rt.h1_policy,
        peer,
        Some(endpoint),
    ))
    .await;
    let _ = tokio::time::timeout(drain.min(Duration::from_millis(250)), io.shutdown()).await;
}

#[cfg(feature = "transport-xhttp")]
pub(super) async fn run_shadowsocks_xhttp_h2<IO>(
    io: IO,
    rt: &ShadowsocksXhttpRuntime,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    cancellation: &CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let legacy = rt.legacy.clone();
    let _ = rt
        .h2
        .serve_with_connection_cancellation_and_endpoint(
            io,
            move |request| {
                let legacy = legacy.clone();
                async move { legacy.handle(request).await }
            },
            cancellation.clone(),
            rt.h2.policy().cancellation_poll_interval(),
            Some(endpoint),
        )
        .await;
}

/// Runs a QUIC UDP carrier listener for `shadowsocks` inbound.
///
/// # Errors
/// Returns an `io::Error` if the carrier/security configuration is incompatible, socket setup
/// fails, or the QUIC listener exits with an I/O error.
#[cfg(feature = "transport-quic")]
#[allow(
    clippy::too_many_arguments,
    reason = "public QUIC listener entry point preserves flat runtime parameters for inbound launcher callers"
)]
pub async fn run_shadowsocks_quic_listener(
    std_sock: std::net::UdpSocket,
    access_control: Option<Arc<InboundAccessControl>>,
    prepared: Arc<PreparedShadowsocksInbound>,
    services: Arc<SniRouterServices>,
    listener_budget: Arc<crate::connection_budget::ConnectionBudget>,
    streams: StreamBudget,
    migration: bool,
    parent: CancellationToken,
    stop: CancellationToken,
) -> io::Result<()> {
    let ShadowsocksInboundCarrier::Quic(quic_plan) = &prepared.carrier else {
        return Err(io::Error::other("expected Shadowsocks QUIC inbound carrier"));
    };
    let ShadowsocksInboundSecurity::Tls { tls, .. } = &prepared.security else {
        return Err(io::Error::other("Shadowsocks QUIC inbound requires TLS security"));
    };
    let cfg = crate::vless_quic::server::Config::new_with_prepared_tls_and_limits(
        tls.clone(),
        quic_plan,
        prepared.limits,
        migration,
        access_control,
        prepared.quic_general,
        services.resource_budgets.quic_limits(),
        services.max_streams_per_connection,
        Some(Arc::clone(&services.resource_budgets)),
    )
    .map_err(|err| io::Error::other(format!("Shadowsocks QUIC server config error: {err:?}")))?
    .with_listener_budget(listener_budget);
    let local_addr = std_sock.local_addr()?;
    std_sock.set_nonblocking(true)?;
    let observer = RawServerAsyncObserver::new(
        prepared.limits.max_active_connections(),
        prepared.limits.max_pending_handshakes(),
    );
    let combined_stop = CancellationToken::new();
    let p_cancel = parent.clone();
    let s_cancel = stop.clone();
    let comb_clone = combined_stop.clone();
    tokio::spawn(async move {
        tokio::select! {
            () = p_cancel.cancelled() => comb_clone.cancel(),
            () = s_cancel.cancelled() => comb_clone.cancel(),
            () = comb_clone.cancelled() => {}
        }
    });
    let res = crate::vless_quic::server::serve_async_with_handler(
        std_sock,
        cfg,
        prepared.limits,
        prepared.shutdown_timeout,
        combined_stop.clone(),
        observer,
        move |stream, peer, permits, admitted_at, limits, _drain, cancel, _obs| {
            let prep = Arc::clone(&prepared);
            let svcs = Arc::clone(&services);
            let st = streams.clone();
            async move {
                let mut permits = permits;
                permits.release_handshake();
                let hs = limits
                    .handshake_timeout()
                    .unwrap_or_else(|| prep.establishment_timeout);
                let Some(deadline) = admitted_at.checked_add(hs) else {
                    return;
                };
                let obs = RegisteredShadowsocksObserver(
                    crate::outbound_mux_pool::MuxRegistryGuard::register(&svcs.registry),
                );
                let mut rep = AsyncRawSocksSessionReport::new_report();
                let endpoint =
                    crate::proxy_protocol::InboundEndpointContext::direct_udp_or_detour(
                        local_addr, peer,
                    );
                let _ = Box::pin(serve_shadowsocks_wire_io(
                    stream,
                    false,
                    None,
                    endpoint,
                    local_addr,
                    deadline,
                    &prep,
                    &svcs,
                    svcs.tcp_dispatcher.as_ref(),
                    admitted_at,
                    &cancel,
                    &obs,
                    &st,
                    &mut rep,
                    None,
                ))
                .await;
            }
        },
    )
    .await;
    combined_stop.cancel();
    if let Some(err) = res {
        return Err(err);
    }
    Ok(())
}

/// Runs an mKCP UDP carrier listener for `shadowsocks` inbound.
///
/// # Errors
/// Returns an `io::Error` if the carrier is not mKCP, UDP socket setup fails, or receiving
/// datagrams fails with a fatal socket error.
#[cfg(feature = "transport-mkcp")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "public mKCP listener entry point preserves flat runtime parameters and keeps datagram demux loop cohesive"
)]
pub async fn run_shadowsocks_mkcp_listener(
    std_sock: std::net::UdpSocket,
    access_control: Option<Arc<InboundAccessControl>>,
    prepared: Arc<PreparedShadowsocksInbound>,
    services: Arc<SniRouterServices>,
    listener_budget: Arc<crate::connection_budget::ConnectionBudget>,
    streams: StreamBudget,
    parent: CancellationToken,
    stop: CancellationToken,
) -> io::Result<()> {
    const PACKETS_PER_SESSION: usize = 64;
    let ShadowsocksInboundCarrier::Mkcp(options) = &prepared.carrier else {
        return Err(io::Error::other("expected Shadowsocks mKCP inbound carrier"));
    };
    let local_addr = std_sock.local_addr()?;
    options.apply_udp_socket_buffers(&std_sock);
    std_sock.set_nonblocking(true)?;
    let listener = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
    let active = Arc::new(tokio::sync::Semaphore::new(
        prepared.limits.max_active_connections(),
    ));
    let handshakes = Arc::new(tokio::sync::Semaphore::new(
        prepared.limits.max_pending_handshakes(),
    ));
    let mut tasks = JoinSet::new();
    let mut sessions = HashMap::<(SocketAddr, u16), mpsc::Sender<crate::mkcp::Packet>>::new();
    let mut buffer = vec![0u8; crate::mkcp::MAX_UDP_DATAGRAM];

    loop {
        tokio::select! {
            biased;
            () = parent.cancelled() => break,
            () = stop.cancelled() => break,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                let _ = joined;
                sessions.retain(|_, tx| !tx.is_closed());
            }
            received = listener.recv_from(&mut buffer) => {
                let (len, peer) = match received {
                    Ok(v) => v,
                    Err(err) if matches!(err.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused) => continue,
                    Err(err) => return Err(err),
                };
                let eff_peer_ip = crate::proxy_protocol::effective_udp_peer_ip(local_addr, peer);
                if access_control
                    .as_ref()
                    .is_some_and(|acl| !eff_peer_ip.is_some_and(|ip| acl.allows(ip)))
                {
                    continue;
                }
                let Some(datagram) = buffer.get_mut(..len) else {
                    continue;
                };
                let Some(packet) = options.codec.decode(datagram) else {
                    continue;
                };
                let key = (peer, packet.conversation);
                if let Some(sender) = sessions.get(&key) {
                    let _ = sender.try_send(packet);
                    continue;
                }
                if !packet.starts_stream() || tasks.len() >= prepared.limits.max_active_connections() {
                    continue;
                }
                let (Ok(active_permit), Ok(hs_permit)) = (
                    Arc::clone(&active).try_acquire_owned(),
                    Arc::clone(&handshakes).try_acquire_owned(),
                ) else {
                    continue;
                };
                let Some(outer_permit) = services
                    .resource_budgets
                    .admit_outer_inbound(&listener_budget, eff_peer_ip)
                else {
                    continue;
                };
                let (sender, packets) = mpsc::channel(PACKETS_PER_SESSION);
                let _ = sender.try_send(packet);
                sessions.insert(key, sender);
                let (stream, driver) = crate::mkcp::accept(
                    crate::mkcp::PacketIo::Accepted {
                        socket: Arc::clone(&listener),
                        peer,
                        packets,
                    },
                    options.clone(),
                    key.1,
                    stop.clone(),
                    None,
                );
                let prep = Arc::clone(&prepared);
                let svcs = Arc::clone(&services);
                let st = streams.clone();
                let p_cancel = parent.clone();
                let s_cancel = stop.clone();
                tasks.spawn(async move {
                    let _outer_permit = outer_permit;
                    let (_a, _h) = (active_permit, hs_permit);
                    let driver_handle = tokio::spawn(driver);
                    let now = Instant::now();
                    if let Some(deadline) = now.checked_add(prep.establishment_timeout) {
                        let obs = RegisteredShadowsocksObserver(
                            crate::outbound_mux_pool::MuxRegistryGuard::register(&svcs.registry),
                        );
                        let mut rep = AsyncRawSocksSessionReport::new_report();
                        let endpoint_ctx =
                            crate::proxy_protocol::InboundEndpointContext::direct_udp_or_detour(
                                local_addr, peer,
                            );
                        let tls_peer_ip = endpoint_ctx.verified_client_ip();
                        let tls_local = endpoint_ctx.route_local();
                        match &prep.security {
                            ShadowsocksInboundSecurity::None => {
                                let _ = Box::pin(serve_shadowsocks_wire_io(
                                    stream,
                                    false,
                                    None,
                                    endpoint_ctx,
                                    local_addr,
                                    deadline,
                                    &prep,
                                    &svcs,
                                    svcs.tcp_dispatcher.as_ref(),
                                    now,
                                    &s_cancel,
                                    &obs,
                                    &st,
                                    &mut rep,
                                    None,
                                ))
                                .await;
                            }
                            ShadowsocksInboundSecurity::Tls {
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
                                        &s_cancel,
                                    ))
                                    .await
                                else {
                                    return;
                                };
                                let Ok(mtls_admission) =
                                    tls.client_admission(tls_stream.peer_certificates())
                                else {
                                    return;
                                };
                                if *reject_unknown_sni
                                    && !crate::api_runtime::sni_or_local_ip_matches_cert(
                                        tls,
                                        tls_stream.requested_server_name(),
                                        Some(local_addr.ip()),
                                    )
                                {
                                    return;
                                }
                                let (mtls_cancel, _mtls_guard) =
                                    crate::tls_client_auth::bind_mtls_cancellation(
                                        &s_cancel,
                                        &mtls_admission,
                                    );
                                let _ = Box::pin(serve_shadowsocks_wire_io(
                                    tls_stream,
                                    false,
                                    None,
                                    endpoint_ctx,
                                    local_addr,
                                    deadline,
                                    &prep,
                                    &svcs,
                                    svcs.tcp_dispatcher.as_ref(),
                                    now,
                                    &mtls_cancel,
                                    &obs,
                                    &st,
                                    &mut rep,
                                    None,
                                ))
                                .await;
                            }
                            ShadowsocksInboundSecurity::Reality(_) => {}
                        }
                    }
                    let _ = (&p_cancel, driver_handle);
                });
            }
        }
    }
    stop.cancel();
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

