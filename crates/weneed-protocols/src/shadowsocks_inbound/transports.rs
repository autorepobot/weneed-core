// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(feature = "transport-grpc")]
use std::time::Duration;
use std::time::Instant;
#[cfg(feature = "transport-legacy-http")]
use crate::legacy_http::h2_server::{self, Exit};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;
use weneed_platform_net::connection_budget::StreamBudget;
use crate::inbound::InboundServices;
use crate::native_socks_transport::NativeFrontendReport;
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use super::{prepare::PreparedShadowsocksInbound, wire_tcp::serve_shadowsocks_wire_io};
#[cfg(feature = "transport-legacy-http")]
use crate::inbound::InboundSecurity;
#[cfg(feature = "transport-legacy-http")]
use crate::inbound::transport::InboundTransport;
#[cfg(feature = "transport-grpc")]
use crate::grpc_server::GrpcServerOptions;

#[cfg(feature = "transport-legacy-http")]
#[allow(
    clippy::too_many_arguments,
    reason = "internal H2 carrier loop receives unpacked inbound session context"
)]
pub(super) async fn run_shadowsocks_legacy_http_h2<IO>(
    io: IO,
    conn_sni: String,
    conn_alpn: String,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    prepared: &Arc<PreparedShadowsocksInbound>,
    services: &Arc<InboundServices>,
    streams: &StreamBudget,
    cancellation: &CancellationToken,
) -> Result<crate::socks_raw_async_session::AsyncRawSocksSessionTermination, crate::socks_async_session::AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
{
    let (InboundTransport::Http1(http_plan) | InboundTransport::H2(http_plan)) = &prepared.transport else {
        return Err(crate::SocksSessionError::RelayAborted.into());
    };
    let outer_plaintext = io.effective_max_plaintext();
    let max_data_frame = crate::h2_receive_windows::h2_aligned_data_payload(outer_plaintext);
    let mut builder = h2::server::Builder::new();
    crate::h2_receive_windows::configure_data_plane_server(&mut builder);
    if let Some(cap) =
        crate::h2_receive_windows::h2_max_send_frame_for_record_budget(outer_plaintext)
    {
        builder.max_send_frame_size(cap);
    }
    let mut connection = builder.handshake::<_, Bytes>(io).await
        .map_err(|error| super::carriers::handshake_read_err(crate::legacy_http::h2_stream::h2_error(error).kind()))?;
    let active = Arc::new(tokio::sync::Semaphore::new(
        prepared.limits.max_active_connections().max(1),
    ));
    let idle_timeout = crate::legacy_http::h2_idle_timeout(http_plan);
    let is_plain_security = matches!(prepared.security, InboundSecurity::None);
    let mut tasks = JoinSet::new();
    let local_stop = CancellationToken::new();
    let exit = loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break Exit::Local,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = joined {
                    break Exit::Child(error);
                }
            }
            accepted = h2_server::accept(&mut connection) => {
                let (request, mut send) = match accepted {
                    Ok(stream) => stream,
                    Err(exit) => break exit,
                };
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
                let body_io = crate::legacy_http::h2_stream::BodyIo::server_with_max_frame(
                    request.into_body(),
                    send_stream,
                    max_data_frame,
                );
                let prep = Arc::clone(prepared);
                let svcs = Arc::clone(services);
                let st = streams.clone();
                let cancel = local_stop.clone();
                let _ = (&conn_sni, &conn_alpn);
                let hs = prepared.establishment_timeout;
                tasks.spawn(async move {
                    let _permit = permit;
                    let now = Instant::now();
                    let Some(deadline) = now.checked_add(hs) else { return };
                    let obs = svcs.registry.register();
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
            () = crate::legacy_http::wait_h2_idle(idle_timeout), if tasks.is_empty() && idle_timeout.is_some() => break Exit::Local,
        }
    };
    h2_server::finish(connection, &mut tasks, &local_stop, cancellation, exit, None).await
}

#[cfg(feature = "transport-grpc")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "internal gRPC H2 carrier loop keeps keepalive, timeout, and stream spawn handling cohesive"
)]
pub(super) async fn run_shadowsocks_grpc_h2<IO>(
    io: IO,
    grpc_cfg: &GrpcServerOptions,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    prepared: &Arc<PreparedShadowsocksInbound>,
    services: &Arc<InboundServices>,
    streams: &StreamBudget,
    cancellation: &CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
{
    let outer_plaintext = io.effective_max_plaintext();
    let max_h2_send_frame = crate::h2_receive_windows::h2_aligned_data_payload(outer_plaintext);
    let (act_io, activity) =
        weneed_stream_transport::grpc_activity::H2ActivityIo::new(io, weneed_stream_transport::grpc_activity::H2ReadRole::Server);
    let max_streams = if services.max_streams_per_connection > 0 {
        services.max_streams_per_connection
    } else {
        grpc_cfg.max_streams_per_parent
    };
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(max_streams.max(1));
    crate::h2_receive_windows::configure_data_plane_server(&mut builder);
    if let Some(cap) =
        crate::h2_receive_windows::h2_max_send_frame_for_record_budget(outer_plaintext)
    {
        builder.max_send_frame_size(cap);
    }
    let Ok(mut connection) = builder.handshake::<_, Bytes>(act_io).await else {
        return;
    };
    let Some(ping) = connection.ping_pong() else {
        return;
    };
    let Ok(mut keepalive) = weneed_stream_transport::grpc_activity::H2Keepalive::new(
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
                if weneed_stream_transport::grpc_wire::validate_grpc_headers(request.headers()).is_err() {
                    let mut resp = http::Response::new(());
                    *resp.status_mut() = http::StatusCode::BAD_REQUEST;
                    let _ = send.send_response(resp, true);
                    continue;
                }
                let mut stream_budget = prepared.establishment_timeout;
                let mut rpc_deadline = None;
                if let Some(val) = request.headers().get("grpc-timeout")
                    && let Ok(dur) = weneed_stream_transport::grpc_wire::decode_timeout(val.as_bytes())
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
                )
                .with_max_h2_frame_size(max_h2_send_frame);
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
                    let obs = svcs.registry.register();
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

