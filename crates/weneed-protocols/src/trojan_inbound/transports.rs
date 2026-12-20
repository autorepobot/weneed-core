// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(feature = "transport-legacy-http")]
use std::time::Duration;
use std::time::Instant;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;
use weneed_platform_net::connection_budget::StreamBudget;
use crate::inbound::InboundServices;
use crate::native_socks_transport::NativeFrontendReport;
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use super::{prepare::PreparedTrojanInbound, wire_session::serve_trojan_established_io};
#[cfg(feature = "transport-legacy-http")]
use crate::inbound::InboundSecurity;
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_raw_async_session::AsyncRawSocksSessionTermination;
#[cfg(feature = "transport-grpc")]
use crate::grpc_server::GrpcServerOptions;

#[cfg(feature = "transport-legacy-http")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "legacy HTTP/2 accept loop forwards shared Trojan session parameters into per-stream tasks"
)]
pub(super) async fn run_trojan_legacy_http_h2<IO>(
    mut connection: h2::server::Connection<IO, Bytes>,
    max_data_frame: Option<usize>,
    http_plan: &weneed_config_adapter::LegacyHttpPlan,
    conn_sni: &str,
    conn_alpn: &str,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    prepared: &Arc<PreparedTrojanInbound>,
    services: &Arc<InboundServices>,
    cancellation: &CancellationToken,
    streams: &StreamBudget,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let active = Arc::new(tokio::sync::Semaphore::new(
        prepared.limits.max_active_connections(),
    ));
    let idle_timeout = crate::legacy_http::h2_idle_timeout(http_plan);
    let is_plain_security = matches!(prepared.security, InboundSecurity::None);
    let mut tasks = JoinSet::new();
    let local_stop = CancellationToken::new();
    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            req = connection.accept() => {
                let Some(Ok((request, mut send))) = req else {
                    break;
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
                let cancel = cancellation.clone();
                let sni = conn_sni.to_owned();
                let alpn = conn_alpn.to_owned();
                let hs = prepared.establishment_timeout;
                tasks.spawn(async move {
                    let _permit = permit;
                    let now = Instant::now();
                    let Some(deadline) = now.checked_add(hs) else { return };
                    let obs = svcs.registry.register();
                    let mut rep = AsyncRawSocksSessionReport::new_report();
                    let _ = Box::pin(serve_trojan_established_io(
                        body_io,
                        false,
                        None,
                        sni,
                        alpn,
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
    if cancellation.is_cancelled() {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    }
}

#[cfg(feature = "transport-grpc")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "gRPC HTTP/2 server loop coordinates keepalive, request validation, and per-RPC Trojan dispatch"
)]
pub(super) async fn run_trojan_grpc_h2<IO>(
    mut connection: h2::server::Connection<IO, Bytes>,
    mut keepalive: weneed_stream_transport::grpc_activity::H2Keepalive,
    grpc_cfg: &GrpcServerOptions,
    max_h2_send_frame: Option<usize>,
    conn_sni: &str,
    conn_alpn: &str,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    prepared: &Arc<PreparedTrojanInbound>,
    services: &Arc<InboundServices>,
    cancellation: &CancellationToken,
    streams: &StreamBudget,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let active = Arc::new(tokio::sync::Semaphore::new(
        prepared.limits.max_active_connections(),
    ));
    let mut rpcs = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                connection.graceful_shutdown();
                break;
            }
            _ = rpcs.join_next(), if !rpcs.is_empty() => {}
            event = std::future::poll_fn(|cx| keepalive.poll_event(cx, true)) => {
                if event.is_err() {
                    break;
                }
            }
            req = connection.accept() => {
                let Some(Ok((request, mut send))) = req else {
                    break;
                };
                if request.method() != http::Method::POST || request.uri().query().is_some() {
                    let _ = send_grpc_reject(&mut send, 12);
                    continue;
                }
                let Some(mode) = grpc_cfg.mode(request.uri().path()) else {
                    let _ = send_grpc_reject(&mut send, 12);
                    continue;
                };
                if weneed_stream_transport::grpc_wire::validate_grpc_headers(request.headers()).is_err() {
                    let _ = send_grpc_reject(&mut send, 3);
                    continue;
                }
                let mut timeouts = request.headers().get_all("grpc-timeout").iter();
                let rpc_deadline = if let Some(val) = timeouts.next() {
                    if timeouts.next().is_some() {
                        let _ = send_grpc_reject(&mut send, 3);
                        continue;
                    }
                    let Ok(dur) = weneed_stream_transport::grpc_wire::decode_timeout(val.as_bytes()) else {
                        let _ = send_grpc_reject(&mut send, 3);
                        continue;
                    };
                    Some(Instant::now() + dur)
                } else {
                    None
                };
                let Ok(permit) = Arc::clone(&active).try_acquire_owned() else {
                    let _ = send_grpc_reject(&mut send, 8);
                    continue;
                };
                let rpc_endpoint = endpoint.with_resolved_header_map_xff(
                    prepared.trusted_proxies.as_deref(),
                    request.headers(),
                    Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
                );
                let mut resp_headers = http::Response::new(());
                resp_headers.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/grpc"),
                );
                let Ok(send_stream) = send.send_response(resp_headers, false) else {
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
                let sni = conn_sni.to_owned();
                let alpn = conn_alpn.to_owned();
                let hs = prepared.establishment_timeout;
                rpcs.spawn(async move {
                    let _permit = permit;
                    let now = Instant::now();
                    let Some(est_deadline) = now.checked_add(hs) else { return };
                    let deadline = rpc_deadline.map_or(est_deadline, |d| est_deadline.min(d));
                    let obs = svcs.registry.register();
                    let mut rep = AsyncRawSocksSessionReport::new_report();
                    let fut = serve_trojan_established_io(
                        rpc_io,
                        false,
                        None,
                        sni,
                        alpn,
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
                        &mut rep,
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
    if tokio::time::timeout(prepared.shutdown_timeout, async {
        while rpcs.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        rpcs.abort_all();
        while rpcs.join_next().await.is_some() {}
    }
    if cancellation.is_cancelled() {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    }
}

#[cfg(feature = "transport-grpc")]
pub(super) fn send_grpc_reject(
    response: &mut h2::server::SendResponse<Bytes>,
    status: u16,
) -> Result<(), ()> {
    let Ok(status_value) = http::HeaderValue::from_str(&status.to_string()) else {
        response.send_reset(h2::Reason::CANCEL);
        return Err(());
    };
    let mut headers = http::Response::new(());
    headers.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/grpc"),
    );
    headers.headers_mut().insert(
        http::header::HeaderName::from_static("grpc-status"),
        status_value,
    );
    if response.send_response(headers, true).is_err() {
        response.send_reset(h2::Reason::CANCEL);
        return Err(());
    }
    Ok(())
}

