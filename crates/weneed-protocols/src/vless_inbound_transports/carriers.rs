// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "transport-grpc")]
use std::io;
use std::net::SocketAddr;
use std::time::{Duration,Instant};
use bytes::Bytes;
use tokio::io::{AsyncRead,AsyncWrite};
#[cfg(feature = "transport-legacy-http")]
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;
use weneed_platform_net::connection_budget::StreamBudget;
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
use crate::inbound::{HandshakeDropGuard, InboundServices, child_session::ChildSession};
use crate::native_socks_transport::NativeFrontendReport;
use crate::raw_server_async_session::select_establishment;
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination};
use crate::socks_session::SocksSessionPolicy;
#[cfg(feature = "transport-grpc")]
use crate::{TcpDispatchError, SocksSessionError};
#[cfg(feature = "transport-legacy-http")]
use crate::inbound::InboundSecurity;
use crate::vmess_inbound::handshake_read_err;
use super::listener::PreparedVlessInbound;
use super::protocol_tcp::{VlessCarrierMeta, VlessSessionContext};

pub(super) struct VlessH2CarrierContext<'a> {
    pub outer_is_tls13_or_reality: bool,
    pub conn_sni: &'a str,
    pub conn_alpn: &'a str,
    pub endpoint: InboundEndpointContext,
    pub local_addr: SocketAddr,
    pub deadline: Instant,
    pub prepared: &'a PreparedVlessInbound,
    pub services: &'a InboundServices,
    pub policy: SocksSessionPolicy,
    pub cancellation: &'a CancellationToken,
    pub streams: &'a StreamBudget,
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
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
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
    let is_plain_security = matches!(prepared.security, InboundSecurity::None);
    let child_cancel = CancellationToken::new();
    let reverse_cancel = CancellationToken::new();
    let idle_timeout = crate::legacy_http::h2_idle_timeout(plan);
    let mut tasks = JoinSet::new();
    let parent = super::reverse_h2::Parent::new(&services.portal_registry, &prepared.tag);
    let mut handed_off = false;
    let graceful = loop {
        if handed_off && tasks.is_empty() {
            if parent.active() {
                parent.transfer(connection, &reverse_cancel).map_err(|e| handshake_read_err(e.kind()))?;
                return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
            }
            break true;
        }
        tokio::select! {
            biased;
            () = parent.replaced(), if !handed_off => {
                handed_off = true;
                connection.graceful_shutdown();
            }
            () = cancellation.cancelled() => {
                if handed_off && parent.active() {
                    let transfer = parent.transfer_after_deadline(connection, &child_cancel, &reverse_cancel);
                    // We reached the retiring generation's deadline. The shared
                    // carrier is driven by the reverse owner; give cancelled
                    // ordinary streams a short bounded drain before aborting.
                    if tokio::time::timeout(Duration::from_millis(250), async {
                        while tasks.join_next().await.is_some() {}
                    })
                    .await
                    .is_err()
                    {
                        tasks.shutdown().await;
                    }
                    transfer.map_err(|e| handshake_read_err(e.kind()))?;
                    return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
                }
                break true;
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            req = connection.accept() => match req {
                Some(Ok((request, mut send))) => {
                    if handed_off {
                        send.send_reset(h2::Reason::REFUSED_STREAM);
                        continue;
                    }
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
                    let reverse_cancel = reverse_cancel.clone();
                    let st = streams.clone();
                    let sni = conn_sni.to_owned();
                    let alpn = conn_alpn.to_owned();
                    let admitted = Instant::now();
                    let lease_source = parent.lease_source();
                    tasks.spawn(async move {
                        let obs = ChildSession::register(&svc.registry);
                        let mut rep = AsyncRawSocksSessionReport::new_report();
                        let guard = HandshakeDropGuard::new(&obs);
                        let mut reverse = None;
                        let mut lease = None;
                        let mut acquire_parent = || {
                            lease = lease_source.as_ref().map(tokio::sync::watch::Sender::subscribe);
                        };
                        let _result = super::protocol_tcp::serve_with_handoff(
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
                            Some(super::protocol_tcp::ReverseSessionHandoff {
                                session: &mut reverse,
                                cancellation: &reverse_cancel,
                                acquire_parent: Some(&mut acquire_parent),
                            }),
                        )
                        .await;
                        if let Some(worker) = reverse {
                            worker.supervise(move |work| async move {
                                let _lease = lease;
                                work.await;
                            });
                        }
                    });
                }
                Some(Err(_)) | None => break false,
            },
            () = crate::legacy_http::wait_h2_idle(idle_timeout), if tasks.is_empty() && !parent.active() && idle_timeout.is_some() => break true,
        }
    };
    child_cancel.cancel();
    reverse_cancel.cancel();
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
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
{
    use std::future::poll_fn;
    use weneed_stream_transport::grpc_activity::{H2ActivityIo, H2Keepalive, H2ReadRole};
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
    let reverse_cancel = CancellationToken::new();
    let grpc = &prepared.state.grpc;
    let raw = &prepared.state.raw;
    let Some(capacity) = prepared.state.rpc_capacity.as_ref() else {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
    };
    let mut rpcs = capacity.tasks();
    let parent = super::reverse_h2::Parent::new(&services.portal_registry, &prepared.tag);
    let mut handed_off = false;
    loop {
        if handed_off && rpcs.is_empty() {
            if parent.active() {
                parent.transfer(connection, &reverse_cancel).map_err(|e| handshake_read_err(e.kind()))?;
                return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
            }
            break;
        }
        tokio::select! {
            biased;
            joined = rpcs.join_next(), if !rpcs.is_empty() => { if let Some(joined) = joined { grpc.rpc_joined(joined, raw); } }
            () = parent.replaced(), if !handed_off => {
                handed_off = true;
                connection.graceful_shutdown();
            }
            () = cancellation.cancelled() => {
                if handed_off && parent.active() {
                    let transfer = parent.transfer_after_deadline(connection, &conn_cancel, &reverse_cancel);
                    let ordinary_drain = drain_budget.min(Duration::from_millis(250));
                    let drained = tokio::time::timeout(ordinary_drain, async {
                        while let Some(joined) = rpcs.join_next().await {
                            grpc.rpc_joined(joined, raw);
                        }
                    })
                    .await
                    .is_ok();
                    if !drained {
                        rpcs.abort_all();
                        while let Some(joined) = rpcs.join_next().await {
                            grpc.rpc_joined(joined, raw);
                        }
                    }
                    transfer.map_err(|e| handshake_read_err(e.kind()))?;
                    return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
                }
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
                if handed_off {
                    response.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                }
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
                let reverse_cancel = reverse_cancel.clone();
                let lease_source = parent.lease_source();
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
                    )
                    .with_max_h2_frame_size(max_h2_send_frame);
                    let (rpc_io, control) = crate::grpc_server_session::GrpcRpcIo::new(stream);
                    let completion = super::reverse_h2::RpcCompletion {
                        control,
                        observer: prep.state.grpc.clone(),
                    };
                    let rpc_cancel = CancellationToken::new();
                    let reverse_local = CancellationToken::new();
                    let obs = ChildSession::with_permits(&svc.registry, permits);
                    let mut rep = AsyncRawSocksSessionReport::new_report();
                    let guard = HandshakeDropGuard::new(&obs);
                    let mut reverse = None;
                    let mut lease = None;
                    {
                        let mut acquire_parent = || {
                            lease = lease_source.as_ref().map(tokio::sync::watch::Sender::subscribe);
                        };
                        let sess = super::protocol_tcp::serve_with_handoff(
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
                            Some(super::protocol_tcp::ReverseSessionHandoff {
                                session: &mut reverse,
                                cancellation: &reverse_local,
                                acquire_parent: Some(&mut acquire_parent),
                            }),
                        );
                        tokio::pin!(sess);
                        tokio::select! {
                            biased;
                            _ = &mut sess => {}
                            reset = poll_fn(|cx| completion.control.poll_reset(cx)) => {
                                prep.state.raw.relay_failure(format!("gRPC peer reset: {reset:?}"));
                                rpc_cancel.cancel();
                                completion.control.cancel();
                                let _result = sess.await;
                            }
                            () = wait_optional_deadline(rpc_deadline) => {
                                prep.state.raw.relay_failure("gRPC total RPC deadline expired".into());
                                rpc_cancel.cancel();
                                completion.control.cancel();
                                let _result = sess.await;
                            }
                            () = parent_cancel.cancelled() => {
                                rpc_cancel.cancel();
                                completion.control.cancel();
                                let _result = sess.await;
                            }
                        }
                    }
                    if let Some(worker) = reverse {
                        if rpc_cancel.is_cancelled() {
                            reverse_local.cancel();
                        }
                        let rpc = super::reverse_h2::Rpc {
                            parent: reverse_cancel,
                            local: reverse_local,
                            completion,
                            deadline: rpc_deadline,
                            lease,
                        };
                        worker.supervise(move |work| rpc.supervise(work));
                    }
                });
            }
        }
    }

    conn_cancel.cancel();
    reverse_cancel.cancel();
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

