#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use h2::RecvStream;
use h2::server::SendResponse;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use tokio::task::JoinSet;
use weneed_config_adapter::NativeApiProtocol;
use weneed_reality_server_flight::CancellationToken;

use crate::event_bus::EventDelivery;
use crate::stats_runtime::{StatsConnectionsDisabledError, UserCounterSnapshot};

use super::handlers::{
    DispatchOutcome, StreamKind, dispatch_request, execute_reload_op, handle_group_select,
    handle_mode_select, render_weneed_connections, render_weneed_groups, render_weneed_mode,
    render_weneed_stats, render_weneed_status, total_bytes, verify_credentials,
};
use super::http_wire::{
    DEFAULT_MAX_BODY_BYTES, MAX_HEAD_BYTES, ParsedHttpRequest, RELOAD_MAX_BODY_BYTES,
    validate_loopback_host,
};
#[cfg(unix)]
use super::listener_io::enforce_unix_acl_tick;
use super::listener_io::{BoxedApiIo, check_write_csrf_gate, evaluate_origin_and_cors};
use super::{ApiEndpointState, ApiPhysicalListener, ConnSessionMeta, constant_time_eq};
use crate::log_runtime::push_json_str;

const MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const H2_STREAM_BODY_TIMEOUT: Duration = Duration::from_secs(15);

const GRPC_OK: &str = "0";
const GRPC_INVALID_ARGUMENT: &str = "3";
const GRPC_NOT_FOUND: &str = "5";
const GRPC_PERMISSION_DENIED: &str = "7";
const GRPC_FAILED_PRECONDITION: &str = "9";
const GRPC_ABORTED: &str = "10";
const GRPC_UNIMPLEMENTED: &str = "12";
const GRPC_INTERNAL: &str = "13";
const GRPC_UNAVAILABLE: &str = "14";
const GRPC_UNAUTHENTICATED: &str = "16";

pub(super) async fn serve_h2_connection(
    phys: Arc<ApiPhysicalListener>,
    io: BoxedApiIo,
    meta: ConnSessionMeta,
    stop: CancellationToken,
) {
    let mut builder = h2::server::Builder::new();
    builder.max_header_list_size(u32::try_from(MAX_HEAD_BYTES).unwrap_or(u32::MAX));
    let hs = tokio::select! {
        biased;
        () = stop.cancelled() => return,
        res = tokio::time::timeout(H2_STREAM_BODY_TIMEOUT, builder.handshake::<_, Bytes>(io)) => res,
    };
    let Ok(Ok(mut conn)) = hs else {
        return;
    };

    let meta = Arc::new(meta);
    let mut active_streams = JoinSet::new();

    loop {
        let cur_state = phys.current_state();
        let accepted = tokio::select! {
            biased;
            () = stop.cancelled() => {
                conn.graceful_shutdown();
                break;
            }
            () = cur_state.auth_revoke.cancelled() => {
                conn.graceful_shutdown();
                break;
            }
            _ = active_streams.join_next(), if !active_streams.is_empty() => continue,
            next = conn.accept() => next,
        };
        let Some(Ok((req, respond))) = accepted else {
            break;
        };
        let p = Arc::clone(&phys);
        let m = Arc::clone(&meta);
        let s = stop.clone();
        active_streams.spawn(async move {
            handle_h2_stream(p, req, respond, m, s).await;
        });
    }
    let drain_deadline = tokio::time::sleep(Duration::from_secs(2));
    tokio::pin!(drain_deadline);
    let mut conn_closed = false;
    while !active_streams.is_empty() || !conn_closed {
        tokio::select! {
            biased;
            () = &mut drain_deadline => break,
            res = active_streams.join_next(), if !active_streams.is_empty() => {
                let _ = res;
            }
            res = std::future::poll_fn(|cx| conn.poll_closed(cx)), if !conn_closed => {
                let _ = res;
                conn_closed = true;
            }
        }
    }
    active_streams.shutdown().await;
}

struct H2HttpContext {
    phys: Arc<ApiPhysicalListener>,
    state: Arc<ApiEndpointState>,
    conn_meta: Arc<ConnSessionMeta>,
    headers: HeaderMap,
    req_path: String,
    cors_headers: Vec<(String, String)>,
    normalized_origin: Option<String>,
}

fn extract_h2_headers_and_authority<B>(req: &http::Request<B>) -> (HeaderMap, Option<String>) {
    let mut headers = req.headers().clone();
    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_owned())
        .or_else(|| {
            headers
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        });
    if !headers.contains_key(HOST)
        && let Some(ref auth) = authority
        && let Ok(hv) = HeaderValue::from_str(auth)
    {
        headers.insert(HOST, hv);
    }
    (headers, authority)
}

fn send_h2_gate_rejection(
    respond: &mut SendResponse<Bytes>,
    is_grpc: bool,
    grpc_status: &'static str,
    http_status: StatusCode,
    grpc_msg: &str,
    http_msg: &str,
) {
    if is_grpc {
        send_grpc_error(respond, grpc_status, grpc_msg);
    } else {
        send_h2_json_err(respond, http_status, http_msg, &[]);
    }
}

async fn handle_h2_grpc_stream(
    phys: Arc<ApiPhysicalListener>,
    st: Arc<ApiEndpointState>,
    conn_meta: Arc<ConnSessionMeta>,
    req: http::Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    stop: CancellationToken,
) {
    if !st.protocols.contains(&NativeApiProtocol::Grpc) {
        send_grpc_error(
            &mut respond,
            GRPC_UNIMPLEMENTED,
            "grpc protocol is disabled on this endpoint",
        );
        return;
    }
    let req_path = req.uri().path().to_owned();
    if let Err((code, msg)) = verify_grpc_credentials(req.headers(), &st, &conn_meta) {
        st.bridge
            .event_bus
            .publish_auth_failure("credentialsRejected", &req_path);
        send_grpc_error(&mut respond, code, msg);
        return;
    }
    let body_stream = req.into_body();
    dispatch_grpc_rpc(phys, st, conn_meta, &req_path, body_stream, respond, stop).await;
}

async fn handle_h2_stream(
    phys: Arc<ApiPhysicalListener>,
    req: http::Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    conn_meta: Arc<ConnSessionMeta>,
    stop: CancellationToken,
) {
    #[cfg(unix)]
    {
        let _ = enforce_unix_acl_tick(&phys);
    }
    let st = phys.current_state();
    let req_path = req.uri().path().to_owned();
    let is_grpc = is_grpc_request(&req);
    if !conn_meta.still_authorized(&st) {
        st.auth_revoke.cancel();
        st.bridge
            .event_bus
            .publish_auth_failure("authEpochRevoked", &req_path);
        let (grpc_code, http_code) = if st.acl_revoked {
            (GRPC_PERMISSION_DENIED, StatusCode::FORBIDDEN)
        } else {
            (GRPC_UNAUTHENTICATED, StatusCode::UNAUTHORIZED)
        };
        send_h2_gate_rejection(
            &mut respond,
            is_grpc,
            grpc_code,
            http_code,
            "authentication session expired or revoked",
            "authentication session expired or revoked",
        );
        return;
    }

    let (headers, authority) = extract_h2_headers_and_authority(&req);
    if st.transport.is_tcp
        && st.transport.is_loopback
        && let Err(status) = validate_loopback_host(authority.as_deref(), st.listen_port)
    {
        st.bridge
            .event_bus
            .publish_auth_failure("loopbackHostRejected", &req_path);
        send_h2_gate_rejection(
            &mut respond,
            is_grpc,
            GRPC_PERMISSION_DENIED,
            status,
            "Host header forbidden on loopback listener",
            "Host header forbidden on loopback management listener",
        );
        return;
    }

    let (cors_headers, origin_ok, normalized_origin) =
        evaluate_origin_and_cors(&headers, &st, authority.as_deref(), conn_meta.is_tls);
    if st.transport.is_tcp && !origin_ok {
        st.bridge
            .event_bus
            .publish_auth_failure("originForbidden", &req_path);
        send_h2_gate_rejection(
            &mut respond,
            is_grpc,
            GRPC_PERMISSION_DENIED,
            StatusCode::FORBIDDEN,
            "Origin not allowed",
            "Origin not allowed",
        );
        return;
    }

    if is_grpc {
        handle_h2_grpc_stream(phys, st, conn_meta, req, respond, stop).await;
        return;
    }

    let ctx = H2HttpContext {
        phys,
        state: st,
        conn_meta,
        headers,
        req_path,
        cors_headers,
        normalized_origin,
    };
    handle_h2_http_stream(ctx, req, &mut respond, stop).await;
}

fn send_h2_cors_preflight(
    respond: &mut SendResponse<Bytes>,
    state: &ApiEndpointState,
    headers: &HeaderMap,
    mut preflight: Vec<(String, String)>,
) {
    preflight.push((
        http::header::ACCESS_CONTROL_ALLOW_METHODS.as_str().to_owned(),
        "GET, POST, PUT, PATCH, DELETE, OPTIONS".to_owned(),
    ));
    preflight.push((
        http::header::ACCESS_CONTROL_ALLOW_HEADERS.as_str().to_owned(),
        "Authorization, Content-Type, X-Weneed-Api, If-Match".to_owned(),
    ));
    if state.cors.allow_private_network
        && headers
            .get("access-control-request-private-network")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    {
        preflight.push((
            "Access-Control-Allow-Private-Network".to_owned(),
            "true".to_owned(),
        ));
    }
    send_h2_raw_response(
        respond,
        StatusCode::NO_CONTENT,
        None,
        &preflight,
        Vec::new(),
        false,
    );
}

async fn handle_h2_http_stream(
    ctx: H2HttpContext,
    req: http::Request<RecvStream>,
    respond: &mut SendResponse<Bytes>,
    stop: CancellationToken,
) {
    let H2HttpContext {
        phys,
        state: st,
        conn_meta,
        headers,
        req_path,
        cors_headers,
        normalized_origin,
    } = ctx;

    let method = req.method().clone();
    if method == Method::OPTIONS {
        send_h2_cors_preflight(respond, &st, &headers, cors_headers);
        return;
    }

    let query = req.uri().query().map(str::to_owned);
    let body_limit = if req_path == "/api/v1/reload" {
        RELOAD_MAX_BODY_BYTES
    } else {
        DEFAULT_MAX_BODY_BYTES
    };
    let Ok(body) = read_h2_body(req.into_body(), body_limit, &stop).await else {
        send_h2_json_err(respond, StatusCode::PAYLOAD_TOO_LARGE, "request body too large or timed out", &cors_headers);
        return;
    };

    let parsed = ParsedHttpRequest {
        method,
        path: req_path.clone(),
        query,
        headers,
        body,
        keep_alive: true,
        is_ws_upgrade: false,
        ws_key: None,
    };

    if st.transport.is_tcp
        && matches!(
            parsed.method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
        && let Err((status, msg)) = check_write_csrf_gate(&parsed, &st, normalized_origin.as_deref())
    {
        st.bridge
            .event_bus
            .publish_auth_failure("csrfGateRejected", &req_path);
        send_h2_json_err(respond, status, msg, &cors_headers);
        return;
    }

    if let Err((status, msg)) = verify_credentials(&parsed, &st, &conn_meta) {
        st.bridge
            .event_bus
            .publish_auth_failure("credentialsRejected", &req_path);
        send_h2_json_err(respond, status, msg, &cors_headers);
        return;
    }

    let is_head = parsed.method == Method::HEAD;
    match dispatch_request(parsed, Arc::clone(&st), cors_headers).await {
        DispatchOutcome::Immediate(resp) => {
            send_h2_raw_response(
                respond,
                resp.status,
                resp.content_type,
                &resp.extra_headers,
                resp.body,
                is_head,
            );
        }
        DispatchOutcome::Stream(kind, extra_headers) => {
            run_h2_stream(phys, respond, kind, &extra_headers, st, &conn_meta, stop).await;
        }
    }
}

fn is_grpc_request<B>(req: &http::Request<B>) -> bool {
    if req.method() != Method::POST {
        return false;
    }
    req.headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let lower = ct.split(';').next().unwrap_or("").trim();
            lower.eq_ignore_ascii_case("application/grpc")
                || lower.to_ascii_lowercase().starts_with("application/grpc+")
        })
}

fn verify_grpc_credentials(
    headers: &HeaderMap,
    state: &ApiEndpointState,
    conn_meta: &ConnSessionMeta,
) -> Result<(), (&'static str, &'static str)> {
    let Some(expected_secret) = state.secret.as_ref() else {
        if state.client_auth.required && !conn_meta.has_client_cert {
            return Err((GRPC_UNAUTHENTICATED, "client certificate required"));
        }
        return Ok(());
    };
    let mut auth_headers = headers.get_all(AUTHORIZATION).iter();
    if let Some(val) = auth_headers.next() {
        if auth_headers.next().is_some() {
            return Err((GRPC_UNAUTHENTICATED, "multiple authorization metadata entries"));
        }
        let s = val
            .to_str()
            .map_err(|_| (GRPC_UNAUTHENTICATED, "invalid authorization metadata"))?;
        let token = s
            .strip_prefix("Bearer ")
            .or_else(|| s.strip_prefix("bearer "))
            .ok_or((GRPC_UNAUTHENTICATED, "expected Bearer token"))?;
        if constant_time_eq(token.as_bytes(), expected_secret.as_bytes()) {
            return Ok(());
        }
        return Err((GRPC_UNAUTHENTICATED, "invalid API secret"));
    }
    if state.client_auth.strong && conn_meta.has_client_cert && conn_meta.mtls_allows_request() {
        return Ok(());
    }
    Err((GRPC_UNAUTHENTICATED, "missing or invalid credentials"))
}

async fn read_h2_body(
    mut recv: RecvStream,
    limit: usize,
    stop: &CancellationToken,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + H2_STREAM_BODY_TIMEOUT;
    loop {
        let next = tokio::select! {
            biased;
            () = stop.cancelled() => return Err("cancelled reading H2 request"),
            () = tokio::time::sleep_until(deadline) => return Err("timed out reading H2 request"),
            res = recv.data() => res,
        };
        let Some(chunk_res) = next else {
            return Ok(out);
        };
        let chunk = chunk_res.map_err(|_| "failed reading H2 stream frame")?;
        if out.len().saturating_add(chunk.len()) > limit {
            return Err("H2 payload exceeds limit");
        }
        out.extend_from_slice(&chunk);
        let _ = recv.flow_control().release_capacity(chunk.len());
    }
}

fn send_h2_json_err(
    respond: &mut SendResponse<Bytes>,
    status: StatusCode,
    msg: &str,
    cors_headers: &[(String, String)],
) {
    let mut s = String::with_capacity(msg.len() + 24);
    s.push_str("{\"error\":");
    push_json_str(&mut s, msg);
    s.push('}');
    send_h2_raw_response(
        respond,
        status,
        Some("application/json; charset=utf-8"),
        cors_headers,
        s.into_bytes(),
        false,
    );
}

fn send_h2_raw_response(
    respond: &mut SendResponse<Bytes>,
    status: StatusCode,
    content_type: Option<&'static str>,
    extra_headers: &[(String, String)],
    body: Vec<u8>,
    is_head: bool,
) {
    let mut builder = Response::builder().status(status);
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    for (k, v) in extra_headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let has_body = !is_head && !body.is_empty();
    let Ok(resp) = builder.body(()) else {
        return;
    };
    let Ok(mut send) = respond.send_response(resp, !has_body) else {
        return;
    };
    if has_body {
        let _ = send.send_data(Bytes::from(body), true);
    }
}

struct H2StreamCtx<'a> {
    phys: Arc<ApiPhysicalListener>,
    state: Arc<ApiEndpointState>,
    conn_meta: &'a ConnSessionMeta,
    stop: CancellationToken,
}

fn start_h2_stream_response(
    respond: &mut SendResponse<Bytes>,
    content_type: &'static str,
    extra_headers: &[(String, String)],
) -> Option<h2::SendStream<Bytes>> {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header("cache-control", "no-cache");
    for (k, v) in extra_headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let resp = builder.body(()).ok()?;
    respond.send_response(resp, false).ok()
}

async fn run_h2_stream(
    phys: Arc<ApiPhysicalListener>,
    respond: &mut SendResponse<Bytes>,
    kind: StreamKind,
    extra_headers: &[(String, String)],
    state: Arc<ApiEndpointState>,
    conn_meta: &ConnSessionMeta,
    stop: CancellationToken,
) {
    let ctx = H2StreamCtx {
        phys,
        state,
        conn_meta,
        stop,
    };
    match kind {
        StreamKind::EventsWs { .. } => {
            send_h2_json_err(
                respond,
                StatusCode::BAD_REQUEST,
                "WebSocket upgrade requires HTTP/1.1 connection",
                extra_headers,
            );
        }
        StreamKind::EventsSse { resume } => {
            run_h2_events_sse(respond, resume.as_ref(), extra_headers, ctx).await;
        }
        StreamKind::ClashTraffic { .. } => {
            run_h2_clash_traffic(respond, extra_headers, ctx).await;
        }
        StreamKind::ClashLogs { .. } => {
            run_h2_clash_logs(respond, extra_headers, ctx).await;
        }
    }
}

async fn run_h2_events_sse(
    respond: &mut SendResponse<Bytes>,
    resume: Option<&(Option<String>, u64)>,
    extra_headers: &[(String, String)],
    ctx: H2StreamCtx<'_>,
) {
    let Some(mut send) =
        start_h2_stream_response(respond, "text/event-stream; charset=utf-8", extra_headers)
    else {
        return;
    };
    let resume_ref = resume.map(|(b, seq)| (b.as_deref(), *seq));
    let mut sub = ctx.state.bridge.event_bus.subscribe(resume_ref);
    let mut poll_auth = tokio::time::interval(Duration::from_millis(250));
    poll_auth.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = ctx.stop.cancelled() => {
                let _ = send.send_data(Bytes::new(), true);
                break;
            }
            () = ctx.state.auth_revoke.cancelled() => {
                let gap = ctx.state.bridge.event_bus.format_delivery_json(&EventDelivery::Gap {
                    reason: "authChanged",
                    dropped_count: 0,
                    from_seq: ctx.state.bridge.event_bus.current_seq().saturating_add(1),
                    next_seq: ctx.state.bridge.event_bus.current_seq().saturating_add(1),
                });
                let sse = format!("event: gap\ndata: {gap}\n\n");
                let _ = send.send_data(Bytes::from(sse), true);
                break;
            }
            _ = poll_auth.tick(), if ConnSessionMeta::has_live_auth_checks(&ctx.state) => {
                #[cfg(unix)]
                let _ = enforce_unix_acl_tick(&ctx.phys);
                let cur = ctx.phys.current_state();
                if !ctx.conn_meta.still_authorized(&cur) {
                    let _ = send.send_data(Bytes::new(), true);
                    break;
                }
            }
            delivery = sub.next() => {
                let json = ctx.state.bridge.event_bus.format_delivery_json(&delivery);
                let chunk = match &delivery {
                    EventDelivery::Event(ev) => format!(
                        "id: {}:{}\nevent: {}\ndata: {}\n\n",
                        ctx.state.bridge.event_bus.boot_id(),
                        ev.seq,
                        ev.kind,
                        json
                    ),
                    EventDelivery::Gap { .. } => format!("event: gap\ndata: {json}\n\n"),
                };
                if send.send_data(Bytes::from(chunk), false).is_err() {
                    break;
                }
            }
        }
    }
}

async fn run_h2_clash_traffic(
    respond: &mut SendResponse<Bytes>,
    extra_headers: &[(String, String)],
    ctx: H2StreamCtx<'_>,
) {
    let Some(mut send) =
        start_h2_stream_response(respond, "application/json; charset=utf-8", extra_headers)
    else {
        return;
    };
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut prev_up = 0u64;
    let mut prev_down = 0u64;
    loop {
        tokio::select! {
            biased;
            () = ctx.stop.cancelled() => break,
            () = ctx.state.auth_revoke.cancelled() => break,
            _ = ticker.tick() => {
                #[cfg(unix)]
                let _ = enforce_unix_acl_tick(&ctx.phys);
                let cur = ctx.phys.current_state();
                if !ctx.conn_meta.still_authorized(&cur) {
                    break;
                }
                let (up_tot, down_tot) = total_bytes(&cur);
                let up_rate = up_tot.saturating_sub(prev_up);
                let down_rate = down_tot.saturating_sub(prev_down);
                prev_up = up_tot;
                prev_down = down_tot;
                let payload = format!(
                    "{{\"up\":{up_rate},\"down\":{down_rate},\"uploadTotal\":{up_tot},\"downloadTotal\":{down_tot}}}\n"
                );
                if send.send_data(Bytes::from(payload), false).is_err() {
                    break;
                }
            }
        }
    }
    let _ = send.send_data(Bytes::new(), true);
}

async fn run_h2_clash_logs(
    respond: &mut SendResponse<Bytes>,
    extra_headers: &[(String, String)],
    ctx: H2StreamCtx<'_>,
) {
    let Some(mut send) =
        start_h2_stream_response(respond, "application/json; charset=utf-8", extra_headers)
    else {
        return;
    };
    let mut sub = ctx.state.bridge.event_bus.subscribe(None);
    let mut poll_auth = tokio::time::interval(Duration::from_millis(250));
    poll_auth.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = ctx.stop.cancelled() => break,
            () = ctx.state.auth_revoke.cancelled() => break,
            _ = poll_auth.tick(), if ConnSessionMeta::has_live_auth_checks(&ctx.state) => {
                #[cfg(unix)]
                let _ = enforce_unix_acl_tick(&ctx.phys);
                let cur = ctx.phys.current_state();
                if !ctx.conn_meta.still_authorized(&cur) {
                    break;
                }
            }
            delivery = sub.next() => {
                let cur = ctx.phys.current_state();
                if !ctx.conn_meta.still_authorized(&cur) {
                    break;
                }
                let raw = ctx.state.bridge.event_bus.format_delivery_json(&delivery);
                let mut line = String::from("{\"type\":\"info\",\"payload\":");
                push_json_str(&mut line, &raw);
                line.push_str("}\n");
                if send.send_data(Bytes::from(line), false).is_err() {
                    break;
                }
            }
        }
    }
    let _ = send.send_data(Bytes::new(), true);
}

mod rpc_handlers;
use rpc_handlers::{dispatch_grpc_rpc, send_grpc_error};
