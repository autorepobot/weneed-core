// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Route dispatch and manual JSON/Prometheus serializers for `general.api`.
//! Contains zero `serde_json` dependencies so `weneed-core-ffi` builds cleanly.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::header::{IF_MATCH, LOCATION};
use http::{HeaderMap, Method, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::{
    NativeApiProtocol, NativeApiUiPlan, VlessFlow, parse_api_group_select_request,
    parse_api_inbound_auth_mode_request, parse_api_mode_request, parse_api_reload_request,
    parse_api_user_create_request, parse_api_user_delete_request, parse_api_user_kick_request,
    parse_api_user_patch_request, parse_api_ws_ticket_request, parse_clash_configs_patch_request,
    parse_clash_proxy_select_request,
};
use weneed_reality_server_flight::CancellationToken;

use crate::event_bus::{EventDelivery, parse_last_event_id};
use crate::inbound_accounts::{
    AuthModeResult, EndpointPeerDeleteResult, EndpointPeerMutationResult, InboundAccountError,
    InboundAccountManager, UserDeleteResult, UserMutationResult,
};
use crate::log_runtime::{format_rfc3339_utc, push_json_str};
use crate::stats_runtime::StatsConnectionsDisabledError;

use super::http_wire::{
    ParsedHttpRequest, has_query_param, percent_decode, query_param, write_http_chunk,
    write_http_response, write_streaming_headers,
};
use super::ws_wire::{OP_CLOSE, OP_PONG, OP_TEXT, WsClientFrame, read_client_frame, send_upgrade_101, write_server_frame};
use super::{
    ApiEndpointState, ApiReloadFailure, ApiReloadInvoke, ConnSessionMeta, RuntimeMutationError,
    constant_time_eq,
};

pub(super) enum StreamKind {
    EventsSse { resume: Option<(Option<String>, u64)> },
    EventsWs { resume: Option<(Option<String>, u64)>, key: String },
    ClashTraffic { ws_key: Option<String> },
    ClashLogs { ws_key: Option<String> },
}

pub(super) struct ImmediateResponse {
    pub status: StatusCode,
    pub content_type: Option<&'static str>,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub(super) enum DispatchOutcome {
    Immediate(ImmediateResponse),
    Stream(StreamKind, Vec<(String, String)>),
}

impl DispatchOutcome {
    fn json(status: StatusCode, body: impl Into<Vec<u8>>, cors_headers: Vec<(String, String)>) -> Self {
        Self::Immediate(ImmediateResponse {
            status,
            content_type: Some("application/json; charset=utf-8"),
            extra_headers: cors_headers,
            body: body.into(),
        })
    }

    fn json_err(status: StatusCode, msg: &str, cors_headers: Vec<(String, String)>) -> Self {
        let mut s = String::with_capacity(msg.len() + 24);
        s.push_str("{\"error\":");
        push_json_str(&mut s, msg);
        s.push('}');
        Self::json(status, s.into_bytes(), cors_headers)
    }
}

pub(super) fn error_response(
    status: StatusCode,
    msg: &str,
    cors_headers: Vec<(String, String)>,
) -> ImmediateResponse {
    let mut s = String::with_capacity(msg.len() + 24);
    s.push_str("{\"error\":");
    push_json_str(&mut s, msg);
    s.push('}');
    ImmediateResponse {
        status,
        content_type: Some("application/json; charset=utf-8"),
        extra_headers: cors_headers,
        body: s.into_bytes(),
    }
}

pub(super) fn verify_credentials(
    req: &ParsedHttpRequest,
    state: &ApiEndpointState,
    conn_meta: &ConnSessionMeta,
) -> Result<(), (StatusCode, &'static str)> {
    let has_weneed = state.protocols.contains(&NativeApiProtocol::WeneedHttp);
    let has_clash = state.protocols.contains(&NativeApiProtocol::ClashCompat);
    let is_ui_path = state.ui.is_some()
        && matches!(req.method, Method::GET | Method::HEAD)
        && (req.path == "/ui" || req.path == "/ui/" || req.path.starts_with("/ui/"));
    if is_ui_path {
        return Ok(());
    }

    let is_weneed_path = req.path.starts_with("/api/v1/")
        || req.path == "/api/v1"
        || req.path == "/events"
        || req.path == "/ws-ticket";
    if has_weneed && is_weneed_path && has_query_param(req.query.as_deref(), "token") {
        // Native weneedHttp rejects ?token= query secrets. Use POST /api/v1/ws-ticket.
        return Err((
            StatusCode::BAD_REQUEST,
            "weneedHttp forbids '?token=' query credentials; use Authorization Bearer or POST /api/v1/ws-ticket",
        ));
    }

    let Some(expected_secret) = state.secret.as_ref() else {
        // Loopback readOnly or mTLS-authenticated or local ACL'd socket.
        if state.client_auth.required && !conn_meta.has_client_cert {
            return Err((StatusCode::UNAUTHORIZED, "client certificate required"));
        }
        return Ok(());
    };

    // 1. Authorization: Bearer <secret>
    let mut auth_headers = req.headers.get_all(http::header::AUTHORIZATION).iter();
    if let Some(val) = auth_headers.next() {
        if auth_headers.next().is_some() {
            return Err((StatusCode::UNAUTHORIZED, "multiple Authorization headers"));
        }
        let s = val.to_str().map_err(|_| (StatusCode::UNAUTHORIZED, "invalid Authorization header"))?;
        let token = s
            .strip_prefix("Bearer ")
            .or_else(|| s.strip_prefix("bearer "))
            .ok_or((StatusCode::UNAUTHORIZED, "expected Bearer token"))?;
        if constant_time_eq(token.as_bytes(), expected_secret.as_bytes()) {
            return Ok(());
        }
        return Err((StatusCode::UNAUTHORIZED, "invalid API secret"));
    }

    // 2. weneedHttp single-use WebSocket ticket on /events.
    if has_weneed
        && req.is_ws_upgrade
        && matches!(req.path.as_str(), "/api/v1/events" | "/events")
        && let Some(ticket_res) = query_param(req.query.as_deref(), "ticket")
    {
        let ticket = ticket_res.map_err(|()| (StatusCode::UNAUTHORIZED, "malformed ticket"))?;
        if state.ws_tickets.consume(
            &ticket,
            state.auth_gen,
            state.listener_id,
            state.read_only,
        ) {
            return Ok(());
        }
        return Err((StatusCode::UNAUTHORIZED, "invalid or expired WS ticket"));
    }

    // 3. clashCompat ?token=<percent_decoded> for third-party dashboards.
    if has_clash
        && let Some(tok_res) = query_param(req.query.as_deref(), "token")
    {
        let token = tok_res.map_err(|()| (StatusCode::UNAUTHORIZED, "malformed token query"))?;
        if constant_time_eq(token.as_bytes(), expected_secret.as_bytes()) {
            return Ok(());
        }
        return Err((StatusCode::UNAUTHORIZED, "invalid API token"));
    }

    // 4. mTLS fallback only when strong mTLS verified the client cert (readOnly: true cannot bypass secret if secret is configured unless mTLS strong auth is satisfied? Wait: spec allows mTLS OR secret).
    if state.client_auth.strong && conn_meta.has_client_cert && conn_meta.mtls_allows_request() {
        return Ok(());
    }

    Err((StatusCode::UNAUTHORIZED, "missing or invalid credentials"))
}

#[allow(clippy::too_many_lines, reason = "central route table across weneedHttp, clashCompat, prometheus and ui")]
pub(super) async fn dispatch_request(
    req: ParsedHttpRequest,
    state: Arc<ApiEndpointState>,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let has_weneed = state.protocols.contains(&NativeApiProtocol::WeneedHttp);
    let has_clash = state.protocols.contains(&NativeApiProtocol::ClashCompat);
    let has_prom = state.protocols.contains(&NativeApiProtocol::Prometheus);

    // Static Web UI (/ui, /ui/*)
    if let Some(ui) = state.ui.as_ref()
        && matches!(req.method, Method::GET | Method::HEAD)
        && (req.path == "/ui" || req.path == "/ui/" || req.path.starts_with("/ui/"))
    {
        if req.path == "/ui" {
            let mut headers = cors_headers;
            headers.push((LOCATION.as_str().to_owned(), "/ui/".to_owned()));
            return DispatchOutcome::Immediate(ImmediateResponse {
                status: StatusCode::MOVED_PERMANENTLY,
                content_type: None,
                extra_headers: headers,
                body: Vec::new(),
            });
        }
        return serve_static_ui(ui, state.ui_bundle.as_deref(), &req.path, cors_headers);
    }

    // Prometheus metrics (GET /metrics)
    if has_prom && req.path == "/metrics" {
        if !matches!(req.method, Method::GET | Method::HEAD) {
            return DispatchOutcome::json_err(
                StatusCode::METHOD_NOT_ALLOWED,
                "GET or HEAD required",
                cors_headers,
            );
        }
        let body = render_prometheus_metrics(&state);
        return DispatchOutcome::Immediate(ImmediateResponse {
            status: StatusCode::OK,
            content_type: Some("text/plain; version=0.0.4; charset=utf-8"),
            extra_headers: cors_headers,
            body: body.into_bytes(),
        });
    }

    // Native weneedHttp routes
    if has_weneed {
        match (req.method.clone(), req.path.as_str()) {
            (Method::GET | Method::HEAD, "/api/v1/status") => {
                return DispatchOutcome::json(
                    StatusCode::OK,
                    render_weneed_status(&state),
                    cors_headers,
                );
            }
            (Method::GET | Method::HEAD, "/api/v1/version") => {
                let body = format!(
                    "{{\"name\":\"weneed-core\",\"version\":{},\"schema\":\"1.0\"}}",
                    json_str(env!("CARGO_PKG_VERSION"))
                );
                return DispatchOutcome::json(StatusCode::OK, body, cors_headers);
            }
            (Method::GET | Method::HEAD, "/api/v1/stats") => {
                return DispatchOutcome::json(
                    StatusCode::OK,
                    render_weneed_stats(&state),
                    cors_headers,
                );
            }
            (Method::GET | Method::HEAD, "/api/v1/connections") => {
                return DispatchOutcome::json(
                    StatusCode::OK,
                    render_weneed_connections(&state),
                    cors_headers,
                );
            }
            (Method::DELETE, "/api/v1/connections") => {
                if state.read_only {
                    return DispatchOutcome::json_err(
                        StatusCode::FORBIDDEN,
                        "endpoint is readOnly",
                        cors_headers,
                    );
                }
                let handles = state.bridge.handles();
                match handles.stats.close_all_connections() {
                    Ok(closed) => {
                        return DispatchOutcome::json(
                            StatusCode::OK,
                            format!("{{\"closed\":{closed}}}"),
                            cors_headers,
                        );
                    }
                    Err(StatsConnectionsDisabledError) => {
                        return DispatchOutcome::json_err(
                            StatusCode::CONFLICT,
                            "active connection tracking is disabled",
                            cors_headers,
                        );
                    }
                }
            }
            (Method::DELETE, path) if path.starts_with("/api/v1/connections/") => {
                if state.read_only {
                    return DispatchOutcome::json_err(
                        StatusCode::FORBIDDEN,
                        "endpoint is readOnly",
                        cors_headers,
                    );
                }
                let id_str = path.strip_prefix("/api/v1/connections/").unwrap_or("");
                let Ok(conn_id) = id_str.parse::<u64>() else {
                    return DispatchOutcome::json_err(
                        StatusCode::BAD_REQUEST,
                        "invalid numeric connection id",
                        cors_headers,
                    );
                };
                let handles = state.bridge.handles();
                match handles.stats.close_connection(conn_id) {
                    Ok(true) => {
                        return DispatchOutcome::json(
                            StatusCode::OK,
                            format!("{{\"closed\":true,\"id\":{conn_id}}}"),
                            cors_headers,
                        );
                    }
                    Ok(false) => {
                        return DispatchOutcome::json_err(
                            StatusCode::NOT_FOUND,
                            "connection id not found",
                            cors_headers,
                        );
                    }
                    Err(StatsConnectionsDisabledError) => {
                        return DispatchOutcome::json_err(
                            StatusCode::CONFLICT,
                            "active connection tracking is disabled",
                            cors_headers,
                        );
                    }
                }
            }
            (Method::GET | Method::HEAD, path)
                if path == "/api/v1/outbounds" || path.starts_with("/api/v1/outbounds/") =>
            {
                return outbounds::query(&state.bridge.outbound_catalog(), path, cors_headers);
            }
            (Method::GET | Method::HEAD, "/api/v1/groups") => {
                return DispatchOutcome::json(
                    StatusCode::OK,
                    render_weneed_groups(&state),
                    cors_headers,
                );
            }
            (Method::PUT, path) if path.starts_with("/api/v1/groups/") => {
                if state.read_only {
                    return DispatchOutcome::json_err(
                        StatusCode::FORBIDDEN,
                        "endpoint is readOnly",
                        cors_headers,
                    );
                }
                let raw_tag = path.strip_prefix("/api/v1/groups/").unwrap_or("");
                let Ok(tag) = percent_decode(raw_tag) else {
                    return DispatchOutcome::json_err(
                        StatusCode::BAD_REQUEST,
                        "invalid percent-encoded group tag",
                        cors_headers,
                    );
                };
                let selected = match parse_api_group_select_request(&req.body) {
                    Ok(s) => s,
                    Err(msg) => {
                        return DispatchOutcome::json_err(
                            StatusCode::BAD_REQUEST,
                            &msg,
                            cors_headers,
                        );
                    }
                };
                return handle_group_select(&state, &tag, &selected, true, cors_headers).await;
            }
            (Method::GET | Method::HEAD, "/api/v1/mode") => {
                return DispatchOutcome::json(
                    StatusCode::OK,
                    render_weneed_mode(&state),
                    cors_headers,
                );
            }
            (Method::PUT, "/api/v1/mode") => {
                if state.read_only {
                    return DispatchOutcome::json_err(
                        StatusCode::FORBIDDEN,
                        "endpoint is readOnly",
                        cors_headers,
                    );
                }
                let mode = match parse_api_mode_request(&req.body) {
                    Ok(m) => m,
                    Err(msg) => {
                        return DispatchOutcome::json_err(
                            StatusCode::BAD_REQUEST,
                            &msg,
                            cors_headers,
                        );
                    }
                };
                return handle_mode_select(&state, &mode, true, cors_headers).await;
            }
            (Method::GET | Method::HEAD, "/api/v1/rulesets") => {
                return DispatchOutcome::json(
                    StatusCode::OK,
                    render_weneed_rulesets(&state),
                    cors_headers,
                );
            }
            (Method::POST, "/api/v1/ws-ticket" | "/ws-ticket") => {
                if let Err(msg) = parse_api_ws_ticket_request(&req.body) {
                    return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, &msg, cors_headers);
                }
                let ticket = state.ws_tickets.issue(
                    state.auth_gen,
                    state.listener_id,
                    state.read_only,
                );
                let mut body = String::from("{\"ticket\":");
                push_json_str(&mut body, &ticket);
                let _ = write!(body, ",\"expiresInSecs\":{}}}", super::WS_TICKET_TTL_SECS);
                return DispatchOutcome::json(StatusCode::OK, body, cors_headers);
            }
            (Method::POST, "/api/v1/reload") => {
                if state.read_only {
                    return DispatchOutcome::json_err(
                        StatusCode::FORBIDDEN,
                        "endpoint is readOnly",
                        cors_headers,
                    );
                }
                return handle_reload(&state, &req, cors_headers).await;
            }
            (Method::GET | Method::HEAD, "/api/v1/inbounds") => {
                return handle_list_inbounds(&state, cors_headers);
            }
            (method, path) if path.starts_with("/api/v1/inbounds/") => {
                return handle_inbound_subroute(&method, path, &state, &req, cors_headers);
            }
            (Method::GET | Method::HEAD, "/api/v1/endpoints") => {
                return handle_list_endpoints(&state, cors_headers);
            }
            (method, path) if path.starts_with("/api/v1/endpoints/") => {
                return handle_endpoint_subroute(&method, path, &state, &req, cors_headers);
            }
            (Method::GET, "/api/v1/events" | "/events") => {
                let resume = parse_events_resume(&req);
                if req.is_ws_upgrade {
                    let key = req.ws_key.clone().unwrap_or_default();
                    return DispatchOutcome::Stream(
                        StreamKind::EventsWs { resume, key },
                        cors_headers,
                    );
                }
                return DispatchOutcome::Stream(StreamKind::EventsSse { resume }, cors_headers);
            }
            _ => {}
        }
    }

    // Clash-compatible endpoints
    if has_clash {
        match (req.method.clone(), req.path.as_str()) {
            (Method::GET | Method::HEAD, "/") => {
                return DispatchOutcome::json(
                    StatusCode::OK,
                    "{\"hello\":\"weneed\"}",
                    cors_headers,
                );
            }
            (Method::GET | Method::HEAD, "/version") => {
                let body = format!(
                    "{{\"version\":{},\"premium\":true,\"meta\":true}}",
                    json_str(env!("CARGO_PKG_VERSION"))
                );
                return DispatchOutcome::json(StatusCode::OK, body, cors_headers);
            }
            (Method::GET | Method::HEAD, "/configs") => {
                return DispatchOutcome::json(
                    StatusCode::OK,
                    render_clash_configs(&state),
                    cors_headers,
                );
            }
            (Method::PATCH, "/configs") => {
                if state.read_only {
                    return DispatchOutcome::json_err(
                        StatusCode::FORBIDDEN,
                        "endpoint is readOnly",
                        cors_headers,
                    );
                }
                let mode_opt = match parse_clash_configs_patch_request(&req.body) {
                    Ok(m) => m,
                    Err(msg) => {
                        return DispatchOutcome::json_err(
                            StatusCode::BAD_REQUEST,
                            &msg,
                            cors_headers,
                        );
                    }
                };
                if let Some(mode) = mode_opt {
                    return handle_mode_select(&state, &mode, false, cors_headers).await;
                }
                return DispatchOutcome::Immediate(ImmediateResponse {
                    status: StatusCode::NO_CONTENT,
                    content_type: None,
                    extra_headers: cors_headers,
                    body: Vec::new(),
                });
            }
            (Method::GET | Method::HEAD, "/proxies") => {
                return DispatchOutcome::json(
                    StatusCode::OK,
                    render_clash_proxies(&state),
                    cors_headers,
                );
            }
            (Method::GET | Method::HEAD, path) if path.starts_with("/proxies/") => {
                let raw_name = path.strip_prefix("/proxies/").unwrap_or("");
                let Ok(name) = percent_decode(raw_name) else {
                    return DispatchOutcome::json_err(
                        StatusCode::BAD_REQUEST,
                        "invalid proxy name",
                        cors_headers,
                    );
                };
                return match render_clash_single_proxy(&state, &name) {
                    Some(body) => DispatchOutcome::json(StatusCode::OK, body, cors_headers),
                    None => DispatchOutcome::json_err(
                        StatusCode::NOT_FOUND,
                        "proxy not found",
                        cors_headers,
                    ),
                };
            }
            (Method::PUT, path) if path.starts_with("/proxies/") => {
                if state.read_only {
                    return DispatchOutcome::json_err(
                        StatusCode::FORBIDDEN,
                        "endpoint is readOnly",
                        cors_headers,
                    );
                }
                let raw_name = path.strip_prefix("/proxies/").unwrap_or("");
                let Ok(group_name) = percent_decode(raw_name) else {
                    return DispatchOutcome::json_err(
                        StatusCode::BAD_REQUEST,
                        "invalid proxy group name",
                        cors_headers,
                    );
                };
                let selected = match parse_clash_proxy_select_request(&req.body) {
                    Ok(n) => n,
                    Err(msg) => {
                        return DispatchOutcome::json_err(
                            StatusCode::BAD_REQUEST,
                            &msg,
                            cors_headers,
                        );
                    }
                };
                return handle_group_select(&state, &group_name, &selected, false, cors_headers).await;
            }
            (Method::GET | Method::HEAD, "/connections") => {
                return DispatchOutcome::json(
                    StatusCode::OK,
                    render_clash_connections(&state),
                    cors_headers,
                );
            }
            (Method::DELETE, "/connections") => {
                if state.read_only {
                    return DispatchOutcome::json_err(
                        StatusCode::FORBIDDEN,
                        "endpoint is readOnly",
                        cors_headers,
                    );
                }
                let handles = state.bridge.handles();
                match handles.stats.close_all_connections() {
                    Ok(_) => {
                        return DispatchOutcome::Immediate(ImmediateResponse {
                            status: StatusCode::NO_CONTENT,
                            content_type: None,
                            extra_headers: cors_headers,
                            body: Vec::new(),
                        });
                    }
                    Err(StatsConnectionsDisabledError) => {
                        return DispatchOutcome::json_err(
                            StatusCode::CONFLICT,
                            "active connection tracking is disabled",
                            cors_headers,
                        );
                    }
                }
            }
            (Method::DELETE, path) if path.starts_with("/connections/") => {
                if state.read_only {
                    return DispatchOutcome::json_err(
                        StatusCode::FORBIDDEN,
                        "endpoint is readOnly",
                        cors_headers,
                    );
                }
                let id_str = path.strip_prefix("/connections/").unwrap_or("");
                let Ok(conn_id) = id_str.parse::<u64>() else {
                    return DispatchOutcome::json_err(
                        StatusCode::BAD_REQUEST,
                        "invalid connection id",
                        cors_headers,
                    );
                };
                let handles = state.bridge.handles();
                match handles.stats.close_connection(conn_id) {
                    Ok(true) => {
                        return DispatchOutcome::Immediate(ImmediateResponse {
                            status: StatusCode::NO_CONTENT,
                            content_type: None,
                            extra_headers: cors_headers,
                            body: Vec::new(),
                        });
                    }
                    Ok(false) => {
                        return DispatchOutcome::json_err(
                            StatusCode::NOT_FOUND,
                            "connection id not found",
                            cors_headers,
                        );
                    }
                    Err(StatsConnectionsDisabledError) => {
                        return DispatchOutcome::json_err(
                            StatusCode::CONFLICT,
                            "active connection tracking is disabled",
                            cors_headers,
                        );
                    }
                }
            }
            (Method::GET | Method::HEAD, "/rules") => {
                let mut s = String::from("{\"rules\":");
                let rs = render_weneed_rulesets_array(&state);
                s.push_str(&rs);
                s.push('}');
                return DispatchOutcome::json(StatusCode::OK, s, cors_headers);
            }
            (Method::GET, "/traffic") => {
                return DispatchOutcome::Stream(
                    StreamKind::ClashTraffic {
                        ws_key: req.ws_key.clone(),
                    },
                    cors_headers,
                );
            }
            (Method::GET, "/logs") => {
                return DispatchOutcome::Stream(
                    StreamKind::ClashLogs {
                        ws_key: req.ws_key.clone(),
                    },
                    cors_headers,
                );
            }
            _ => {}
        }
    }

    DispatchOutcome::json_err(StatusCode::NOT_FOUND, "endpoint not found", cors_headers)
}

struct StreamIoCtx<'a> {
    extra_headers: Vec<(String, String)>,
    state: Arc<ApiEndpointState>,
    conn_meta: &'a ConnSessionMeta,
    shutdown: CancellationToken,
}

pub(super) async fn run_stream<T: AsyncRead + AsyncWrite + Unpin>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
    kind: StreamKind,
    extra_headers: Vec<(String, String)>,
    state: Arc<ApiEndpointState>,
    conn_meta: &ConnSessionMeta,
    shutdown: CancellationToken,
) {
    let ctx = StreamIoCtx {
        extra_headers,
        state,
        conn_meta,
        shutdown,
    };
    match kind {
        StreamKind::EventsSse { resume } => {
            run_events_sse_stream(io, resume.as_ref(), ctx).await;
        }
        StreamKind::EventsWs { resume, key } => {
            run_events_ws_stream(io, prebuf, resume.as_ref(), &key, ctx).await;
        }
        StreamKind::ClashTraffic { ws_key } => {
            run_clash_traffic_stream(io, ws_key.as_deref(), ctx).await;
        }
        StreamKind::ClashLogs { ws_key } => {
            run_clash_logs_stream(io, ws_key.as_deref(), ctx).await;
        }
    }
}

async fn run_events_sse_stream<T: AsyncRead + AsyncWrite + Unpin>(
    io: &mut T,
    resume: Option<&(Option<String>, u64)>,
    ctx: StreamIoCtx<'_>,
) {
    if write_streaming_headers(
        io,
        "text/event-stream; charset=utf-8",
        false,
        &ctx.extra_headers,
    )
    .await
    .is_err()
    {
        return;
    }
    let resume_ref = resume.map(|(b, seq)| (b.as_deref(), *seq));
    let mut sub = ctx.state.bridge.event_bus.subscribe(resume_ref);
    let mut poll_auth = tokio::time::interval(Duration::from_millis(250));
    poll_auth.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = ctx.shutdown.cancelled() => break,
            () = ctx.state.auth_revoke.cancelled() => {
                let gap = ctx.state.bridge.event_bus.format_sse_frame(&EventDelivery::Gap {
                    reason: "authChanged",
                    dropped_count: 0,
                    from_seq: ctx.state.bridge.event_bus.current_seq().saturating_add(1),
                    next_seq: ctx.state.bridge.event_bus.current_seq().saturating_add(1),
                });
                let _ = io.write_all(gap.as_bytes()).await;
                let _ = io.flush().await;
                break;
            }
            _ = poll_auth.tick(), if ConnSessionMeta::has_live_auth_checks(&ctx.state) => {
                if !ctx.conn_meta.still_authorized(&ctx.state) {
                    break;
                }
            }
            delivery = sub.next() => {
                let frame = ctx.state.bridge.event_bus.format_sse_frame(&delivery);
                if io.write_all(frame.as_bytes()).await.is_err() {
                    break;
                }
                if io.flush().await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = io.shutdown().await;
}

async fn run_events_ws_stream<T: AsyncRead + AsyncWrite + Unpin>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
    resume: Option<&(Option<String>, u64)>,
    key: &str,
    ctx: StreamIoCtx<'_>,
) {
    if send_upgrade_101(io, key, &ctx.extra_headers).await.is_err() {
        return;
    }
    let resume_ref = resume.map(|(b, seq)| (b.as_deref(), *seq));
    let mut sub = ctx.state.bridge.event_bus.subscribe(resume_ref);
    let mut poll_auth = tokio::time::interval(Duration::from_millis(250));
    poll_auth.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = ctx.shutdown.cancelled() => {
                let _ = write_server_frame(io, OP_CLOSE, &[]).await;
                break;
            }
            () = ctx.state.auth_revoke.cancelled() => {
                let gap = ctx.state.bridge.event_bus.format_delivery_json(&EventDelivery::Gap {
                    reason: "authChanged",
                    dropped_count: 0,
                    from_seq: ctx.state.bridge.event_bus.current_seq().saturating_add(1),
                    next_seq: ctx.state.bridge.event_bus.current_seq().saturating_add(1),
                });
                let _ = write_server_frame(io, OP_TEXT, gap.as_bytes()).await;
                let _ = write_server_frame(io, OP_CLOSE, &[]).await;
                break;
            }
            _ = poll_auth.tick(), if ConnSessionMeta::has_live_auth_checks(&ctx.state) => {
                if !ctx.conn_meta.still_authorized(&ctx.state) {
                    let _ = write_server_frame(io, OP_CLOSE, &[]).await;
                    break;
                }
            }
            client = read_client_frame(io, prebuf) => {
                match client {
                    Ok(WsClientFrame::Ping(p)) => {
                        if write_server_frame(io, OP_PONG, &p).await.is_err() {
                            break;
                        }
                    }
                    Ok(WsClientFrame::Close | WsClientFrame::Eof) | Err(_) => {
                        let _ = write_server_frame(io, OP_CLOSE, &[]).await;
                        break;
                    }
                    Ok(_) => {}
                }
            }
            delivery = sub.next() => {
                let json = ctx.state.bridge.event_bus.format_delivery_json(&delivery);
                if write_server_frame(io, OP_TEXT, json.as_bytes()).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = io.shutdown().await;
}

async fn run_clash_traffic_stream<T: AsyncRead + AsyncWrite + Unpin>(
    io: &mut T,
    ws_key: Option<&str>,
    ctx: StreamIoCtx<'_>,
) {
    if let Some(key) = ws_key {
        if send_upgrade_101(io, key, &ctx.extra_headers).await.is_err() {
            return;
        }
    } else if write_streaming_headers(
        io,
        "application/json; charset=utf-8",
        true,
        &ctx.extra_headers,
    )
    .await
    .is_err()
    {
        return;
    }
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut prev_up = 0u64;
    let mut prev_down = 0u64;
    loop {
        tokio::select! {
            biased;
            () = ctx.shutdown.cancelled() => break,
            () = ctx.state.auth_revoke.cancelled() => break,
            _ = ticker.tick() => {
                if !ctx.conn_meta.still_authorized(&ctx.state) {
                    break;
                }
                let (up_tot, down_tot) = total_bytes(&ctx.state);
                let up_rate = up_tot.saturating_sub(prev_up);
                let down_rate = down_tot.saturating_sub(prev_down);
                prev_up = up_tot;
                prev_down = down_tot;
                let payload = format!("{{\"up\":{up_rate},\"down\":{down_rate},\"uploadTotal\":{up_tot},\"downloadTotal\":{down_tot}}}\n");
                let res = if ws_key.is_some() {
                    write_server_frame(io, OP_TEXT, payload.trim_end().as_bytes()).await
                } else {
                    write_http_chunk(io, payload.as_bytes()).await
                };
                if res.is_err() {
                    break;
                }
            }
        }
    }
    let _ = io.shutdown().await;
}

async fn run_clash_logs_stream<T: AsyncRead + AsyncWrite + Unpin>(
    io: &mut T,
    ws_key: Option<&str>,
    ctx: StreamIoCtx<'_>,
) {
    if let Some(key) = ws_key {
        if send_upgrade_101(io, key, &ctx.extra_headers).await.is_err() {
            return;
        }
    } else if write_streaming_headers(
        io,
        "application/json; charset=utf-8",
        true,
        &ctx.extra_headers,
    )
    .await
    .is_err()
    {
        return;
    }
    let mut sub = ctx.state.bridge.event_bus.subscribe(None);
    let mut poll_auth = tokio::time::interval(Duration::from_millis(250));
    poll_auth.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = ctx.shutdown.cancelled() => {
                if ws_key.is_some() {
                    let _ = write_server_frame(io, OP_CLOSE, &[]).await;
                }
                break;
            }
            () = ctx.state.auth_revoke.cancelled() => {
                if ws_key.is_some() {
                    let _ = write_server_frame(io, OP_CLOSE, &[]).await;
                }
                break;
            }
            _ = poll_auth.tick(), if ConnSessionMeta::has_live_auth_checks(&ctx.state) => {
                if !ctx.conn_meta.still_authorized(&ctx.state) {
                    if ws_key.is_some() {
                        let _ = write_server_frame(io, OP_CLOSE, &[]).await;
                    }
                    break;
                }
            }
            delivery = sub.next() => {
                if !ctx.conn_meta.still_authorized(&ctx.state) {
                    if ws_key.is_some() {
                        let _ = write_server_frame(io, OP_CLOSE, &[]).await;
                    }
                    break;
                }
                let raw = ctx.state.bridge.event_bus.format_delivery_json(&delivery);
                let mut line = String::from("{\"type\":\"info\",\"payload\":");
                push_json_str(&mut line, &raw);
                line.push_str("}\n");
                let res = if ws_key.is_some() {
                    write_server_frame(io, OP_TEXT, line.trim_end().as_bytes()).await
                } else {
                    write_http_chunk(io, line.as_bytes()).await
                };
                if res.is_err() {
                    break;
                }
            }
        }
    }
    let _ = io.shutdown().await;
}

fn parse_events_resume(req: &ParsedHttpRequest) -> Option<(Option<String>, u64)> {
    if let Some(since_res) = query_param(req.query.as_deref(), "sinceSeq")
        && let Ok(seq_str) = since_res
        && let Ok(seq) = seq_str.parse::<u64>()
    {
        let boot = query_param(req.query.as_deref(), "bootId").and_then(Result::ok);
        return Some((boot, seq));
    }
    if let Some(last_id) = req.headers.get("last-event-id").and_then(|v| v.to_str().ok())
        && let Some((boot, seq)) = parse_last_event_id(last_id)
    {
        return Some((boot.map(ToOwned::to_owned), seq));
    }
    None
}

fn selection_job_error(
    error: super::bridge::SelectionJobError,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    use super::bridge::SelectionJobError;

    let (status, message) = match error {
        SelectionJobError::Revoked => (StatusCode::UNAUTHORIZED, "authorization revoked"),
        SelectionJobError::WorkerUnavailable => (StatusCode::INTERNAL_SERVER_ERROR, "selection worker failed"),
    };
    DispatchOutcome::json_err(status, message, cors_headers)
}

pub(super) async fn handle_group_select(
    state: &ApiEndpointState,
    group_tag: &str,
    member_tag: &str,
    weneed_shape: bool,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let group = group_tag.to_owned();
    let member = member_tag.to_owned();
    let result = state.bridge.run_selection(&state.auth_revoke, move |handles| {
        handles.outbound_groups
            .ok_or(crate::OutboundGroupSelectError::GroupNotFound)?
            .select_member(&group, &member)
    }).await;
    let result = match result {
        Ok(result) => result,
        Err(error) => return selection_job_error(error, cors_headers),
    };
    match result {
        Ok(changed) => {
            if weneed_shape {
                let mut body = String::from("{\"ok\":true,\"group\":");
                push_json_str(&mut body, group_tag);
                body.push_str(",\"selected\":");
                push_json_str(&mut body, member_tag);
                let _ = write!(body, ",\"changed\":{changed}}}");
                DispatchOutcome::json(StatusCode::OK, body, cors_headers)
            } else {
                DispatchOutcome::Immediate(ImmediateResponse {
                    status: StatusCode::NO_CONTENT,
                    content_type: None,
                    extra_headers: cors_headers,
                    body: Vec::new(),
                })
            }
        }
        Err(crate::OutboundGroupSelectError::GroupNotFound | crate::OutboundGroupSelectError::MemberNotFound) => {
            DispatchOutcome::json_err(StatusCode::NOT_FOUND, "group or member not found", cors_headers)
        }
        Err(crate::OutboundGroupSelectError::NotSelectable) => {
            DispatchOutcome::json_err(StatusCode::BAD_REQUEST, "group is not selector", cors_headers)
        }
        Err(crate::OutboundGroupSelectError::GenerationInactive) => {
            DispatchOutcome::json_err(StatusCode::CONFLICT, "selection generation is inactive", cors_headers)
        }
        Err(crate::OutboundGroupSelectError::PersistenceFailed) => {
            DispatchOutcome::json_err(StatusCode::INTERNAL_SERVER_ERROR, "failed to persist group selection", cors_headers)
        }
    }
}

pub(super) async fn handle_mode_select(
    state: &ApiEndpointState,
    mode: &str,
    weneed_shape: bool,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let candidate = mode.to_owned();
    let result = state.bridge.run_selection(&state.auth_revoke, move |handles| {
        handles.route_mode
            .ok_or(crate::RouteModeSelectError::NotConfigured)?
            .select(&candidate)
    }).await;
    let result = match result {
        Ok(result) => result,
        Err(error) => return selection_job_error(error, cors_headers),
    };
    match result {
        Ok((canonical, changed)) => {
            if weneed_shape {
                let mut body = String::from("{\"ok\":true,\"mode\":");
                push_json_str(&mut body, &canonical);
                let _ = write!(body, ",\"changed\":{changed}}}");
                DispatchOutcome::json(StatusCode::OK, body, cors_headers)
            } else {
                DispatchOutcome::Immediate(ImmediateResponse {
                    status: StatusCode::NO_CONTENT,
                    content_type: None,
                    extra_headers: cors_headers,
                    body: Vec::new(),
                })
            }
        }
        Err(crate::RouteModeSelectError::NotConfigured) => {
            DispatchOutcome::json_err(StatusCode::NOT_FOUND, "route.modes is not configured", cors_headers)
        }
        Err(crate::RouteModeSelectError::UnknownMode) => {
            DispatchOutcome::json_err(StatusCode::BAD_REQUEST, "unknown route mode", cors_headers)
        }
        Err(crate::RouteModeSelectError::GenerationInactive) => {
            DispatchOutcome::json_err(StatusCode::CONFLICT, "selection generation is inactive", cors_headers)
        }
        Err(crate::RouteModeSelectError::PersistenceFailed) => {
            DispatchOutcome::json_err(StatusCode::INTERNAL_SERVER_ERROR, "failed to persist route mode", cors_headers)
        }
    }
}

mod endpoints_reload;
mod inbounds;
mod outbounds;
mod renderers;
use endpoints_reload::{handle_endpoint_subroute, handle_list_endpoints};
pub(super) use endpoints_reload::{execute_reload_op, handle_reload};
use inbounds::{handle_inbound_subroute, handle_list_inbounds};
pub(super) use renderers::{
    render_clash_configs, render_clash_proxies, render_prometheus_metrics,
    render_weneed_connections, render_weneed_groups, render_weneed_mode,
    render_weneed_stats, render_weneed_status, send_immediate, total_bytes,
};
use renderers::{
    json_str, render_clash_connections, render_clash_single_proxy,
    render_weneed_rulesets, render_weneed_rulesets_array, serve_static_ui,
};
