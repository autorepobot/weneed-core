// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A stream may park after its headers. Admit the head before allocating for
//! DATA, then dispatch against one current listener snapshot after the wait.
use std::sync::Arc;

use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use weneed_config_adapter::NativeApiProtocol;
use weneed_reality_server_flight::CancellationToken;

use super::rpc_handlers::{dispatch_grpc_rpc, send_grpc_error};
use super::{
    GRPC_INVALID_ARGUMENT, GRPC_PERMISSION_DENIED, GRPC_UNAUTHENTICATED, GRPC_UNIMPLEMENTED,
    H2_STREAM_BODY_TIMEOUT, MAX_GRPC_MESSAGE_BYTES, run_h2_stream, send_h2_json_err,
    send_h2_raw_response,
};
use crate::api_runtime::handlers::{DispatchOutcome, dispatch_request, verify_credentials};
use crate::api_runtime::http_wire::{
    DEFAULT_MAX_BODY_BYTES, ParsedHttpRequest, RELOAD_MAX_BODY_BYTES, validate_loopback_host,
};
use crate::api_runtime::listener_io::{
    check_write_csrf_gate, evaluate_origin_and_cors, preflight_headers,
};
use crate::api_runtime::{
    ApiEndpointState, ApiPhysicalListener, ConnSessionMeta, constant_time_eq,
};

struct Head {
    request: ParsedHttpRequest,
    grpc: bool,
    authority: Option<String>,
}

struct Admission {
    state: Arc<ApiEndpointState>,
    cors: Vec<(String, String)>,
}

impl Head {
    fn split(req: http::Request<RecvStream>) -> (Self, RecvStream) {
        let grpc = is_grpc_request(&req);
        let (parts, body) = req.into_parts();
        let mut headers = parts.headers;
        let authority = parts
            .uri
            .authority()
            .map(|a| a.as_str().to_owned())
            .or_else(|| {
                headers
                    .get(HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            });
        if !headers.contains_key(HOST)
            && let Some(auth) = &authority
            && let Ok(value) = HeaderValue::from_str(auth)
        {
            headers.insert(HOST, value);
        }
        let request = ParsedHttpRequest {
            method: parts.method,
            path: parts.uri.path().to_owned(),
            query: parts.uri.query().map(str::to_owned),
            headers,
            body: Vec::new(),
            keep_alive: true,
            is_ws_upgrade: false,
            ws_key: None,
        };
        (
            Self {
                request,
                grpc,
                authority,
            },
            body,
        )
    }

    fn body_limit(&self) -> usize {
        if self.grpc {
            MAX_GRPC_MESSAGE_BYTES + 5
        } else if self.request.path == "/api/v1/reload" {
            RELOAD_MAX_BODY_BYTES
        } else {
            DEFAULT_MAX_BODY_BYTES
        }
    }

    fn reject(
        &self,
        respond: &mut SendResponse<Bytes>,
        grpc_code: &'static str,
        status: StatusCode,
        grpc_message: &str,
        http_message: &str,
    ) {
        if self.grpc {
            send_grpc_error(respond, grpc_code, grpc_message);
        } else {
            send_h2_json_err(
                respond,
                status,
                http_message,
                &[],
                self.request.method == Method::HEAD,
            );
        }
    }

    fn revoked(&self, state: &ApiEndpointState, respond: &mut SendResponse<Bytes>) {
        state
            .bridge
            .event_bus
            .publish_auth_failure("authEpochRevoked", &self.request.path);
        let (code, status) = if state.acl_revoked {
            (GRPC_PERMISSION_DENIED, StatusCode::FORBIDDEN)
        } else {
            (GRPC_UNAUTHENTICATED, StatusCode::UNAUTHORIZED)
        };
        let reason = "authentication session expired or revoked";
        self.reject(respond, code, status, reason, reason);
    }

    fn admit(
        &self,
        listener: &ApiPhysicalListener,
        meta: &ConnSessionMeta,
        respond: &mut SendResponse<Bytes>,
    ) -> Option<Admission> {
        #[cfg(unix)]
        crate::api_runtime::listener_io::enforce_unix_acl_tick(listener);
        let state = listener.current_state();
        let req = &self.request;
        if !meta.still_authorized(&state) {
            self.revoked(&state, respond);
            return None;
        }
        let host = self.authority.as_deref();
        if state.transport.is_tcp
            && state.transport.is_loopback
            && let Err(status) = validate_loopback_host(host, state.listen_port)
        {
            state
                .bridge
                .event_bus
                .publish_auth_failure("loopbackHostRejected", &req.path);
            self.reject(
                respond,
                GRPC_PERMISSION_DENIED,
                status,
                "Host header forbidden on loopback listener",
                "Host header forbidden on loopback management listener",
            );
            return None;
        }
        let (cors, allowed, origin) =
            evaluate_origin_and_cors(&req.headers, &state, host, meta.is_tls);
        if state.transport.is_tcp && !allowed {
            state
                .bridge
                .event_bus
                .publish_auth_failure("originForbidden", &req.path);
            self.reject(
                respond,
                GRPC_PERMISSION_DENIED,
                StatusCode::FORBIDDEN,
                "Origin not allowed",
                "Origin not allowed",
            );
            return None;
        }
        if self.grpc {
            if !state.protocols.contains(&NativeApiProtocol::Grpc) {
                send_grpc_error(
                    respond,
                    GRPC_UNIMPLEMENTED,
                    "grpc protocol is disabled on this endpoint",
                );
                return None;
            }
            if let Err((code, msg)) = verify_grpc_credentials(&req.headers, &state, meta) {
                state
                    .bridge
                    .event_bus
                    .publish_auth_failure("credentialsRejected", &req.path);
                send_grpc_error(respond, code, msg);
                return None;
            }
        } else {
            if req.method == Method::OPTIONS {
                send_h2_cors_preflight(respond, &state, &req.headers, cors);
                return None;
            }
            if !enforce_h2_write_csrf_gate(req, &state, origin.as_deref(), respond, &cors) {
                return None;
            }
            // H2 does not perform a WebSocket upgrade. Rechecking credentials
            // here cannot spend a one-use upgrade ticket.
            if let Err((status, msg)) = verify_credentials(req, &state, meta) {
                state
                    .bridge
                    .event_bus
                    .publish_auth_failure("credentialsRejected", &req.path);
                send_h2_json_err(respond, status, msg, &cors, req.method == Method::HEAD);
                return None;
            }
        }
        Some(Admission { state, cors })
    }
}

pub(super) async fn handle_h2_stream(
    phys: Arc<ApiPhysicalListener>,
    req: http::Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    conn_meta: Arc<ConnSessionMeta>,
    stop: CancellationToken,
) {
    let (mut head, body) = Head::split(req);
    let Some(initial) = head.admit(&phys, &conn_meta, &mut respond) else {
        return;
    };
    let (admission, failure) = if body.is_end_stream() {
        (initial, None)
    } else {
        // Hold only the epoch token while parked. The owner may replace the
        // control bridge or CORS policy without rotating credentials.
        let revoke = initial.state.auth_revoke.clone();
        drop(initial);
        let received = tokio::select! {
            biased;
            () = revoke.cancelled() => {
                head.revoked(&phys.current_state(), &mut respond);
                return;
            }
            received = read_h2_body(body, head.body_limit(), &stop) => received,
        };
        if revoke.is_cancelled() {
            head.revoked(&phys.current_state(), &mut respond);
            return;
        }
        let failure = match received {
            Ok(bytes) => {
                head.request.body = bytes;
                None
            }
            Err(msg) => Some(msg),
        };
        let Some(current) = head.admit(&phys, &conn_meta, &mut respond) else {
            return;
        };
        (current, failure)
    };
    // A stream may be queued with END_STREAM before its task first runs.
    // Stop only undispatched work. A running reload still owns its reply.
    if stop.is_cancelled() {
        respond.send_reset(h2::Reason::CANCEL);
        return;
    }
    let Admission { state, cors } = admission;
    if let Some(msg) = failure {
        if head.grpc {
            send_grpc_error(&mut respond, GRPC_INVALID_ARGUMENT, msg);
        } else {
            send_h2_json_err(
                &mut respond,
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large or timed out",
                &cors,
                head.request.method == Method::HEAD,
            );
        }
        return;
    }
    if head.grpc {
        dispatch_grpc_rpc(
            phys,
            state,
            conn_meta,
            &head.request.path,
            &head.request.body,
            respond,
            stop,
        )
        .await;
    } else {
        dispatch_http(
            phys,
            state,
            conn_meta,
            head.request,
            cors,
            &mut respond,
            stop,
        )
        .await;
    }
}

async fn dispatch_http(
    phys: Arc<ApiPhysicalListener>,
    st: Arc<ApiEndpointState>,
    conn_meta: Arc<ConnSessionMeta>,
    parsed: ParsedHttpRequest,
    cors_headers: Vec<(String, String)>,
    respond: &mut SendResponse<Bytes>,
    stop: CancellationToken,
) {
    let is_head = parsed.method == Method::HEAD;
    let _reply = (parsed.method == Method::POST && parsed.path == "/api/v1/reload")
        .then(|| phys.reload_reply());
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
            run_h2_stream(
                Arc::clone(&phys),
                respond,
                kind,
                &extra_headers,
                st,
                &conn_meta,
                stop,
            )
            .await;
        }
    }
}

fn send_h2_cors_preflight(
    respond: &mut SendResponse<Bytes>,
    state: &ApiEndpointState,
    headers: &HeaderMap,
    cors: Vec<(String, String)>,
) {
    let preflight = preflight_headers(state, headers, cors);
    send_h2_raw_response(
        respond,
        StatusCode::NO_CONTENT,
        None,
        &preflight,
        Vec::new(),
        false,
    );
}

fn enforce_h2_write_csrf_gate(
    parsed: &ParsedHttpRequest,
    st: &ApiEndpointState,
    normalized_origin: Option<&str>,
    respond: &mut SendResponse<Bytes>,
    cors_headers: &[(String, String)],
) -> bool {
    if st.transport.is_tcp
        && matches!(
            parsed.method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
        && let Err((status, msg)) = check_write_csrf_gate(parsed, st, normalized_origin)
    {
        st.bridge
            .event_bus
            .publish_auth_failure("csrfGateRejected", &parsed.path);
        send_h2_json_err(
            respond,
            status,
            msg,
            cors_headers,
            parsed.method == Method::HEAD,
        );
        return false;
    }
    true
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
            return Err((
                GRPC_UNAUTHENTICATED,
                "multiple authorization metadata entries",
            ));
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
        recv.flow_control()
            .release_capacity(chunk.len())
            .map_err(|_| "failed returning H2 body capacity")?;
    }
}
