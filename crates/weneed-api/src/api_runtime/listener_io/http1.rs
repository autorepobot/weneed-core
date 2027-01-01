// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! HTTP/1 connection owner. Reject inadmissible heads without requesting the
//! payload. Only a completely consumed request can yield a reusable connection.

use std::io;
use std::sync::Arc;

use http::{Method, StatusCode, header::HOST};
use tokio::io::AsyncWriteExt;
use weneed_config_adapter::NativeLogLevel;
use weneed_reality_server_flight::CancellationToken;

use super::{
    API_REQUEST_TIMEOUT, ApiEndpointState, ApiPhysicalListener, BoxedApiIo, ConnSessionMeta,
    JSON_REQUIRED, check_write_csrf_gate, evaluate_origin_and_cors, is_application_json,
    preflight_headers,
};
use crate::api_runtime::handlers::{
    DispatchOutcome, ImmediateResponse, StreamIoCtx, dispatch_request, error_response, run_stream,
    send_immediate, verify_credentials,
};
use crate::api_runtime::http_wire::{
    BodyMode, BodyReadError, ParsedHttpRequest, read_http_head, validate_loopback_host,
};

type CorsHeaders = Vec<(String, String)>;

struct Admission {
    state: Arc<ApiEndpointState>,
    cors: CorsHeaders,
}

// Event streams finish their own framing and bound their final writes. Do
// not retry a cancelled or partial stream through an unbounded shutdown.
enum SessionEnd {
    Http,
    Stream,
}

struct Session {
    listener: Arc<ApiPhysicalListener>,
    meta: ConnSessionMeta,
    accept_stop: CancellationToken,
    stop: CancellationToken,
}

fn revoked(state: &ApiEndpointState, path: &str) -> ImmediateResponse {
    state
        .bridge
        .event_bus
        .publish_auth_failure("authEpochRevoked", path);
    let status = if state.acl_revoked {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::UNAUTHORIZED
    };
    error_response(
        status,
        "authentication session expired or revoked",
        Vec::new(),
    )
}

fn framing_error(status: StatusCode) -> ImmediateResponse {
    error_response(
        status,
        status.canonical_reason().unwrap_or("bad request"),
        Vec::new(),
    )
}

fn is_tcp_write(req: &ParsedHttpRequest, state: &ApiEndpointState) -> bool {
    state.transport.is_tcp
        && matches!(
            req.method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
}

fn body_mode(req: &ParsedHttpRequest, state: &ApiEndpointState) -> BodyMode {
    if matches!(req.method, Method::OPTIONS | Method::GET | Method::HEAD) {
        // These routes never inspect payloads, including unauthenticated
        // preflight and static UI requests. Preserve pipelining boundaries.
        BodyMode::Discard
    } else if is_tcp_write(req, state) && !is_application_json(&req.headers) {
        BodyMode::EmptyOnly
    } else {
        BodyMode::Collect
    }
}

impl Session {
    fn admit(
        &self,
        req: &ParsedHttpRequest,
        declares_content: bool,
    ) -> Result<Admission, ImmediateResponse> {
        #[cfg(unix)]
        super::enforce_unix_acl_tick(&self.listener);
        let state = self.listener.current_state();
        if !self.meta.still_authorized(&state) {
            return Err(revoked(&state, &req.path));
        }
        let reject = |kind, status, message, headers| {
            state.bridge.event_bus.publish_auth_failure(kind, &req.path);
            error_response(status, message, headers)
        };
        let host = req.headers.get(HOST).and_then(|v| v.to_str().ok());
        if state.transport.is_tcp
            && state.transport.is_loopback
            && let Err(status) = validate_loopback_host(host, state.listen_port)
        {
            return Err(reject(
                "loopbackHostRejected",
                status,
                "Host header forbidden on loopback management listener",
                Vec::new(),
            ));
        }
        let (cors, origin_ok, origin) =
            evaluate_origin_and_cors(&req.headers, &state, host, self.meta.is_tls);
        if state.transport.is_tcp && !origin_ok {
            return Err(reject(
                "originForbidden",
                StatusCode::FORBIDDEN,
                "Origin not allowed",
                Vec::new(),
            ));
        }
        if req.method != Method::OPTIONS {
            if is_tcp_write(req, &state) {
                if let Err((status, msg)) = check_write_csrf_gate(req, &state, origin.as_deref()) {
                    return Err(reject("csrfGateRejected", status, msg, cors));
                }
                if declares_content && !is_application_json(&req.headers) {
                    return Err(reject(
                        "csrfGateRejected",
                        StatusCode::FORBIDDEN,
                        JSON_REQUIRED,
                        cors,
                    ));
                }
            }
            if let Err((status, msg)) = verify_credentials(req, &state, &self.meta) {
                return Err(reject("credentialsRejected", status, msg, cors));
            }
        }
        Ok(Admission { state, cors })
    }

    async fn receive(
        &self,
        io: &mut BoxedApiIo,
        prebuf: &mut Vec<u8>,
    ) -> Result<Option<(ParsedHttpRequest, Admission)>, (ImmediateResponse, bool)> {
        let Some((mut req, body)) = read_http_head(io, API_REQUEST_TIMEOUT, prebuf)
            .await
            .map_err(|status| (framing_error(status), prebuf.starts_with(b"HEAD ")))?
        else {
            return Ok(None);
        };
        let head = req.method == Method::HEAD;
        let first = self
            .admit(&req, body.declares_content())
            .map_err(|e| (e, head))?;
        if body.is_empty() {
            // WebSocket upgrades are bodyless. Never spend the ticket twice.
            return Ok(Some((req, first)));
        }
        let mode = body_mode(&req, &first.state);
        let revoke = first.state.auth_revoke.clone();
        // Do not pin an old control bridge across a stalled upload.
        drop(first);
        let read = tokio::select! {
            biased;
            () = revoke.cancelled() => return Err((revoked(&self.listener.current_state(), &req.path), head)),
            result = body.consume(io, prebuf, mode, API_REQUEST_TIMEOUT) => result,
        };
        if revoke.is_cancelled() {
            return Err((revoked(&self.listener.current_state(), &req.path), head));
        }
        match read {
            Ok(data) => req.body = data,
            Err(BodyReadError::Framing(status)) => return Err((framing_error(status), head)),
            Err(BodyReadError::UnexpectedContent) => {
                // A nonzero chunk was declared, not consumed. Re-evaluate
                // policy for this rejection and never reuse the connection.
                let failure = match self.admit(&req, true) {
                    Err(rejected) => rejected,
                    Ok(_) => framing_error(StatusCode::BAD_REQUEST),
                };
                return Err((failure, head));
            }
        }
        // A reload can change CORS or the destination bridge without rotating
        // credentials. Bind dispatch to the latest coherent endpoint snapshot.
        let current = self
            .admit(&req, !req.body.is_empty())
            .map_err(|e| (e, head))?;
        Ok(Some((req, current)))
    }

    async fn run(&self, io: &mut BoxedApiIo) -> io::Result<SessionEnd> {
        let mut prebuf = Vec::with_capacity(4096);
        loop {
            let result = tokio::select! {
                biased;
                () = self.accept_stop.cancelled() => return Ok(SessionEnd::Http),
                () = self.stop.cancelled() => return Ok(SessionEnd::Http),
                result = self.receive(io, &mut prebuf) => result,
            };
            let (req, Admission { state, cors }) = match result {
                Ok(Some(value)) => value,
                Ok(None) => return Ok(SessionEnd::Http),
                Err((response, head)) => {
                    send_immediate(io, response, false, head).await?;
                    return Ok(SessionEnd::Http);
                }
            };
            let head = req.method == Method::HEAD;
            let keep_alive = req.keep_alive;
            let _reply = (req.method == Method::POST && req.path == "/api/v1/reload")
                .then(|| self.listener.reload_reply());
            let response = if req.method == Method::OPTIONS {
                DispatchOutcome::Immediate(ImmediateResponse {
                    status: StatusCode::NO_CONTENT,
                    content_type: None,
                    extra_headers: preflight_headers(&state, &req.headers, cors),
                    body: Vec::new(),
                })
            } else {
                dispatch_request(req, Arc::clone(&state), cors).await
            };
            match response {
                DispatchOutcome::Immediate(reply) => {
                    let reuse = keep_alive
                        && !self.accept_stop.is_cancelled()
                        && self.listener.current_state().auth_gen == self.meta.conn_auth_gen;
                    send_immediate(io, reply, reuse, head).await?;
                    if !reuse {
                        return Ok(SessionEnd::Http);
                    }
                }
                DispatchOutcome::Stream(kind, extra_headers) => {
                    run_stream(
                        io,
                        &mut prebuf,
                        kind,
                        StreamIoCtx {
                            extra_headers,
                            state,
                            conn_meta: &self.meta,
                            shutdown: self.stop.clone(),
                            listener: Some(&self.listener),
                        },
                    )
                    .await;
                    return Ok(SessionEnd::Stream);
                }
            }
        }
    }
}

pub(super) async fn serve_http_io(
    listener: Arc<ApiPhysicalListener>,
    mut io: BoxedApiIo,
    meta: ConnSessionMeta,
    accept_stop: CancellationToken,
    stop: CancellationToken,
) {
    let session = Session {
        listener,
        meta,
        accept_stop,
        stop,
    };
    let result = session.run(&mut io).await;
    if matches!(result, Ok(SessionEnd::Stream)) {
        return;
    }
    let closed = io.shutdown().await;
    if let Err(error) = result.and(closed)
        && let Some(log) = session
            .listener
            .current_state()
            .bridge
            .handles()
            .log_runtime
    {
        log.emit_runtime(
            NativeLogLevel::Debug,
            "api",
            &format!("HTTP/1 management connection ended with {:?}", error.kind()),
        );
    }
}
