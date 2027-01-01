// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::api_runtime::ApiReloadOutcome;
use super::inbounds::{
    get_inbound_accounts_or_503, map_inbound_account_err, merge_expected_gen,
    parse_if_match_gen,
};

pub(super) fn handle_list_endpoints(
    state: &ApiEndpointState,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let mgr = match get_inbound_accounts_or_503(state, &cors_headers) {
        Ok(m) => m,
        Err(unavailable) => return unavailable,
    };
    let (config_gen, has_mut, list) = match state.bridge.read_endpoint_view(
        &mgr, &state.auth_revoke, |accounts| Ok(accounts.list_endpoints()),
    ) {
        Ok(view) => view,
        Err(err) => return map_inbound_account_err(err, cors_headers),
    };
    let mut s = String::with_capacity(256);
    let _ = write!(
        s,
        "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"endpoints\":["
    );
    for (idx, item) in list.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        s.push_str("{\"tag\":");
        push_json_str(&mut s, &item.tag);
        s.push_str(",\"type\":");
        push_json_str(&mut s, item.endpoint_type);
        let _ = write!(
            s,
            ",\"acceptInbound\":{},\"peerCount\":{},\"enabledPeerCount\":{}}}",
            item.accept_inbound, item.peer_count, item.enabled_peer_count
        );
    }
    s.push_str("]}");
    DispatchOutcome::json(StatusCode::OK, s, cors_headers)
}

// Only collection queries match a name. Single-object paths always carry
// the opaque account ID returned by the collection or a confirmed mutation.
fn exact_peer_name(query: Option<&str>) -> Result<Option<String>, &'static str> {
    let mut names = query.unwrap_or_default().split('&').filter_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (key == "name").then_some(value)
    });
    let name = names.next();
    if names.next().is_some() {
        return Err("multiple peer name filters");
    }
    name.map(percent_decode)
        .transpose()
        .map_err(|()| "invalid percent-encoded peer name")
}

pub(super) async fn handle_endpoint_subroute(
    method: &Method,
    path: &str,
    state: &ApiEndpointState,
    req: &ParsedHttpRequest,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let sub_path = path.strip_prefix("/api/v1/endpoints/").unwrap_or("");
    let segs: Vec<&str> = sub_path.split('/').collect();
    if segs.iter().any(|s| s.is_empty()) {
        return DispatchOutcome::json_err(StatusCode::NOT_FOUND, "not found", cors_headers);
    }

    match segs.as_slice() {
        [raw_tag, "peers" | "users"] => {
            let Ok(tag) = percent_decode(raw_tag) else {
                return DispatchOutcome::json_err(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoded endpoint tag",
                    cors_headers,
                );
            };
            let mgr = match get_inbound_accounts_or_503(state, &cors_headers) {
                Ok(m) => m,
                Err(unavailable) => return unavailable,
            };
            if matches!(*method, Method::GET | Method::HEAD) {
                let name = match exact_peer_name(req.query.as_deref()) {
                    Ok(filter) => filter,
                    Err(message) => return DispatchOutcome::json_err(
                        StatusCode::BAD_REQUEST, message, cors_headers,
                    ),
                };
                let (config_gen, has_mut, (endpoint_type, mut peers)) = match state.bridge.read_endpoint_view(
                    &mgr, &state.auth_revoke, |accounts| accounts.list_endpoint_peers(&tag),
                ) {
                    Ok(view) => view,
                    Err(err) => return map_inbound_account_err(err, cors_headers),
                };
                if let Some(name) = name.as_deref() {
                    peers.retain(|peer| peer.name.as_ref() == name);
                }
                let mut s = String::with_capacity(256);
                let _ = write!(
                    s,
                    "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"endpoint\":"
                );
                push_json_str(&mut s, &tag);
                s.push_str(",\"type\":");
                push_json_str(&mut s, endpoint_type);
                s.push_str(",\"peers\":[");
                for (idx, p) in peers.iter().enumerate() {
                    if idx > 0 {
                        s.push(',');
                    }
                    p.push_json(&mut s);
                }
                s.push_str("]}");
                return DispatchOutcome::json(StatusCode::OK, s, cors_headers);
            }
            if *method != Method::POST {
                return DispatchOutcome::json_err(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "GET, HEAD, or POST required",
                    cors_headers,
                );
            }
            if state.read_only {
                return DispatchOutcome::json_err(
                    StatusCode::FORBIDDEN,
                    "endpoint is readOnly",
                    cors_headers,
                );
            }
            let if_match_gen = match parse_if_match_gen(&req.headers) {
                Ok(g) => g,
                Err(msg) => {
                    return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers);
                }
            };
            let parsed = match parse_api_user_create_request(&req.body) {
                Ok(p) => p,
                Err(msg) => {
                    return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, &msg, cors_headers);
                }
            };
            let expected = match merge_expected_gen(if_match_gen, parsed.expected_config_gen) {
                Ok(e) => e,
                Err(msg) => {
                    return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers);
                }
            };
            let res = state
                .bridge
                .submit_peer(expected, &mgr, &state.auth_revoke, true, || {
                    mgr.prepare_endpoint_create(&tag, &parsed)
                }).await;
            match res {
                Ok((version, _, result)) => DispatchOutcome::json(
                    StatusCode::CREATED, peer_receipts::mutation(version, &result), cors_headers,
                ),
                Err(err) => map_inbound_account_err(err, cors_headers),
            }
        }
        [raw_tag, "peers" | "users", raw_id] => {
            let Ok(tag) = percent_decode(raw_tag) else {
                return DispatchOutcome::json_err(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoded endpoint tag",
                    cors_headers,
                );
            };
            let Ok(id) = percent_decode(raw_id) else {
                return DispatchOutcome::json_err(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoded peer id",
                    cors_headers,
                );
            };
            let mgr = match get_inbound_accounts_or_503(state, &cors_headers) {
                Ok(m) => m,
                Err(unavailable) => return unavailable,
            };
            if matches!(*method, Method::GET | Method::HEAD) {
                let (config_gen, has_mut, peer) = match state.bridge.read_endpoint_view(
                    &mgr, &state.auth_revoke, |accounts| accounts.get_endpoint_peer(&tag, &id),
                ) {
                    Ok(view) => view,
                    Err(err) => return map_inbound_account_err(err, cors_headers),
                };
                let mut s = String::with_capacity(256);
                let _ = write!(
                    s,
                    "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"endpoint\":"
                );
                push_json_str(&mut s, &tag);
                s.push_str(",\"peer\":");
                peer.push_json(&mut s);
                s.push('}');
                return DispatchOutcome::json(StatusCode::OK, s, cors_headers);
            }
            if matches!(*method, Method::PATCH | Method::PUT) {
                if state.read_only {
                    return DispatchOutcome::json_err(
                        StatusCode::FORBIDDEN,
                        "endpoint is readOnly",
                        cors_headers,
                    );
                }
                let if_match_gen = match parse_if_match_gen(&req.headers) {
                    Ok(g) => g,
                    Err(msg) => {
                        return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers);
                    }
                };
                let parsed = match parse_api_user_patch_request(&req.body) {
                    Ok(p) => p,
                    Err(msg) => {
                        return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, &msg, cors_headers);
                    }
                };
                let expected = match merge_expected_gen(if_match_gen, parsed.expected_config_gen) {
                    Ok(e) => e,
                    Err(msg) => {
                        return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers);
                    }
                };
                let res = state
                    .bridge
                    .submit_peer(expected, &mgr, &state.auth_revoke, true, || {
                        mgr.prepare_endpoint_patch(&tag, &id, &parsed)
                    }).await;
                return match res {
                    Ok((version, _, result)) => DispatchOutcome::json(
                        StatusCode::OK, peer_receipts::mutation(version, &result), cors_headers,
                    ),
                    Err(err) => map_inbound_account_err(err, cors_headers),
                };
            }
            if *method == Method::DELETE {
                if state.read_only {
                    return DispatchOutcome::json_err(
                        StatusCode::FORBIDDEN,
                        "endpoint is readOnly",
                        cors_headers,
                    );
                }
                let if_match_gen = match parse_if_match_gen(&req.headers) {
                    Ok(g) => g,
                    Err(msg) => {
                        return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers);
                    }
                };
                let parsed = match parse_api_user_delete_request(&req.body) {
                    Ok(p) => p,
                    Err(msg) => {
                        return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, &msg, cors_headers);
                    }
                };
                let expected = match merge_expected_gen(if_match_gen, parsed.expected_config_gen) {
                    Ok(e) => e,
                    Err(msg) => {
                        return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers);
                    }
                };
                let res = state
                    .bridge
                    .submit_peer(expected, &mgr, &state.auth_revoke, true, || {
                        mgr.prepare_endpoint_delete(&tag, &id)
                    }).await;
                return match res {
                    Ok((version, _, result)) => DispatchOutcome::json(
                        StatusCode::OK, peer_receipts::deletion(version, &result), cors_headers,
                    ),
                    Err(err) => map_inbound_account_err(err, cors_headers),
                };
            }
            DispatchOutcome::json_err(
                StatusCode::METHOD_NOT_ALLOWED,
                "GET, HEAD, PATCH, PUT, or DELETE required",
                cors_headers,
            )
        }
        [raw_tag, "peers" | "users", raw_id, "kick"] => {
            handle_peer_kick(method, raw_tag, raw_id, state, req, cors_headers).await
        }
        _ => DispatchOutcome::json_err(StatusCode::NOT_FOUND, "not found", cors_headers),
    }
}

async fn handle_peer_kick(
    method: &Method,
    raw_tag: &str,
    raw_id: &str,
    state: &ApiEndpointState,
    req: &ParsedHttpRequest,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    if *method != Method::POST {
        return DispatchOutcome::json_err(StatusCode::METHOD_NOT_ALLOWED, "POST required", cors_headers);
    }
    if state.read_only {
        return DispatchOutcome::json_err(StatusCode::FORBIDDEN, "endpoint is readOnly", cors_headers);
    }
    let Ok(tag) = percent_decode(raw_tag) else {
        return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, "invalid percent-encoded endpoint tag", cors_headers);
    };
    let Ok(id) = percent_decode(raw_id) else {
        return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, "invalid percent-encoded peer id", cors_headers);
    };
    let if_match_gen = match parse_if_match_gen(&req.headers) {
        Ok(g) => g,
        Err(msg) => return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers),
    };
    let parsed = match parse_api_user_kick_request(&req.body) {
        Ok(p) => p,
        Err(msg) => return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, &msg, cors_headers),
    };
    let expected = match merge_expected_gen(if_match_gen, parsed.expected_config_gen) {
        Ok(e) => e,
        Err(msg) => return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers),
    };
    let mgr = match get_inbound_accounts_or_503(state, &cors_headers) {
        Ok(m) => m,
        Err(unavailable) => return unavailable,
    };
    let result = state.bridge.submit_peer(expected, &mgr, &state.auth_revoke, false, || {
        mgr.prepare_endpoint_kick(&tag, &id)
    }).await;
    match result {
        Ok((version, dirty, (endpoint_type, account, count))) => DispatchOutcome::json(
            StatusCode::OK,
            peer_receipts::kick(version, dirty, &tag, endpoint_type, &account, count),
            cors_headers,
        ),
        Err(err) => map_inbound_account_err(err, cors_headers),
    }
}

pub(in crate::api_runtime) async fn handle_reload(
    state: &ApiEndpointState,
    req: &ParsedHttpRequest,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let if_match_gen = match parse_if_match_gen(&req.headers) {
        Ok(g) => g,
        Err(msg) => return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers),
    };
    let parsed = match parse_api_reload_request(&req.body) {
        Ok(r) => r,
        Err(msg) => return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, &msg, cors_headers),
    };
    let expected_config_gen = match merge_expected_gen(if_match_gen, parsed.expected_config_gen) {
        Ok(e) => e,
        Err(msg) => return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers),
    };
    let invoke = ApiReloadInvoke {
        expected_config_gen,
        discard_runtime_mutations: parsed.discard_runtime_mutations,
        allow_interruption: parsed.allow_interruption,
        inline_config_json: parsed.inline_config_json,
    };
    match execute_reload_op(state, invoke).await {
        Ok(outcome) => DispatchOutcome::json(
            StatusCode::OK, render_reload_outcome(&outcome), cors_headers,
        ),
        Err(ReloadDispatchError::MissingCallback) => DispatchOutcome::json_err(
            StatusCode::NOT_IMPLEMENTED,
            "hot reload callback is not attached in this host",
            cors_headers,
        ),
        Err(ReloadDispatchError::Host(failure)) => render_reload_failure(failure, cors_headers),
    }
}

pub(in crate::api_runtime) enum ReloadDispatchError {
    MissingCallback,
    Host(ApiReloadFailure),
}

pub(in crate::api_runtime) async fn execute_reload_op(
    state: &ApiEndpointState,
    mut invoke: ApiReloadInvoke,
) -> Result<ApiReloadOutcome, ReloadDispatchError> {
    let (cur_gen, has_mut) = state.bridge.generation_state().snapshot();
    let callback = state.bridge.reload_callback();
    if invoke.expected_config_gen.is_some_and(|expected| expected != cur_gen)
        || (has_mut && !invoke.discard_runtime_mutations && callback.is_none())
    {
        return Err(ReloadDispatchError::Host(ApiReloadFailure::Conflict {
            config_gen: cur_gen,
            has_runtime_mutations: has_mut,
        }));
    }
    let callback = callback.ok_or(ReloadDispatchError::MissingCallback)?;
    invoke.expected_config_gen = Some(cur_gen);
    callback.reload(invoke).await.map_err(ReloadDispatchError::Host)
}

pub(in crate::api_runtime) fn render_reload_outcome(outcome: &ApiReloadOutcome) -> String {
    let mut body = String::with_capacity(256);
    let _ = write!(
        body,
        "{{\"ok\":true,\"configGen\":{},\"hasRuntimeMutations\":{},\"drainingGenerations\":{},\"listenerAddrs\":[",
        outcome.config_gen,
        outcome.has_runtime_mutations,
        outcome.draining_generations,
    );
    for (i, addr) in outcome.listener_addrs.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        push_json_str(&mut body, &addr.to_string());
    }
    body.push_str("],\"apiListenerAddrs\":[");
    for (i, addr) in outcome.api_listener_addrs.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        push_json_str(&mut body, &addr.to_string());
    }
    body.push_str("]}");
    body
}

fn render_reload_failure(
    failure: ApiReloadFailure,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    match failure {
        ApiReloadFailure::Conflict {
            config_gen,
            has_runtime_mutations,
        } => {
            let body = format!(
                "{{\"error\":\"reload conflict\",\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_runtime_mutations}}}"
            );
            DispatchOutcome::json(StatusCode::CONFLICT, body, cors_headers)
        }
        ApiReloadFailure::Blocked(reason) =>
            DispatchOutcome::json_err(StatusCode::CONFLICT, &reason, cors_headers),
        ApiReloadFailure::InvalidConfig(msg) => {
            DispatchOutcome::json_err(StatusCode::BAD_REQUEST, &msg, cors_headers)
        }
        ApiReloadFailure::Prepare(msg) => {
            DispatchOutcome::json_err(StatusCode::UNPROCESSABLE_ENTITY, &msg, cors_headers)
        }
        ApiReloadFailure::Start(msg) => {
            DispatchOutcome::json_err(StatusCode::INTERNAL_SERVER_ERROR, &msg, cors_headers)
        }
        ApiReloadFailure::Cutover(receipt) => DispatchOutcome::json_err(
            StatusCode::INTERNAL_SERVER_ERROR, &receipt.to_string(), cors_headers,
        ),
        ApiReloadFailure::Unavailable => DispatchOutcome::json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "reload service unavailable",
            cors_headers,
        ),
    }
}

#[test]
fn cutover_failure_reports_the_confirmed_host_status() {
    use crate::api_runtime::{ApiCutoverFailure as Phase, ApiReloadRecovery as ResultState};
    for (receipt, expected) in [
        (Phase::StatePublication(Some(ResultState::Rebuilt)), "candidate state publication failed (recovery=rebuilt)"),
        (Phase::Startup(Some(ResultState::UncleanRollback)), "candidate startup failed (recovery=uncleanRollback)"),
        (Phase::StatePublication(None), "candidate state publication failed (recovery=unknown)"),
    ] {
        let DispatchOutcome::Immediate(reply) =
            render_reload_failure(ApiReloadFailure::Cutover(receipt), Vec::new())
        else {
            panic!("expected a synchronous failure");
        };
        assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(reply.body, format!(r#"{{"error":"{expected}"}}"#).as_bytes());
    }
}
