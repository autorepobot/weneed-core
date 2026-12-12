// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use super::inbounds::{
    get_inbound_accounts_or_503, map_inbound_account_err, merge_expected_gen,
    parse_if_match_gen, push_warnings_json,
};

pub(super) fn handle_list_endpoints(
    state: &ApiEndpointState,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let mgr = match get_inbound_accounts_or_503(state, &cors_headers) {
        Ok(m) => m,
        Err(unavailable) => return unavailable,
    };
    let (config_gen, has_mut) = state.bridge.generation_state().snapshot();
    let list = mgr.list_endpoints();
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

#[allow(clippy::too_many_lines, reason = "central dispatcher for /api/v1/endpoints/* peer CRUD and session controls")]
pub(super) fn handle_endpoint_subroute(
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
                let (config_gen, has_mut) = state.bridge.generation_state().snapshot();
                let (endpoint_type, peers) = match mgr.list_endpoint_peers(&tag) {
                    Ok(v) => v,
                    Err(e) => {
                        return map_inbound_account_err(
                            RuntimeMutationError::Inner(e),
                            cors_headers,
                        );
                    }
                };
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
                .generation_state()
                .try_mutate(expected, |_| mgr.add_endpoint_peer(&tag, &parsed));
            match res {
                Ok((
                    new_gen,
                    EndpointPeerMutationResult {
                        tag,
                        endpoint_type,
                        peer,
                        kicked_sessions,
                        warnings,
                    },
                )) => {
                    let mut s = String::with_capacity(256);
                    let _ = write!(
                        s,
                        "{{\"ok\":true,\"configGen\":{new_gen},\"hasRuntimeMutations\":true,\"endpoint\":"
                    );
                    push_json_str(&mut s, &tag);
                    s.push_str(",\"type\":");
                    push_json_str(&mut s, endpoint_type);
                    let _ = write!(s, ",\"kickedSessions\":{kicked_sessions},\"peer\":");
                    peer.push_json(&mut s);
                    push_warnings_json(&mut s, &warnings);
                    s.push('}');
                    DispatchOutcome::json(StatusCode::CREATED, s, cors_headers)
                }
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
                let (config_gen, has_mut) = state.bridge.generation_state().snapshot();
                let peer = match mgr.get_endpoint_peer(&tag, &id) {
                    Ok(p) => p,
                    Err(e) => {
                        return map_inbound_account_err(
                            RuntimeMutationError::Inner(e),
                            cors_headers,
                        );
                    }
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
                    .generation_state()
                    .try_mutate(expected, |_| mgr.patch_endpoint_peer(&tag, &id, &parsed));
                return match res {
                    Ok((
                        new_gen,
                        EndpointPeerMutationResult {
                            tag,
                            endpoint_type,
                            peer,
                            kicked_sessions,
                            warnings,
                        },
                    )) => {
                        let mut s = String::with_capacity(256);
                        let _ = write!(
                            s,
                            "{{\"ok\":true,\"configGen\":{new_gen},\"hasRuntimeMutations\":true,\"endpoint\":"
                        );
                        push_json_str(&mut s, &tag);
                        s.push_str(",\"type\":");
                        push_json_str(&mut s, endpoint_type);
                        let _ = write!(s, ",\"kickedSessions\":{kicked_sessions},\"peer\":");
                        peer.push_json(&mut s);
                        push_warnings_json(&mut s, &warnings);
                        s.push('}');
                        DispatchOutcome::json(StatusCode::OK, s, cors_headers)
                    }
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
                    .generation_state()
                    .try_mutate(expected, |_| mgr.delete_endpoint_peer(&tag, &id));
                return match res {
                    Ok((
                        new_gen,
                        EndpointPeerDeleteResult {
                            tag,
                            endpoint_type,
                            account_id,
                            remaining_peers,
                            kicked_sessions,
                        },
                    )) => {
                        let mut s = String::with_capacity(256);
                        let _ = write!(
                            s,
                            "{{\"ok\":true,\"configGen\":{new_gen},\"hasRuntimeMutations\":true,\"endpoint\":"
                        );
                        push_json_str(&mut s, &tag);
                        s.push_str(",\"type\":");
                        push_json_str(&mut s, endpoint_type);
                        s.push_str(",\"accountId\":");
                        push_json_str(&mut s, &account_id);
                        let _ = write!(
                            s,
                            ",\"remainingPeers\":{remaining_peers},\"kickedSessions\":{kicked_sessions}}}"
                        );
                        DispatchOutcome::json(StatusCode::OK, s, cors_headers)
                    }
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
            if *method != Method::POST {
                return DispatchOutcome::json_err(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "POST required",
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
            let if_match_gen = match parse_if_match_gen(&req.headers) {
                Ok(g) => g,
                Err(msg) => {
                    return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers);
                }
            };
            let parsed = match parse_api_user_kick_request(&req.body) {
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
            let mgr = match get_inbound_accounts_or_503(state, &cors_headers) {
                Ok(m) => m,
                Err(unavailable) => return unavailable,
            };
            let res = state
                .bridge
                .generation_state()
                .try_checked(expected, |_, _| mgr.kick_endpoint_peer(&tag, &id));
            match res {
                Ok((config_gen, has_mut, (endpoint_type, account_id, kicked_sessions))) => {
                    let mut s = String::with_capacity(192);
                    let _ = write!(
                        s,
                        "{{\"ok\":true,\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"endpoint\":"
                    );
                    push_json_str(&mut s, &tag);
                    s.push_str(",\"type\":");
                    push_json_str(&mut s, endpoint_type);
                    s.push_str(",\"accountId\":");
                    push_json_str(&mut s, &account_id);
                    let _ = write!(s, ",\"kickedSessions\":{kicked_sessions}}}");
                    DispatchOutcome::json(StatusCode::OK, s, cors_headers)
                }
                Err(err) => map_inbound_account_err(err, cors_headers),
            }
        }
        _ => DispatchOutcome::json_err(StatusCode::NOT_FOUND, "not found", cors_headers),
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
    execute_reload_op(
        state,
        expected_config_gen,
        parsed.discard_runtime_mutations,
        parsed.inline_config_json,
        cors_headers,
    )
    .await
}

pub(in crate::api_runtime) async fn execute_reload_op(
    state: &ApiEndpointState,
    expected_config_gen: Option<u64>,
    discard_runtime_mutations: bool,
    inline_config_json: Option<String>,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let cur_gen = state.bridge.config_gen();
    let has_mut = state.bridge.has_runtime_mutations();
    if expected_config_gen.is_some_and(|exp| exp != cur_gen)
        || (has_mut && expected_config_gen.is_none() && !discard_runtime_mutations)
    {
        let body = format!(
            "{{\"error\":\"reload conflict\",\"configGen\":{cur_gen},\"hasRuntimeMutations\":{has_mut}}}"
        );
        return DispatchOutcome::json(StatusCode::CONFLICT, body, cors_headers);
    }
    let Some(cb) = state.bridge.reload_callback() else {
        return DispatchOutcome::json_err(
            StatusCode::NOT_IMPLEMENTED,
            "hot reload callback is not attached in this host",
            cors_headers,
        );
    };
    let invoke = ApiReloadInvoke {
        expected_config_gen,
        discard_runtime_mutations,
        inline_config_json,
    };
    let res = tokio::task::spawn_blocking(move || cb.reload(invoke)).await;
    match res {
        Ok(Ok(outcome)) => {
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
            DispatchOutcome::json(StatusCode::OK, body, cors_headers)
        }
        Ok(Err(ApiReloadFailure::Conflict {
            config_gen,
            has_runtime_mutations,
        })) => {
            let body = format!(
                "{{\"error\":\"reload conflict\",\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_runtime_mutations}}}"
            );
            DispatchOutcome::json(StatusCode::CONFLICT, body, cors_headers)
        }
        Ok(Err(ApiReloadFailure::InvalidConfig(msg))) => {
            DispatchOutcome::json_err(StatusCode::BAD_REQUEST, &msg, cors_headers)
        }
        Ok(Err(ApiReloadFailure::Prepare(msg))) => {
            DispatchOutcome::json_err(StatusCode::UNPROCESSABLE_ENTITY, &msg, cors_headers)
        }
        Ok(Err(ApiReloadFailure::Start(msg))) => {
            DispatchOutcome::json_err(StatusCode::INTERNAL_SERVER_ERROR, &msg, cors_headers)
        }
        Ok(Err(ApiReloadFailure::Unavailable)) | Err(_) => DispatchOutcome::json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "reload service unavailable",
            cors_headers,
        ),
    }
}
