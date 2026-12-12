// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

pub(super) fn parse_if_match_gen(headers: &HeaderMap) -> Result<Option<u64>, &'static str> {
    let mut vals = headers.get_all(IF_MATCH).iter();
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err("multiple If-Match headers");
    }
    let raw = first.to_str().map_err(|_| "invalid If-Match header")?.trim();
    let unwrapped = raw
        .strip_prefix("W/")
        .unwrap_or(raw)
        .trim_matches('"');
    let parsed = unwrapped
        .parse::<u64>()
        .map_err(|_| "If-Match must be a configGen integer")?;
    Ok(Some(parsed))
}

pub(super) fn merge_expected_gen(
    if_match_gen: Option<u64>,
    body_expected: Option<u64>,
) -> Result<Option<u64>, &'static str> {
    if let (Some(a), Some(b)) = (body_expected, if_match_gen)
        && a != b
    {
        return Err("expectedConfigGen disagrees with If-Match header");
    }
    Ok(body_expected.or(if_match_gen))
}

pub(super) fn get_inbound_accounts_or_503(
    state: &ApiEndpointState,
    cors_headers: &[(String, String)],
) -> Result<Arc<InboundAccountManager>, DispatchOutcome> {
    state.bridge.handles().inbound_accounts.ok_or_else(|| {
        DispatchOutcome::json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "inbound account management is unavailable",
            cors_headers.to_vec(),
        )
    })
}

pub(super) fn map_inbound_account_err(
    err: RuntimeMutationError<InboundAccountError>,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    match err {
        RuntimeMutationError::Conflict {
            config_gen,
            has_runtime_mutations,
        } => DispatchOutcome::json(
            StatusCode::CONFLICT,
            format!(
                "{{\"error\":\"generation conflict\",\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_runtime_mutations}}}"
            ),
            cors_headers,
        ),
        RuntimeMutationError::Inner(InboundAccountError::InboundNotFound(tag)) => {
            DispatchOutcome::json_err(
                StatusCode::NOT_FOUND,
                &format!("inbound '{tag}' not found"),
                cors_headers,
            )
        }
        RuntimeMutationError::Inner(InboundAccountError::EndpointNotFound(tag)) => {
            DispatchOutcome::json_err(
                StatusCode::NOT_FOUND,
                &format!("endpoint '{tag}' not found"),
                cors_headers,
            )
        }
        RuntimeMutationError::Inner(InboundAccountError::UserNotFound) => {
            DispatchOutcome::json_err(StatusCode::NOT_FOUND, "user not found", cors_headers)
        }
        RuntimeMutationError::Inner(InboundAccountError::Validation(msg)) => {
            DispatchOutcome::json_err(StatusCode::BAD_REQUEST, &msg, cors_headers)
        }
        RuntimeMutationError::Inner(InboundAccountError::Conflict(msg)) => {
            DispatchOutcome::json_err(StatusCode::CONFLICT, &msg, cors_headers)
        }
        RuntimeMutationError::Inner(InboundAccountError::Unsupported(msg)) => {
            DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers)
        }
    }
}

pub(super) fn push_warnings_json(out: &mut String, warnings: &[String]) {
    out.push_str(",\"warnings\":[");
    for (idx, w) in warnings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(out, w);
    }
    out.push(']');
}

pub(super) fn handle_list_inbounds(
    state: &ApiEndpointState,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let mgr = match get_inbound_accounts_or_503(state, &cors_headers) {
        Ok(m) => m,
        Err(unavailable) => return unavailable,
    };
    let (config_gen, has_mut) = state.bridge.generation_state().snapshot();
    let list = mgr.list_inbounds();
    let mut s = String::with_capacity(256);
    let _ = write!(
        s,
        "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbounds\":["
    );
    for (idx, item) in list.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        s.push_str("{\"tag\":");
        push_json_str(&mut s, &item.tag);
        s.push_str(",\"protocol\":");
        push_json_str(&mut s, item.protocol);
        let _ = write!(
            s,
            ",\"authRequired\":{},\"userCount\":{},\"enabledUserCount\":{},\"externallyReachable\":{}}}",
            item.auth_required, item.user_count, item.enabled_user_count, item.externally_reachable
        );
    }
    s.push_str("]}");
    DispatchOutcome::json(StatusCode::OK, s, cors_headers)
}

#[allow(clippy::too_many_lines, reason = "central dispatcher for /api/v1/inbounds/* CRUD and L14-01/02/L04-03 controls")]
pub(super) fn handle_inbound_subroute(
    method: &Method,
    path: &str,
    state: &ApiEndpointState,
    req: &ParsedHttpRequest,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let sub_path = path.strip_prefix("/api/v1/inbounds/").unwrap_or("");
    let segs: Vec<&str> = sub_path.split('/').collect();
    if segs.iter().any(|s| s.is_empty()) {
        return DispatchOutcome::json_err(StatusCode::NOT_FOUND, "not found", cors_headers);
    }

    match segs.as_slice() {
        [raw_tag, "auth-mode"] => {
            if *method != Method::PUT {
                return DispatchOutcome::json_err(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "PUT required",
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
                    "invalid percent-encoded inbound tag",
                    cors_headers,
                );
            };
            let if_match_gen = match parse_if_match_gen(&req.headers) {
                Ok(g) => g,
                Err(msg) => {
                    return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, msg, cors_headers);
                }
            };
            let parsed = match parse_api_inbound_auth_mode_request(&req.body) {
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
                .try_mutate(expected, |_| mgr.set_auth_mode(&tag, &parsed));
            match res {
                Ok((
                    new_gen,
                    AuthModeResult {
                        tag,
                        protocol,
                        auth_required,
                        warnings,
                    },
                )) => {
                    let mut s = String::with_capacity(192);
                    let _ = write!(
                        s,
                        "{{\"ok\":true,\"configGen\":{new_gen},\"hasRuntimeMutations\":true,\"inbound\":"
                    );
                    push_json_str(&mut s, &tag);
                    s.push_str(",\"protocol\":");
                    push_json_str(&mut s, protocol);
                    let _ = write!(s, ",\"authRequired\":{auth_required}");
                    push_warnings_json(&mut s, &warnings);
                    s.push('}');
                    DispatchOutcome::json(StatusCode::OK, s, cors_headers)
                }
                Err(err) => map_inbound_account_err(err, cors_headers),
            }
        }
        [raw_tag, "users"] => {
            let Ok(tag) = percent_decode(raw_tag) else {
                return DispatchOutcome::json_err(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoded inbound tag",
                    cors_headers,
                );
            };
            let mgr = match get_inbound_accounts_or_503(state, &cors_headers) {
                Ok(m) => m,
                Err(unavailable) => return unavailable,
            };
            if matches!(*method, Method::GET | Method::HEAD) {
                let (config_gen, has_mut) = state.bridge.generation_state().snapshot();
                let (protocol, users) = match mgr.list_users(&tag) {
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
                    "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbound\":"
                );
                push_json_str(&mut s, &tag);
                s.push_str(",\"protocol\":");
                push_json_str(&mut s, protocol);
                s.push_str(",\"users\":[");
                for (idx, u) in users.iter().enumerate() {
                    if idx > 0 {
                        s.push(',');
                    }
                    u.push_json(&mut s);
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
                .try_mutate(expected, |_| mgr.add_user(&tag, &parsed));
            match res {
                Ok((
                    new_gen,
                    UserMutationResult {
                        tag,
                        protocol,
                        user,
                        warnings,
                        ..
                    },
                )) => {
                    let mut s = String::with_capacity(256);
                    let _ = write!(
                        s,
                        "{{\"ok\":true,\"configGen\":{new_gen},\"hasRuntimeMutations\":true,\"inbound\":"
                    );
                    push_json_str(&mut s, &tag);
                    s.push_str(",\"protocol\":");
                    push_json_str(&mut s, protocol);
                    s.push_str(",\"user\":");
                    user.push_json(&mut s);
                    push_warnings_json(&mut s, &warnings);
                    s.push('}');
                    DispatchOutcome::json(StatusCode::CREATED, s, cors_headers)
                }
                Err(err) => map_inbound_account_err(err, cors_headers),
            }
        }
        [raw_tag, "users", raw_id] => {
            let Ok(tag) = percent_decode(raw_tag) else {
                return DispatchOutcome::json_err(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoded inbound tag",
                    cors_headers,
                );
            };
            let Ok(id) = percent_decode(raw_id) else {
                return DispatchOutcome::json_err(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoded user id",
                    cors_headers,
                );
            };
            let mgr = match get_inbound_accounts_or_503(state, &cors_headers) {
                Ok(m) => m,
                Err(unavailable) => return unavailable,
            };
            if matches!(*method, Method::GET | Method::HEAD) {
                let (config_gen, has_mut) = state.bridge.generation_state().snapshot();
                let user = match mgr.get_user(&tag, &id) {
                    Ok(u) => u,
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
                    "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbound\":"
                );
                push_json_str(&mut s, &tag);
                s.push_str(",\"user\":");
                user.push_json(&mut s);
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
                    .try_mutate(expected, |_| mgr.patch_user(&tag, &id, &parsed));
                return match res {
                    Ok((
                        new_gen,
                        UserMutationResult {
                            tag,
                            protocol,
                            user,
                            kicked_sessions,
                            warnings,
                        },
                    )) => {
                        let mut s = String::with_capacity(256);
                        let _ = write!(
                            s,
                            "{{\"ok\":true,\"configGen\":{new_gen},\"hasRuntimeMutations\":true,\"inbound\":"
                        );
                        push_json_str(&mut s, &tag);
                        s.push_str(",\"protocol\":");
                        push_json_str(&mut s, protocol);
                        let _ = write!(s, ",\"kickedSessions\":{kicked_sessions},\"user\":");
                        user.push_json(&mut s);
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
                    .try_mutate(expected, |_| mgr.delete_user(&tag, &id, &parsed));
                return match res {
                    Ok((
                        new_gen,
                        UserDeleteResult {
                            tag,
                            protocol,
                            account_id,
                            auth_required,
                            became_anonymous,
                            remaining_users,
                            kicked_sessions,
                            warnings,
                        },
                    )) => {
                        let mut s = String::with_capacity(256);
                        let _ = write!(
                            s,
                            "{{\"ok\":true,\"configGen\":{new_gen},\"hasRuntimeMutations\":true,\"inbound\":"
                        );
                        push_json_str(&mut s, &tag);
                        s.push_str(",\"protocol\":");
                        push_json_str(&mut s, protocol);
                        s.push_str(",\"accountId\":");
                        push_json_str(&mut s, &account_id);
                        let _ = write!(
                            s,
                            ",\"authRequired\":{auth_required},\"becameAnonymous\":{became_anonymous},\"remainingUsers\":{remaining_users},\"kickedSessions\":{kicked_sessions}"
                        );
                        push_warnings_json(&mut s, &warnings);
                        s.push('}');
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
        [raw_tag, "users", raw_id, "credential"] => {
            if *method != Method::GET {
                return DispatchOutcome::json_err(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "GET required",
                    cors_headers,
                );
            }
            if state.read_only {
                return DispatchOutcome::json_err(
                    StatusCode::FORBIDDEN,
                    "credential retrieval is forbidden on readOnly endpoints",
                    cors_headers,
                );
            }
            let Ok(tag) = percent_decode(raw_tag) else {
                return DispatchOutcome::json_err(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoded inbound tag",
                    cors_headers,
                );
            };
            let Ok(id) = percent_decode(raw_id) else {
                return DispatchOutcome::json_err(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoded user id",
                    cors_headers,
                );
            };
            let mgr = match get_inbound_accounts_or_503(state, &cors_headers) {
                Ok(m) => m,
                Err(unavailable) => return unavailable,
            };
            let (config_gen, has_mut) = state.bridge.generation_state().snapshot();
            let cred = match mgr.get_credential(&tag, &id) {
                Ok(c) => c,
                Err(e) => {
                    return map_inbound_account_err(RuntimeMutationError::Inner(e), cors_headers);
                }
            };
            let mut s = String::with_capacity(192);
            match cred {
                crate::inbound_accounts::ManagedCredentialView::Vless(cred) => {
                    let flow_str = match cred.flow {
                        VlessFlow::None => "",
                        VlessFlow::Vision => "vision",
                        VlessFlow::VisionUdp443 => "vision-udp443",
                    };
                    let _ = write!(
                        s,
                        "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbound\":"
                    );
                    push_json_str(&mut s, &cred.tag);
                    s.push_str(",\"accountId\":");
                    push_json_str(&mut s, &cred.account_id);
                    s.push_str(",\"name\":");
                    push_json_str(&mut s, &cred.name);
                    s.push_str(",\"uuid\":");
                    push_json_str(&mut s, &cred.uuid);
                    s.push_str(",\"flow\":");
                    push_json_str(&mut s, flow_str);
                    s.push('}');
                }
                crate::inbound_accounts::ManagedCredentialView::AnyTls(cred) => {
                    let _ = write!(
                        s,
                        "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbound\":"
                    );
                    push_json_str(&mut s, &cred.tag);
                    s.push_str(",\"accountId\":");
                    push_json_str(&mut s, &cred.account_id);
                    s.push_str(",\"name\":");
                    push_json_str(&mut s, &cred.name);
                    s.push_str(",\"password\":");
                    push_json_str(&mut s, &cred.password);
                    s.push('}');
                }
                crate::inbound_accounts::ManagedCredentialView::Hysteria2(cred) => {
                    let _ = write!(
                        s,
                        "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbound\":"
                    );
                    push_json_str(&mut s, &cred.tag);
                    s.push_str(",\"accountId\":");
                    push_json_str(&mut s, &cred.account_id);
                    s.push_str(",\"name\":");
                    push_json_str(&mut s, &cred.name);
                    s.push_str(",\"password\":");
                    push_json_str(&mut s, &cred.password);
                    s.push('}');
                }
                crate::inbound_accounts::ManagedCredentialView::Trojan(cred) => {
                    let _ = write!(
                        s,
                        "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbound\":"
                    );
                    push_json_str(&mut s, &cred.tag);
                    s.push_str(",\"accountId\":");
                    push_json_str(&mut s, &cred.account_id);
                    s.push_str(",\"name\":");
                    push_json_str(&mut s, &cred.name);
                    s.push_str(",\"password\":");
                    push_json_str(&mut s, &cred.password);
                    s.push('}');
                }
                crate::inbound_accounts::ManagedCredentialView::Shadowsocks(cred) => {
                    let _ = write!(
                        s,
                        "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbound\":"
                    );
                    push_json_str(&mut s, &cred.tag);
                    s.push_str(",\"accountId\":");
                    push_json_str(&mut s, &cred.account_id);
                    s.push_str(",\"name\":");
                    push_json_str(&mut s, &cred.name);
                    s.push_str(",\"password\":");
                    push_json_str(&mut s, &cred.password);
                    s.push('}');
                }
                crate::inbound_accounts::ManagedCredentialView::HysteriaRealm(cred) => {
                    let _ = write!(
                        s,
                        "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbound\":"
                    );
                    push_json_str(&mut s, &cred.tag);
                    s.push_str(",\"accountId\":");
                    push_json_str(&mut s, &cred.account_id);
                    s.push_str(",\"name\":");
                    push_json_str(&mut s, &cred.name);
                    s.push_str(",\"token\":");
                    push_json_str(&mut s, &cred.token);
                    let _ = write!(s, ",\"maxRealms\":{}}}", cred.max_realms);
                }
                crate::inbound_accounts::ManagedCredentialView::Vmess(cred) => {
                    let _ = write!(
                        s,
                        "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbound\":"
                    );
                    push_json_str(&mut s, &cred.tag);
                    s.push_str(",\"accountId\":");
                    push_json_str(&mut s, &cred.account_id);
                    s.push_str(",\"name\":");
                    push_json_str(&mut s, &cred.name);
                    s.push_str(",\"uuid\":");
                    push_json_str(&mut s, &cred.uuid);
                    s.push('}');
                }
                crate::inbound_accounts::ManagedCredentialView::Tuic(cred) => {
                    let _ = write!(
                        s,
                        "{{\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbound\":"
                    );
                    push_json_str(&mut s, &cred.tag);
                    s.push_str(",\"accountId\":");
                    push_json_str(&mut s, &cred.account_id);
                    s.push_str(",\"name\":");
                    push_json_str(&mut s, &cred.name);
                    s.push_str(",\"uuid\":");
                    push_json_str(&mut s, &cred.uuid);
                    s.push_str(",\"password\":");
                    push_json_str(&mut s, &cred.password);
                    s.push('}');
                }
            }
            DispatchOutcome::json(StatusCode::OK, s, cors_headers)
        }
        [raw_tag, "users", raw_id, "kick"] => {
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
                    "invalid percent-encoded inbound tag",
                    cors_headers,
                );
            };
            let Ok(id) = percent_decode(raw_id) else {
                return DispatchOutcome::json_err(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoded user id",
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
                .try_checked(expected, |_, _| mgr.kick_user(&tag, &id));
            match res {
                Ok((config_gen, has_mut, (protocol, account_id, kicked_sessions))) => {
                    let mut s = String::with_capacity(192);
                    let _ = write!(
                        s,
                        "{{\"ok\":true,\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"inbound\":"
                    );
                    push_json_str(&mut s, &tag);
                    s.push_str(",\"protocol\":");
                    push_json_str(&mut s, protocol);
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
