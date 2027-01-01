// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! HTTP metadata and response mapping. Business payloads never carry the
//! caller's operation identifier.
use super::super::inbounds::parse_if_match_gen;
use super::super::{ApiEndpointState, DispatchOutcome, ParsedHttpRequest};
use super::errors::WriteError;
use super::{Accepted, Action, Answer, Problem, Progress, Terminal, Write, identifier, wait_mode};
use ::http::StatusCode;

pub(in crate::api_runtime::handlers) async fn write(
    state: &ApiEndpointState,
    request: &ParsedHttpRequest,
    action: Action,
    endpoint: &str,
    account: Option<&str>,
    headers: Vec<(String, String)>,
) -> DispatchOutcome {
    if state.read_only {
        return problem(&Problem::Forbidden.into(), headers);
    }
    let requested = match identifier(&request.headers) {
        Ok(id) => id,
        Err(err) => return problem(&err.into(), headers),
    };
    let wait = match wait_mode(&request.headers) {
        Ok(wait) => wait,
        Err(err) => return problem(&err.into(), headers),
    };
    let Ok(condition) = parse_if_match_gen(&request.headers) else {
        return problem(&WriteError::invalid("invalid If-Match condition"), headers);
    };
    let write = Write {
        wait,
        state,
        action,
        endpoint,
        account,
        condition,
        requested,
    };
    match write.execute(&request.body).await {
        Ok(accepted) => response(accepted, action, headers),
        Err(err) => problem(&err.into(), headers),
    }
}

fn problem(error: &WriteError, headers: Vec<(String, String)>) -> DispatchOutcome {
    let mut body = format!(r#"{{"code":"{}","message":"#, error.code);
    super::super::push_json_str(&mut body, error.message);
    if let Some(accepted) = error.accepted {
        body.push_str(if accepted {
            r#","accepted":true"#
        } else {
            r#","accepted":false"#
        });
    }
    body.push_str(r#","retryHint":""#);
    body.push_str(error.retry.name());
    body.push('"');
    if let Some((status, details)) = error.terminal {
        body.push_str(r#","status":"#);
        super::super::push_json_str(&mut body, status.name());
        body.push_str(if details {
            r#","detailsAvailable":true"#
        } else {
            r#","detailsAvailable":false"#
        });
    }
    if let Some((generation, dirty)) = error.version {
        body.push_str(r#","configGen":"#);
        body.push_str(&generation.to_string());
        body.push_str(if dirty {
            r#","hasRuntimeMutations":true"#
        } else {
            r#","hasRuntimeMutations":false"#
        });
    }
    body.push('}');
    DispatchOutcome::json(error.http, body, headers)
}

fn response(
    accepted: Accepted,
    action: Action,
    mut headers: Vec<(String, String)>,
) -> DispatchOutcome {
    if headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("access-control-allow-origin"))
    {
        headers.push((
            "Access-Control-Expose-Headers".to_owned(),
            "Weneed-Operation-Id".to_owned(),
        ));
    }
    headers.push((
        "Weneed-Operation-Id".to_owned(),
        accepted.id.text().to_owned(),
    ));
    match accepted.progress {
        Progress::Finished(reply) => match reply.as_ref() {
            Answer::Success {
                result,
                account,
                version,
                dirty,
                kicked,
            } => {
                let status = if action == Action::Create {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                };
                let body = super::super::peer_receipts::success(
                    *version, *dirty, account, *kicked, result,
                );
                DispatchOutcome::json(status, body, headers)
            }
            Answer::Refused(failure) => problem(
                &WriteError::failed(failure.kind(), Some(failure.message())),
                headers,
            ),
            Answer::Lost => problem(&WriteError::unknown(true), headers),
        },
        Progress::Condensed(Terminal::Failed(kind)) => {
            problem(&WriteError::failed(kind, None), headers)
        }
        Progress::Condensed(Terminal::Unknown) => problem(&WriteError::unknown(false), headers),
        Progress::Condensed(Terminal::Succeeded) => DispatchOutcome::json(
            StatusCode::OK,
            r#"{"status":"succeeded","detailsAvailable":false}"#,
            headers,
        ),
        Progress::InFlight => {
            DispatchOutcome::json(StatusCode::ACCEPTED, r#"{"status":"pending"}"#, headers)
        }
    }
}
