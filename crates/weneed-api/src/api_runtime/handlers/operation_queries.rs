// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Query only the retained receipt. No management request is reconstructed
//! from today's account table or replayed by a read.
use super::{
    ApiEndpointState, DispatchOutcome, StatusCode, format_rfc3339_utc, percent_decode,
    push_json_str,
};
use crate::api_runtime::operations::{
    Action, Answer, Filter, Identity, ListError, Page, Snapshot, Status, Summary,
};

#[derive(Default)]
struct Query {
    filter: Filter,
    size: usize,
    cursor: Option<String>,
}

impl Query {
    fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let mut parsed = Self::default();
        let mut seen = Vec::new();
        for pair in query
            .filter(|q| !q.is_empty())
            .into_iter()
            .flat_map(|q| q.split('&'))
        {
            let (name, raw) = pair.split_once('=').ok_or("invalid operation query")?;
            if seen.contains(&name) {
                return Err("duplicate operation parameter");
            }
            seen.push(name);
            let value = percent_decode(raw).map_err(|()| "invalid operation query encoding")?;
            match name {
                "status" => {
                    parsed.filter.status =
                        Some(Status::parse(&value).ok_or("unknown operation status")?);
                }
                "operation" => {
                    parsed.filter.action =
                        Some(Action::parse(&value).ok_or("unknown operation type")?);
                }
                "endpoint" if !value.is_empty() => parsed.filter.endpoint = Some(value.into()),
                "accountId" if !value.is_empty() => parsed.filter.account = Some(value.into()),
                "cursor" => parsed.cursor = Some(value),
                "pageSize" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                    parsed.size = value.parse().map_err(|_| SIZE_ERROR)?;
                }
                "pageSize" => return Err(SIZE_ERROR),
                _ => return Err("invalid operation parameter"),
            }
        }
        Ok(parsed)
    }
}

const SIZE_ERROR: &str = "pageSize must be an integer from 0 to 256";
const PREFIX: &[u8] = b"{\"operations\":[";
const NEXT: &[u8] = b",\"nextCursor\":\"";

pub(super) fn get(
    state: &ApiEndpointState,
    query: Option<&str>,
    headers: Vec<(String, String)>,
) -> DispatchOutcome {
    if state.operation_scope().is_none() {
        return DispatchOutcome::json_err(
            StatusCode::FORBIDDEN,
            "management access revoked",
            headers,
        );
    }
    let parsed = query
        .and_then(|value| value.strip_prefix("operationId="))
        .filter(|value| !value.contains('&'))
        .and_then(|value| percent_decode(value).ok())
        .and_then(|value| Identity::parse(&value).ok());
    let Some(id) = parsed else {
        return DispatchOutcome::json_err(
            StatusCode::BAD_REQUEST,
            "exactly one valid operationId is required",
            headers,
        );
    };
    match state.bridge.operations.lookup(&id) {
        Some(value) => DispatchOutcome::json(StatusCode::OK, detail(&id, &value), headers),
        None => DispatchOutcome::json_err(StatusCode::NOT_FOUND, "operation not found", headers),
    }
}

pub(super) fn list(
    state: &ApiEndpointState,
    query: Option<&str>,
    headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let Some(scope) = state.operation_scope() else {
        return DispatchOutcome::json_err(
            StatusCode::FORBIDDEN,
            "management access revoked",
            headers,
        );
    };
    let selection = match Query::parse(query) {
        Ok(value) => value,
        Err(message) => {
            return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, message, headers);
        }
    };
    let ledger = &state.bridge.operations;
    let page = ledger.page(
        scope,
        &selection.filter,
        selection.size,
        selection.cursor.as_deref(),
        |item| summary(item).into_bytes(),
        framing,
    );
    match page {
        Ok(result) => DispatchOutcome::json(StatusCode::OK, page_json(result), headers),
        Err(error) => {
            let (code, reason) = match error {
                ListError::InvalidSize => (StatusCode::BAD_REQUEST, SIZE_ERROR),
                ListError::InvalidCursor => {
                    (StatusCode::CONFLICT, "operation cursor expired or invalid")
                }
                ListError::ItemTooLarge => (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "operation cannot fit on one page",
                ),
                ListError::Unavailable => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "operation directory unavailable",
                ),
            };
            DispatchOutcome::json_err(code, reason, headers)
        }
    }
}

fn framing(rows: usize, cursor: usize) -> usize {
    PREFIX.len()
        + 2
        + rows.saturating_sub(1)
        + if cursor == 0 {
            0
        } else {
            NEXT.len() + cursor + 1
        }
}

fn page_json(page: Page) -> Vec<u8> {
    let mut out = PREFIX.to_vec();
    for (i, item) in page.rows.into_iter().enumerate() {
        if i != 0 {
            out.push(b',');
        }
        out.extend_from_slice(&item);
    }
    out.push(b']');
    if let Some(cursor) = page.next {
        out.extend_from_slice(NEXT);
        out.extend_from_slice(cursor.as_bytes());
        out.push(b'"');
    }
    out.push(b'}');
    out
}

fn prefix(item: &Summary) -> String {
    let mut out = format!(
        "{{\"operationId\":\"{}\",\"status\":\"{}\",\"operation\":\"{}\",\"endpoint\":",
        item.id.text(),
        item.status.name(),
        item.subject.action.name()
    );
    push_json_str(&mut out, &item.subject.endpoint);
    if let Some(account) = item.subject.account.as_deref() {
        out.push_str(",\"accountId\":");
        push_json_str(&mut out, account);
    }
    out.push_str(",\"acceptedAt\":");
    push_json_str(&mut out, &format_rfc3339_utc(item.accepted));
    if let Some(time) = item.completed {
        out.push_str(",\"completedAt\":");
        push_json_str(&mut out, &format_rfc3339_utc(time));
    }
    out
}

fn summary(item: &Summary) -> String {
    let mut out = prefix(item);
    out.push('}');
    out
}

fn detail(id: &Identity, value: &Snapshot) -> String {
    let Snapshot::Full(item, response) = value else {
        let mut out = format!(
            "{{\"operationId\":\"{}\",\"status\":\"{}\",\"detailsAvailable\":false",
            id.text(),
            value.status().name()
        );
        if let Snapshot::Compact(super::super::operations::Terminal::Failed(kind)) = value {
            out.push_str(r#","code":"#);
            push_json_str(&mut out, kind.code());
        }
        out.push('}');
        return out;
    };
    let mut out = prefix(item);
    out.push_str(",\"detailsAvailable\":true");
    match response.as_deref() {
        Some(Answer::Success {
            version,
            dirty,
            kicked,
            ..
        }) => {
            out.push_str(",\"configGen\":");
            out.push_str(&version.to_string());
            out.push_str(",\"hasRuntimeMutations\":");
            out.push_str(if *dirty { "true" } else { "false" });
            out.push_str(",\"kickedSessions\":");
            out.push_str(&kicked.to_string());
        }
        Some(Answer::Refused(failure)) => {
            out.push_str(r#","code":"#);
            push_json_str(&mut out, failure.kind().code());
            out.push_str(",\"error\":");
            push_json_str(&mut out, failure.message());
        }
        Some(Answer::Lost) | None => {}
    }
    out.push('}');
    out
}
