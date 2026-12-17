// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native HTTP projection of published rule-set receipts.

use http::StatusCode;

use super::{ApiEndpointState, DispatchOutcome, percent_decode, push_json_str};
use crate::api_runtime::{ApiRuleSetEntry, RuleSetRefreshError, RuleSetStatus, rule_sets};

fn optional_string(out: &mut String, value: Option<&str>) {
    if let Some(value) = value {
        push_json_str(out, value);
    } else {
        out.push_str("null");
    }
}

fn timestamp(out: &mut String, seconds: Option<u64>) {
    match seconds {
        Some(seconds) => out.push_str(&seconds.to_string()),
        None => out.push_str("null"),
    }
}

fn render(out: &mut String, entry: &ApiRuleSetEntry, status: &RuleSetStatus) {
    out.push_str("{\"tag\":");
    push_json_str(out, &entry.tag);
    out.push_str(",\"source\":");
    push_json_str(out, entry.source);
    out.push_str(",\"loaded\":");
    out.push_str(if status.version > 0 { "true" } else { "false" });
    out.push_str(",\"version\":");
    out.push_str(&status.version.to_string());
    out.push_str(",\"autoReload\":");
    out.push_str(if entry.auto_reload { "true" } else { "false" });
    out.push_str(",\"updateMode\":");
    push_json_str(out, status.mode);
    out.push_str(",\"degradation\":");
    optional_string(out, status.degradation);
    out.push_str(",\"observedRevision\":");
    out.push_str(&status.observed_revision.to_string());
    out.push_str(",\"lastCheckedUnixSecs\":");
    timestamp(out, status.last_checked);
    out.push_str(",\"lastUpdatedUnixSecs\":");
    timestamp(out, status.last_updated);
    out.push_str(",\"result\":");
    push_json_str(out, status.check.as_str());
    out.push_str(",\"lastFailure\":");
    optional_string(out, status.last_failure);
    out.push_str(",\"lastFailedUnixSecs\":");
    timestamp(out, status.last_failed);
    out.push_str(",\"retainedPrevious\":");
    out.push_str(if status.retained_previous {
        "true"
    } else {
        "false"
    });
    out.push_str(",\"safetyConsumers\":[");
    for (i, consumer) in status.safety_consumers.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"version\":");
        out.push_str(&consumer.version.to_string());
        out.push_str(",\"rejection\":");
        optional_string(out, consumer.rejection);
        out.push_str(",\"scope\":");
        push_json_str(out, consumer.scope);
        out.push('}');
    }
    out.push_str("]}");
}

pub(super) fn render_weneed_rulesets_array(state: &ApiEndpointState) -> String {
    let mut out = String::from("[");
    for (i, entry) in state.bridge.handles().rule_sets.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        render(&mut out, entry, &entry.snapshot());
    }
    out.push(']');
    out
}

pub(super) fn render_weneed_rulesets(state: &ApiEndpointState) -> String {
    let mut out = String::from("{\"ruleSets\":");
    out.push_str(&render_weneed_rulesets_array(state));
    out.push('}');
    out
}

pub(super) async fn refresh(
    state: &ApiEndpointState,
    path: &str,
    body: &[u8],
    cors: Vec<(String, String)>,
) -> DispatchOutcome {
    use RuleSetRefreshError as Error;
    let Some(raw) = path
        .strip_prefix("/api/v1/rulesets/")
        .and_then(|suffix| suffix.strip_suffix("/refresh"))
        .filter(|raw| !raw.is_empty() && !raw.contains('/'))
    else {
        return DispatchOutcome::json_err(StatusCode::NOT_FOUND, "unknown endpoint", cors);
    };
    let Ok(tag) = percent_decode(raw) else {
        return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, "invalid tag", cors);
    };
    if !body.is_empty() {
        return DispatchOutcome::json_err(
            StatusCode::BAD_REQUEST,
            "expected an empty request",
            cors,
        );
    }
    match rule_sets::refresh(state, &tag).await {
        Ok((entry, status)) => {
            let mut out = String::new();
            render(&mut out, &entry, &status);
            DispatchOutcome::json(StatusCode::OK, out, cors)
        }
        Err(error) => {
            let code = match error {
                Error::Forbidden => StatusCode::FORBIDDEN,
                Error::UnknownTag => StatusCode::NOT_FOUND,
                Error::Immutable => StatusCode::CONFLICT,
                Error::Busy => StatusCode::TOO_MANY_REQUESTS,
                Error::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            };
            DispatchOutcome::json_err(code, error.message(), cors)
        }
    }
}
