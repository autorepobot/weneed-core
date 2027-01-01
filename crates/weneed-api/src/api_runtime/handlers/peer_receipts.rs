// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Project typed management outcomes without guessing execution from a transport status.
use super::inbounds::push_warnings_json;
use super::{
    EndpointPeerDeleteResult, EndpointPeerMutationResult, InboundAccountError, StatusCode,
    push_json_str,
};
use std::borrow::Cow;

/// The status for an accepted operation with a lost receipt must remain
/// distinguishable from a device that could not accept the command.
pub(in crate::api_runtime) fn failure(
    error: &InboundAccountError,
) -> (StatusCode, &'static str, Cow<'_, str>) {
    use InboundAccountError as Error;
    match error {
        Error::InboundNotFound(tag) => (
            StatusCode::NOT_FOUND,
            "5",
            format!("inbound '{tag}' not found").into(),
        ),
        Error::EndpointNotFound(tag) => (
            StatusCode::NOT_FOUND,
            "5",
            format!("endpoint '{tag}' not found").into(),
        ),
        Error::UserNotFound => (StatusCode::NOT_FOUND, "5", "user not found".into()),
        Error::Validation(message) => (StatusCode::BAD_REQUEST, "3", message.as_str().into()),
        Error::Conflict(message) => (StatusCode::CONFLICT, "9", message.as_str().into()),
        Error::Unsupported(message) => (StatusCode::BAD_REQUEST, "3", (*message).into()),
        Error::DeviceBusy => (
            StatusCode::TOO_MANY_REQUESTS,
            "8",
            "WireGuard device busy. No change was made".into(),
        ),
        Error::DeviceUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "14",
            "WireGuard device unavailable. No change was made".into(),
        ),
        Error::DeviceRejected(message) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "9",
            message.as_str().into(),
        ),
        Error::DeviceTimedOut => (
            StatusCode::GATEWAY_TIMEOUT,
            "4",
            "WireGuard device receipt timed out. The outcome is unknown".into(),
        ),
        Error::DeviceReceiptLost => (
            StatusCode::SERVICE_UNAVAILABLE,
            "2",
            "WireGuard device receipt lost. The outcome is unknown".into(),
        ),
        Error::PeerOwnerChanged => (
            StatusCode::CONFLICT,
            "10",
            "WireGuard management owner changed".into(),
        ),
    }
}

fn header(version: u64, dirty: bool, tag: &str, endpoint_type: &str) -> String {
    let mut text = format!(
        "{{\"ok\":true,\"configGen\":{version},\"hasRuntimeMutations\":{dirty},\"endpoint\":"
    );
    push_json_str(&mut text, tag);
    text.push_str(",\"type\":");
    push_json_str(&mut text, endpoint_type);
    text
}

fn append_count(text: &mut String, count: usize) {
    text.push_str(",\"kickedSessions\":");
    text.push_str(&count.to_string());
}

pub(in crate::api_runtime) fn mutation(
    version: u64,
    result: &EndpointPeerMutationResult,
) -> String {
    let mut text = header(version, true, &result.tag, result.endpoint_type);
    append_count(&mut text, result.kicked_sessions);
    text.push_str(",\"peer\":");
    result.peer.push_json(&mut text);
    push_warnings_json(&mut text, &result.warnings);
    text.push('}');
    text
}

pub(in crate::api_runtime) fn deletion(version: u64, result: &EndpointPeerDeleteResult) -> String {
    let mut text = header(version, true, &result.tag, result.endpoint_type);
    text.push_str(",\"accountId\":");
    push_json_str(&mut text, &result.account_id);
    text.push_str(",\"remainingPeers\":");
    text.push_str(&result.remaining_peers.to_string());
    append_count(&mut text, result.kicked_sessions);
    text.push('}');
    text
}

pub(in crate::api_runtime) fn kick(
    version: u64,
    dirty: bool,
    tag: &str,
    endpoint_type: &str,
    account: &str,
    count: usize,
) -> String {
    let mut text = header(version, dirty, tag, endpoint_type);
    text.push_str(",\"accountId\":");
    push_json_str(&mut text, account);
    append_count(&mut text, count);
    text.push('}');
    text
}
