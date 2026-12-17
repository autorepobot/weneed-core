// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Typed native RPC projection of the same receipts used by HTTP.

use super::{
    ApiEndpointState, GRPC_FAILED_PRECONDITION, GRPC_INVALID_ARGUMENT, GRPC_NOT_FOUND,
    GRPC_PERMISSION_DENIED, GRPC_UNAVAILABLE, ProtoField, decode_proto_fields, push_proto_bool,
    push_proto_bytes, push_proto_str, push_proto_varint,
};
use crate::api_runtime::{ApiRuleSetEntry, RuleSetRefreshError, RuleSetStatus, rule_sets};

const GRPC_RESOURCE_EXHAUSTED: &str = "8";
type RpcResult = Result<Vec<u8>, (&'static str, &'static str)>;

fn encode(out: &mut Vec<u8>, entry: &ApiRuleSetEntry, status: &RuleSetStatus) {
    push_proto_str(out, 1, &entry.tag);
    push_proto_str(out, 2, entry.source);
    push_proto_bool(out, 3, status.version > 0);
    push_proto_varint(out, 4, status.version);
    push_proto_bool(out, 5, entry.auto_reload);
    push_proto_str(out, 6, status.mode);
    if let Some(reason) = status.degradation {
        push_proto_str(out, 7, reason);
    }
    push_proto_varint(out, 8, status.observed_revision);
    if let Some(timestamp) = status.last_checked {
        push_proto_varint(out, 9, timestamp);
    }
    if let Some(timestamp) = status.last_updated {
        push_proto_varint(out, 10, timestamp);
    }
    push_proto_str(out, 11, status.check.as_str());
    if let Some(reason) = status.last_failure {
        push_proto_str(out, 12, reason);
    }
    if let Some(timestamp) = status.last_failed {
        push_proto_varint(out, 13, timestamp);
    }
    push_proto_bool(out, 14, status.retained_previous);
    for consumer in &status.safety_consumers {
        let mut encoded = Vec::new();
        push_proto_varint(&mut encoded, 1, consumer.version);
        if let Some(reason) = consumer.rejection {
            push_proto_str(&mut encoded, 2, reason);
        }
        push_proto_str(&mut encoded, 3, consumer.scope);
        push_proto_bytes(out, 15, &encoded);
    }
}

pub(super) fn list(state: &ApiEndpointState, payload: &[u8]) -> RpcResult {
    decode_proto_fields(payload).map_err(|err| (GRPC_INVALID_ARGUMENT, err))?;
    let mut out = Vec::new();
    let mut item = Vec::new();
    for entry in &state.bridge.handles().rule_sets {
        item.clear();
        encode(&mut item, entry, &entry.snapshot());
        push_proto_bytes(&mut out, 1, &item);
    }
    Ok(out)
}

pub(super) async fn refresh(state: &ApiEndpointState, payload: &[u8]) -> RpcResult {
    use RuleSetRefreshError as Error;
    let fields = decode_proto_fields(payload).map_err(|err| (GRPC_INVALID_ARGUMENT, err))?;
    let mut tag = None;
    for (number, value) in fields {
        if number != 1 {
            continue;
        }
        let ProtoField::Len(bytes) = value else {
            return Err((GRPC_INVALID_ARGUMENT, "invalid rule set tag field"));
        };
        if tag.is_some() || bytes.is_empty() {
            return Err((GRPC_INVALID_ARGUMENT, "expected one nonempty tag"));
        }
        tag =
            Some(std::str::from_utf8(bytes).map_err(|_| (GRPC_INVALID_ARGUMENT, "non-UTF8 tag"))?);
    }
    let tag = tag.ok_or((GRPC_INVALID_ARGUMENT, "missing rule set tag"))?;
    let (entry, receipt) = rule_sets::refresh(state, tag).await.map_err(|error| {
        let code = match error {
            Error::Forbidden => GRPC_PERMISSION_DENIED,
            Error::UnknownTag => GRPC_NOT_FOUND,
            Error::Immutable => GRPC_FAILED_PRECONDITION,
            Error::Busy => GRPC_RESOURCE_EXHAUSTED,
            Error::Unavailable => GRPC_UNAVAILABLE,
        };
        (code, error.message())
    })?;
    let mut out = Vec::new();
    encode(&mut out, &entry, &receipt);
    Ok(out)
}
