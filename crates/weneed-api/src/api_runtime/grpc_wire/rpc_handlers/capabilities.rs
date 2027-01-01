// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Typed capability response. Unknown is the zero value for each independent answer.
use super::{
    GRPC_INVALID_ARGUMENT, GRPC_UNAUTHENTICATED, push_proto_bool, push_proto_bytes, push_proto_str,
    push_proto_varint, visit_proto_fields,
};
use crate::api_runtime::{
    ApiEndpointState,
    capabilities::{ObjectType, OptionLimit, Snapshot},
};

fn conditions(out: &mut Vec<u8>, number: u32, rules: &[OptionLimit]) {
    let mut message = Vec::new();
    for rule in rules {
        message.clear();
        let spec = &rule.spec;
        push_proto_str(&mut message, 1, spec.field);
        push_proto_str(&mut message, 2, spec.constraint.name());
        for value in spec.constraint.values() {
            push_proto_str(&mut message, 3, value);
        }
        push_proto_str(&mut message, 4, spec.when_field);
        push_proto_str(&mut message, 5, spec.when_value);
        push_proto_varint(&mut message, 6, rule.supported as u64);
        push_proto_bytes(out, number, &message);
    }
}

fn types(out: &mut Vec<u8>, field: u32, items: &[ObjectType]) {
    let mut item = Vec::new();
    let mut choice = Vec::new();
    for entry in items {
        item.clear();
        push_proto_str(&mut item, 1, entry.name);
        push_proto_varint(&mut item, 2, entry.supported as u64);
        push_proto_bool(&mut item, 3, entry.built_in);
        for transport in &entry.transports {
            choice.clear();
            push_proto_str(&mut choice, 1, transport.name);
            push_proto_varint(&mut choice, 2, transport.supported as u64);
            for security in transport.security {
                push_proto_str(&mut choice, 3, security);
            }
            conditions(&mut choice, 4, &transport.conditions);
            push_proto_bytes(&mut item, 4, &choice);
        }
        conditions(&mut item, 5, &entry.conditions);
        for platform in &entry.platforms {
            push_proto_str(&mut item, 6, platform);
        }
        push_proto_bytes(out, field, &item);
    }
}

pub(super) fn get(
    state: &ApiEndpointState,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    visit_proto_fields(payload, |_, _| {}).map_err(|err| (GRPC_INVALID_ARGUMENT, err))?;
    let info = Snapshot::capture(state);
    let description = info.types.proto_types.get_or_init(|| {
        let mut message = Vec::new();
        types(&mut message, 2, &info.types.inbounds);
        types(&mut message, 3, &info.types.outbounds);
        types(&mut message, 4, &info.types.groups);
        types(&mut message, 5, &info.types.endpoints);
        message
    });
    let mut response = Vec::with_capacity(description.len() + 4096);
    let mut entry = Vec::with_capacity(32);
    for item in info.operations() {
        entry.clear();
        push_proto_str(&mut entry, 1, item.name);
        push_proto_varint(&mut entry, 2, item.supported as u64);
        push_proto_varint(&mut entry, 3, item.available as u64);
        push_proto_varint(&mut entry, 4, item.permitted as u64);
        push_proto_bytes(&mut response, 1, &entry);
    }
    response.extend_from_slice(description);
    if state.auth_revoke.is_cancelled() {
        return Err((
            GRPC_UNAUTHENTICATED,
            "authentication session expired or revoked",
        ));
    }
    Ok(response)
}
