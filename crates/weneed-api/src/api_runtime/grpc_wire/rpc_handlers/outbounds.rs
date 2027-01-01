// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Typed protobuf projection. The field numbers here are independent of the HTTP spelling.

use super::{
    GRPC_INVALID_ARGUMENT, GRPC_NOT_FOUND, ProtoField, decode_proto_fields, push_proto_bool,
    push_proto_bytes, push_proto_str, visit_proto_fields,
};
use crate::api_runtime::outbounds::{ApiOutboundCatalog, Origin, OutboundInfo};

type RpcResult = Result<Vec<u8>, (&'static str, &'static str)>;

fn encode(info: &OutboundInfo, out: &mut Vec<u8>) {
    push_proto_str(out, 1, &info.tag);
    match &info.origin {
        Origin::Protocol(protocol) => push_proto_str(out, 2, protocol),
        Origin::Group(kind) => push_proto_str(out, 3, kind.as_str()),
        Origin::Endpoint(kind) => push_proto_str(out, 4, kind),
    }
    if let Some(version) = info.version {
        push_proto_str(out, 5, version);
    }
    push_proto_bool(out, 6, info.capabilities.tcp);
    push_proto_bool(out, 7, info.capabilities.udp);
    push_proto_bool(out, 8, info.capabilities.icmp);
}

pub(super) fn list(catalog: &ApiOutboundCatalog, payload: &[u8]) -> RpcResult {
    visit_proto_fields(payload, |_, _| {}).map_err(|err| (GRPC_INVALID_ARGUMENT, err))?;
    let mut out = Vec::new();
    let mut entry = Vec::new();
    for info in catalog.entries() {
        entry.clear();
        encode(info, &mut entry);
        push_proto_bytes(&mut out, 1, &entry);
    }
    Ok(out)
}

pub(super) fn get(catalog: &ApiOutboundCatalog, payload: &[u8]) -> RpcResult {
    let fields = decode_proto_fields(payload).map_err(|err| (GRPC_INVALID_ARGUMENT, err))?;
    let mut tag = None;
    for (number, field) in fields {
        if number == 1 {
            let ProtoField::Len(value) = field else {
                return Err((GRPC_INVALID_ARGUMENT, "invalid outbound tag field"));
            };
            tag = Some(
                std::str::from_utf8(value)
                    .map_err(|_| (GRPC_INVALID_ARGUMENT, "non-UTF8 outbound tag"))?,
            );
        }
    }
    let tag = tag
        .filter(|s| !s.is_empty())
        .ok_or((GRPC_INVALID_ARGUMENT, "missing outbound tag"))?;
    let info = catalog
        .find(tag)
        .ok_or((GRPC_NOT_FOUND, "outbound not found"))?;
    let mut out = Vec::new();
    encode(info, &mut out);
    Ok(out)
}
