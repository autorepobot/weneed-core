// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read-only projections for the native HTTP management service.

use http::StatusCode;

use super::{DispatchOutcome, percent_decode, push_json_str};
use crate::api_runtime::outbounds::{ApiOutboundCatalog, Origin, OutboundInfo};

fn append_info(out: &mut String, info: &OutboundInfo) {
    out.push_str("{\"tag\":");
    push_json_str(out, &info.tag);
    let (field, value) = match &info.origin {
        Origin::Protocol(value) => (",\"protocol\":", *value),
        Origin::Group(kind) => (",\"group\":", kind.as_str()),
        Origin::Endpoint(value) => (",\"endpoint\":", *value),
    };
    out.push_str(field);
    push_json_str(out, value);
    if let Some(version) = info.version {
        out.push_str(",\"version\":");
        push_json_str(out, version);
    }
    let caps = info.capabilities;
    for (name, enabled) in [
        (",\"supportsTcp\":", caps.tcp),
        (",\"supportsUdp\":", caps.udp),
        (",\"supportsIcmp\":", caps.icmp),
    ] {
        out.push_str(name);
        out.push_str(if enabled { "true" } else { "false" });
    }
    out.push('}');
}

pub(super) fn query(
    catalog: &ApiOutboundCatalog,
    path: &str,
    headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let mut body = String::new();
    if path == "/api/v1/outbounds" {
        body.push_str("{\"outbounds\":[");
        for (index, info) in catalog.entries().iter().enumerate() {
            if index != 0 {
                body.push(',');
            }
            append_info(&mut body, info);
        }
        body.push_str("]}");
    } else {
        let Some(raw) = path
            .strip_prefix("/api/v1/outbounds/")
            .filter(|raw| !raw.is_empty() && !raw.contains('/'))
        else {
            return DispatchOutcome::json_err(
                StatusCode::NOT_FOUND,
                "unknown outbound path",
                headers,
            );
        };
        let Ok(tag) = percent_decode(raw) else {
            return DispatchOutcome::json_err(
                StatusCode::BAD_REQUEST,
                "invalid outbound tag",
                headers,
            );
        };
        let Some(info) = catalog.find(&tag) else {
            return DispatchOutcome::json_err(StatusCode::NOT_FOUND, "outbound not found", headers);
        };
        append_info(&mut body, info);
    }
    DispatchOutcome::json(StatusCode::OK, body, headers)
}
