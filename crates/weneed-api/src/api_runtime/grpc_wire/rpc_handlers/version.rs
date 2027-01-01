// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Typed projection of the program version. The empty request accepts
//! well-formed unknown fields without retaining them.
use super::{GRPC_INVALID_ARGUMENT, push_proto_bytes, push_proto_str, visit_proto_fields};
use crate::api_runtime::version::ProgramVersion;

pub(super) fn get(payload: &[u8]) -> Result<Vec<u8>, (&'static str, &'static str)> {
    visit_proto_fields(payload, |_, _| {}).map_err(|err| (GRPC_INVALID_ARGUMENT, err))?;
    let info = ProgramVersion::current();
    let mut response = Vec::with_capacity(128);
    push_proto_str(&mut response, 1, info.name);
    push_proto_str(&mut response, 2, info.version);
    push_proto_str(&mut response, 3, info.api_version);
    push_proto_str(&mut response, 4, &info.config_schema_version);
    if let Some(build) = info.build {
        let mut details = Vec::with_capacity(96);
        if let Some(revision) = build.revision {
            push_proto_str(&mut details, 1, revision);
        }
        push_proto_str(&mut details, 2, build.target);
        push_proto_bytes(&mut response, 5, &details);
    }
    Ok(response)
}
