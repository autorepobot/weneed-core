// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The recorded identity has the same wire representation on every target.
//! There are no deletion paths in the receipt, only a fixed set of roles.
use serde::{Deserialize, Serialize};

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Object {
    pub volume: u64,
    pub identifier: [u8; 16],
    pub created: i64,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Location {
    pub directory: Object,
    pub managed: Object,
    pub path_digest: String,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Version {
    pub object: Object,
    pub attributes: u32,
    pub written: i64,
    pub changed: i64,
    pub length: u64,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SourceFile {
    pub version: Version,
    pub digest: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Originals {
    pub location: Location,
    pub metadata: SourceFile,
    pub key: SourceFile,
    pub chain: SourceFile,
}
