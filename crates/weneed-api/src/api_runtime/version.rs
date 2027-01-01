// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Build identity is immutable across management listener and config generations.

pub(super) struct ProgramVersion {
    pub(super) name: &'static str,
    pub(super) version: &'static str,
    pub(super) api_version: &'static str,
    pub(super) config_schema_version: String,
    pub(super) build: Option<BuildInfo>,
}

pub(super) struct BuildInfo {
    pub(super) target: &'static str,
    pub(super) revision: Option<&'static str>,
}

impl ProgramVersion {
    pub(super) fn current() -> Self {
        let (major, minor) = weneed_config_adapter::NATIVE_SCHEMA_VERSION;
        let target = env!("WENEED_COMPILED_TARGET");
        let revision = env!("WENEED_COMPILED_REVISION");
        Self {
            name: "weneed-core",
            version: env!("CARGO_PKG_VERSION"),
            api_version: "v1",
            config_schema_version: format!("{major}.{minor}"),
            build: (!target.is_empty()).then_some(BuildInfo {
                target,
                revision: (!revision.is_empty()).then_some(revision),
            }),
        }
    }
}
