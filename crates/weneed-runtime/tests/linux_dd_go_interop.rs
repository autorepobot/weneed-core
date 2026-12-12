#![cfg(all(target_os = "linux", feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Linux application peers for the separately owned Core/Go interop matrix.

#[path = "linux_dd_go/mod.rs"]
mod app;

#[test]
#[ignore = "Linux DD app role requires fresh WENEED_E2_ROLE_CONFIG and bounded stdin commands"]
fn linux_go_app_role() {
    app::run().unwrap();
}

#[test]
fn linux_go_app_helpers_self_check() {
    app::self_check().unwrap();
}
