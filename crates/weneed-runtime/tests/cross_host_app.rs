// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Portable application roles for the owned Windows-to-DD validation path.
#![cfg(all(any(windows, target_os = "linux"), feature = "experimental-vless-raw-async"))]

#[path = "cross_host_app/mod.rs"]
mod app;
#[cfg(feature = "experimental-vision-observation")]
#[path = "cross_host_app/vision_observation.rs"]
mod vision_observation;

#[test]
#[ignore = "Owned role requires fresh WENEED_E2_ROLE_CONFIG and bounded supervisor IPC"]
fn cross_host_app_role() {
    app::run().unwrap();
}

#[test]
fn cross_host_app_helpers_self_check() {
    app::self_check().unwrap();
}
