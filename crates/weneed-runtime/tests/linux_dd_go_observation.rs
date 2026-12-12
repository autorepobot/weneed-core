#![cfg(all(target_os = "linux", feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Separate Go REALITY observation peer; qualified Core and application ELFs stay unchanged.

use weneed_runtime as runtime_api;
#[allow(
    dead_code,
    reason = "Reuse the unchanged qualified test material and Core fixture"
)]
#[path = "reality_vision_server_async/fixture.rs"]
mod fixture;
#[allow(
    dead_code,
    reason = "Reuse the unchanged real TLS configuration and material"
)]
#[path = "reality_vision_server_async/inner.rs"]
mod inner;
#[path = "linux_dd_go_observation/mod.rs"]
mod observation;

#[test]
#[ignore = "Owned Linux observation role requires fresh WENEED_E2_ROLE_CONFIG and bounded stdin commands"]
fn linux_go_observation_role() {
    observation::run().unwrap();
}
