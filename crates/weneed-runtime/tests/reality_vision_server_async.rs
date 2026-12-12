#![cfg(all(windows, feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![recursion_limit = "256"]
//! Registered real Reality/Core qualification. All network roles are local and bounded.
use weneed_runtime as runtime_api;
#[allow(
    dead_code,
    reason = "Shared local fixture utilities are used by staged qualification cases"
)]
#[path = "reality_vision_server_async/fixture.rs"]
mod fixture;
#[path = "reality_vision_server_async/inner.rs"]
mod inner;
#[path = "reality_vision_server_async/resources.rs"]
mod resources;
#[path = "reality_vision_server_async/vision_cases.rs"]
mod vision_cases;

#[test]
#[ignore = "registered local double-Core Reality application qualification"]
fn registered_reality_core_case() {
    let config = std::path::PathBuf::from(std::env::var_os("WENEED_RV_CASE_CONFIG").expect("case config"));
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(config).unwrap()).unwrap();
    let material = std::path::PathBuf::from(std::env::var_os("WENEED_RV_MATERIAL").expect("material"));
    let output = std::path::PathBuf::from(std::env::var_os("WENEED_RV_DIR").expect("output"));
    vision_cases::run(&value, &material, &output.join("core-case.json")).unwrap();
}

#[test]
#[ignore = "registered five-process Reality resource role controlled by JSON stdin"]
fn registered_reality_resource_role() {
    resources::run().unwrap();
}

#[test]
#[ignore = "create fresh local TLS material before freezing the paired S/N fixture"]
fn registered_reality_material() {
    let path = std::path::PathBuf::from(
        std::env::var_os("WENEED_RV_MATERIAL").expect("fresh material path"),
    );
    inner::generate_material(&path).unwrap();
}
