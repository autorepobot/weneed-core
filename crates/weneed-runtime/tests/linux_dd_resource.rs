#![cfg(all(target_os = "linux", feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![recursion_limit = "256"]
//! Bounded Linux DD resource roles using the registered Core and TLS fixtures.

use weneed_runtime as runtime_api;

#[path = "vless_encryption_server_resource/resources.rs"]
mod encryption_resources;
#[allow(
    dead_code,
    reason = "Resource roles reuse CoreOwner and socket helpers; ordinary-TLS matrix helpers serve separate cases"
)]
#[path = "reality_vision_server_async/fixture.rs"]
mod fixture;
#[allow(
    dead_code,
    reason = "Shared application sockets retain address and flight diagnostics used by other qualification cases"
)]
#[path = "reality_vision_server_async/inner.rs"]
mod inner;
#[path = "reality_vision_server_async/resources.rs"]
mod reality_resources;

#[test]
#[ignore = "bounded Linux DD Reality resource role requires registered JSON configuration and stdin commands"]
fn linux_reality_resource_role() {
    reality_resources::run().unwrap();
}

#[test]
#[ignore = "bounded Linux DD Encryption resource role requires registered JSON configuration and stdin commands"]
fn linux_encryption_resource_role() {
    encryption_resources::run().unwrap();
}

#[test]
#[ignore = "creates fresh test-only DER TLS material for the Linux DD Reality resource roles"]
fn linux_reality_material() {
    let path = std::path::PathBuf::from(
        std::env::var_os("WENEED_RV_MATERIAL").expect("fresh material path"),
    );
    inner::generate_material(&path).unwrap();
}

#[test]
#[ignore = "creates fresh test-only DER TLS material and Encryption identity for Linux DD resource roles"]
fn linux_encryption_material() {
    let path = std::path::PathBuf::from(
        std::env::var_os("WENEED_E2_MATERIAL").expect("fresh material path"),
    );
    encryption_resources::generate_material(&path).unwrap();
}
