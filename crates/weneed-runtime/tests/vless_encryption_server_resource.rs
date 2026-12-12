#![cfg(all(windows, feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![recursion_limit = "256"]
//! Registered real-Core Vision x Encryption resource/latency/soak qualification
//! (batch 2, 2026-10-01). All network roles are local, bounded and separately
//! sampled processes; the shared fixture modules are the qualified Reality
//! Vision resource assets reused unchanged through `#[path]`.
use weneed_runtime as runtime_api;
#[allow(
    dead_code,
    reason = "The qualified shared fixture keeps ordinary-TLS helpers this qualification does not drive"
)]
#[path = "reality_vision_server_async/fixture.rs"]
mod fixture;
#[allow(
    dead_code,
    reason = "The qualified shared inner socket set is reused as-is; some variants serve other cases"
)]
#[path = "reality_vision_server_async/inner.rs"]
mod inner;
#[path = "vless_encryption_server_resource/resources.rs"]
mod resources;

#[test]
#[ignore = "registered multi-process Encryption resource role controlled by JSON stdin"]
fn registered_encryption_resource_role() {
    resources::run().unwrap();
}

#[test]
#[ignore = "create fresh local TLS material and the frozen Encryption identity before the paired S/N fixture"]
fn registered_encryption_material() {
    let path = std::path::PathBuf::from(
        std::env::var_os("WENEED_E2_MATERIAL").expect("fresh material path"),
    );
    resources::generate_material(&path).unwrap();
}
