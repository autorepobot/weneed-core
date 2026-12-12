// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Portable, paced C16 application device; existing Core artifacts stay external.
#![cfg(all(any(windows, target_os = "linux"), feature = "experimental-vless-raw-async"))]
#![recursion_limit = "256"]

use weneed_runtime as runtime_api;
#[allow(dead_code, reason = "Reuse qualified fixture without changing existing registration")]
#[path = "reality_vision_server_async/fixture.rs"]
mod fixture;
#[allow(dead_code, reason = "Reuse strict TLS and bounded connection wire receipts")]
#[path = "reality_vision_server_async/inner.rs"]
mod inner;
#[path = "cross_host_soak/mod.rs"]
mod soak;

#[test]
#[ignore = "Owned IPC device requires fresh task material and supervisor deadlines"]
fn cross_host_soak_role() {
    soak::run().unwrap();
}
