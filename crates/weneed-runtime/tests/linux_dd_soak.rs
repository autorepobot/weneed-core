// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Linux-only continuous generator/target device; Core roles use the qualified resource ELF.
#![cfg(all(target_os = "linux", feature = "experimental-vless-raw-async"))]
#![recursion_limit = "256"]

use weneed_runtime as runtime_api;
#[allow(
    dead_code,
    reason = "Reuse the qualified fixture without changing its Windows registration"
)]
#[path = "reality_vision_server_async/fixture.rs"]
mod fixture;
#[allow(
    dead_code,
    reason = "Shared real TLS sockets and bounded connection wire receipts"
)]
#[path = "reality_vision_server_async/inner.rs"]
mod inner;
#[path = "linux_dd_soak/mod.rs"]
mod soak;

#[test]
#[ignore = "Controlled IPC role; the supervisor owns deadlines, sampling and the same Core lifetime"]
fn linux_dd_soak_role() {
    soak::run().unwrap();
}
