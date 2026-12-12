#![cfg(all(windows, feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded actual-inner-TLS Direct qualification against pinned `GoClosefix`.
//! Run only with the external original-handle owner in the registered case root.
use weneed_runtime as runtime_api;
#[path = "vless_direct_go/fixture.rs"]
mod direct;
#[allow(
    dead_code,
    reason = "Reuse only established in-process Reality observation and Core policy helpers"
)]
#[path = "h2_native_go_interop/fixture.rs"]
mod fixed;

#[test]
#[ignore = "explicit serial pinned GoClosefix runner and fresh case directory required"]
fn registered_go_direct_case() {
    if let Err(error) = direct::run() {
        panic!("{error}");
    }
}
