// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

// Test-only outlined integration module; original case paths and bodies retained.
use weneed_runtime::*;
include!("core_host_raw_server_test_fixtures.rs");
include!("core_host_raw_server_prepare_test_fixture.rs");

mod reality_async_core {
    use super::*;
    include!("core_host_reality_client_test_fixture.rs");
}

#[path = "core_host_raw_server_encryption_tests.rs"]
mod encryption_core;

#[path = "core_host_raw_server_encryption_vision_tests.rs"]
mod encryption_vision_core;
