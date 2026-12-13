// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

// Test-only outlined integration module; original case paths and bodies retained.
use weneed_runtime::*;
include!("core_host_raw_server_test_fixtures.rs");
include!("core_host_raw_server_json_test_fixtures.rs");

#[path = "core_server_network_tests.rs"]
mod scoped_network;

#[path = "reality_server_async_core_tests.rs"]
mod reality_async_core;
