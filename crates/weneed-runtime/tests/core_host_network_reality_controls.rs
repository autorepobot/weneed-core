#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "experimental-vless-raw-async")]

#[path = "../src/unit_tests/test_ports.rs"]
mod test_ports;

#[path = "../src/unit_tests/core_host_network_reality_test_target.rs"]
mod core_host_raw_server_tests;
