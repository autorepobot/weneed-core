#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "experimental-vless-raw-async")]

#[path = "../src/unit_tests/test_ports.rs"]
mod test_ports;

#[path = "../src/unit_tests/core_host_encryption_vision_test_target.rs"]
mod core_host_raw_server_tests;

mod vless_encryption_server_async {
    include!("../src/unit_tests/core_host_encrypted_read_test_constants.rs");
}

mod raw_server_async {
    include!("../src/unit_tests/core_host_raw_driver_test_constants.rs");
}

mod vless_raw_vision_tests {
    include!("../src/unit_tests/vless_raw_vision_record_test_fixtures.rs");
}
