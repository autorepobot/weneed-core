// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Original A9 private-hook control, with the original module path.
use std::sync::Mutex;
use super::*;
include!("core_server_network_test_fixtures.rs");

#[path = "reality_server_async_private_network_tests.rs"]
mod reality_async;

#[test]
fn a9_core_partial_start_failure_joins_dns_owner_and_releases_server_listener() {
    let port = free_port();
    let counting = CountingPolicy::new(None);
    let prepared = configured_server(
        &hosts_server(port, "unused.a9.test"),
        counted_platform(&counting),
    );
    let Err(error) = prepared.start_with_test_supervisor_failure() else {
        panic!("injected supervisor failure unexpectedly started a Core");
    };
    assert!(matches!(
        error.failure(),
        CoreStartFailure::SupervisorThread { .. }
    ));
    let report = error.report();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded());
    assert!(report.native_vless_server().is_some());
    assert_eq!(report.configured_network().unwrap().commands_admitted(), 0);
    assert!(counting.purposes().is_empty(), "expected no recorded socket purposes");
    assert_eq!(report.platform(), PlatformNetworkReport::default());
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
}
