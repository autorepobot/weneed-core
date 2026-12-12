// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Original Reality partial-start rollback control, in the library test crate.
use super::*;
include!("reality_server_async_network_test_fixtures.rs");

#[test]
fn reality_core_partial_start_failure_joins_dns_cpu_bridge_and_listener() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = free_port();
    let mut value: serde_json::Value = serde_json::from_str(&reality_server_json(
        port, observation.local_addr().unwrap())).unwrap();
    value["dns"] = serde_json::json!({
        "resolvers": [{
            "tag": "hosts",
            "type": "hosts",
            "settings": {"entries": {"unused.reality.test": "127.0.0.1"}}
        }],
        "final": "hosts"
    });
    let counting = CountingPolicy::new(None);
    let prepared = configured_server(&value, counted_platform(&counting));
    let control = prepared.control();
    let Err(error) = prepared.start_with_test_supervisor_failure() else {
        panic!("injected supervisor failure unexpectedly started a Core");
    };
    assert!(matches!(error.failure(), CoreStartFailure::SupervisorThread { .. }));
    let report = error.report();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded());
    assert!(matches!(report.native_vless_server(), Some(VlessServerCoreReport::Reality(_))));
    assert_eq!(report.configured_network().unwrap().commands_admitted(), 0);
    assert!(counting.purposes().is_empty(), "expected no recorded socket purposes");
    assert_eq!(report.platform(), PlatformNetworkReport::default());
    assert_no_target_connection(&observation);
    assert_drained(&control);
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
}
