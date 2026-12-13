// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Original private-hook Core controls stay in the raw-feature library test target.
//! Public Core controls continue in the existing integration targets.
use crate::*;
include!("core_host_raw_server_test_fixtures.rs");
include!("core_host_raw_server_json_test_fixtures.rs");

#[path = "core_server_network_private_tests.rs"]
mod scoped_network_hooks;

#[path = "reality_server_async_private_core_tests.rs"]
mod reality_async_core;

#[cfg(feature = "transport-xhttp")]
#[test]
fn xhttp_listeners_support_indexed_shutdown_with_only_the_xhttp_feature() {
    use serde_json::json;

    let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addresses = [first.local_addr().unwrap(), second.local_addr().unwrap()];
    let inbounds: Vec<_> = addresses
        .iter()
        .enumerate()
        .map(|(index, addr)| {
            json!({
                "tag": format!("listener-{index}"),
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": addr.port()},
                "settings": {"users": [{"uuid": UUID}]},
                "transport": {
                    "type": "xhttp",
                    "settings": {"mode": "packet-up", "path": "/group/"}
                }
            })
        })
        .collect();
    let plan = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
            "inbound": inbounds,
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap();
    let old = policy();
    let limits = CoreHostPolicy::new(
        2,
        old.listener(),
        old.connect_poll_interval(),
        old.resolver_cancellation_bound(),
        old.shutdown_timeout(),
    )
    .unwrap();
    let coverage = PlatformNetworkCoverage::none()
        .with(PlatformNetworkPurpose::FreedomTcp)
        .with(PlatformNetworkPurpose::FreedomUdp);
    let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage);
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, limits)
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
        .prepare()
        .unwrap();
    drop((first, second));
    let server = prepared.start().unwrap();
    let control = server.control();
    assert!(control.request_stop_vless_inbound(0));
    let deadline = Instant::now() + BOUND;
    loop {
        let states = control.native_vless_server_snapshots();
        if states.len() == 2
            && !states[0].1.owner_alive
            && states[1].1.listener_alive
            && TcpListener::bind(addresses[0]).is_ok()
        {
            break;
        }
        assert!(Instant::now() < deadline, "{states:?}");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(server.status().state(), CoreLifecycleState::Running);
    let mut survivor = TcpStream::connect_timeout(&addresses[1], BOUND).unwrap();
    bounded(&survivor);
    survivor
        .write_all(b"OPTIONS /group/ HTTP/1.1\r\nHost: group.test\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut status = [0; 12];
    survivor.read_exact(&mut status).unwrap();
    assert_eq!(&status, b"HTTP/1.1 200");
    drop(survivor);
    let report = server.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(TcpListener::bind(addresses[1]).is_ok());
}
