// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

#[path = "core_server_group_runtime_failure_tests.rs"]
mod group;

fn prepared_pair() -> (PreparedCorePlan, [SocketAddr; 2]) {
    let listeners = [0, 1].map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let addresses = listeners.each_ref().map(|l| l.local_addr().unwrap());
    let config = format!(
        r#"{{
        "general":{{"schema":{{"major":1,"minor":0}},"lifecycle":{{"shutdownDrainSecs":0}}}},
        "inbound":[
            {{"tag":"one","protocol":"vless","listen":{{"address":"127.0.0.1","port":{}}},"settings":{{"users":[{{"uuid":"11111111-2222-4333-8444-555555555555"}}]}}}},
            {{"tag":"two","protocol":"vless","listen":{{"address":"127.0.0.1","port":{}}},"settings":{{"users":[{{"uuid":"11111111-2222-4333-8444-555555555555"}}]}}}}
        ],
        "outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"final":"direct"}}
    }}"#,
        addresses[0].port(),
        addresses[1].port()
    );
    let poll = Duration::from_millis(10);
    let timeout = Duration::from_secs(3);
    let handshake = crate::SocksHandshakePolicy::new(timeout, poll).unwrap();
    let session = crate::SocksSessionPolicy::new(handshake, timeout, poll).unwrap();
    let policy = crate::SocksListenerPolicy::new(2, 2, poll, timeout, session).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&config).unwrap(),
        FirstAddress,
        PlatformNetwork::default(),
        CoreHostPolicy::new(2, policy, poll, poll, Duration::from_secs(5)).unwrap(),
    )
    .prepare()
    .unwrap();
    drop(listeners);
    (prepared, addresses)
}

fn wait_for(control: &CoreControl, ready: impl Fn(&CoreControl) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready(control) {
        assert!(
            Instant::now() < deadline,
            "{:?}",
            control.native_vless_server_snapshots()
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn stop_before_start_is_sticky_and_creates_no_inbound_owner() {
    let (plan, addresses) = prepared_pair();
    let control = plan.control();
    assert!(!control.request_stop_vless_inbound(0));
    control.request_shutdown();
    let error = plan.start().unwrap_err();
    assert_eq!(error.failure(), CoreStartFailure::Cancelled);
    assert!(control.native_vless_server_snapshots().is_empty());
    assert!(error.report().cleanup_failures().is_empty());
    for address in addresses {
        drop(TcpListener::bind(address).unwrap());
    }
}

#[test]
fn stopping_all_vless_slots_joins_parked_handshakes_without_stopping_core() {
    let (plan, addresses) = prepared_pair();
    let core = plan.start().unwrap();
    let control = core.control();
    let peers = addresses.map(|address| TcpStream::connect(address).unwrap());
    wait_for(&control, |c| {
        c.native_vless_server_snapshots()
            .iter()
            .all(|(_, s)| s.handshakes == 1)
    });
    for (index, address) in addresses.iter().enumerate() {
        assert!(control.request_stop_vless_inbound(index));
        assert!(control.request_stop_vless_inbound(index));
        wait_for(&control, |c| {
            let slots = c.native_vless_server_snapshots();
            let s = &slots[index].1;
            !s.listener_alive && !s.owner_alive && s.active == 0 && s.tasks_joined == 1
        });
        drop(TcpListener::bind(address).unwrap());
        assert_eq!(core.status().state(), CoreLifecycleState::Running);
    }
    drop(peers);
    let report = core.shutdown().unwrap();
    assert!(report.is_clean(), "{report:?}");
    assert!(!control.request_stop_vless_inbound(0));
}
