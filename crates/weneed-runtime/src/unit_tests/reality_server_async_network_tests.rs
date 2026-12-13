// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise scoped network cancellation and rollback through the Reality Core owner.
use super::*;

include!("reality_server_async_network_test_fixtures.rs");

#[test]
fn reality_core_stop_joins_pending_dns_and_discards_late_answer_before_business_dial() {
    let mut dns = HeldDns::new();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation.local_addr().unwrap();
    let observation_owner = observation_peer(observation);
    let port = free_port();
    let mut value: serde_json::Value = serde_json::from_str(&reality_server_json(
        port, observation_address)).unwrap();
    value["dns"] = dns.config();
    let counting = CountingPolicy::new(None);
    let prepared = configured_server(&value, counted_platform(&counting));
    assert!(counting.purposes().is_empty(), "expected no recorded socket purposes");
    let core = prepared.start().unwrap();
    let control = core.control();
    let stream = super::super::reality_async_core::client(core.listener_addrs()[0]);
    let vless_config = weneed_config_adapter::parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}},"settings":{{"versions":["5"],"udpRelay":false}}}}],"outbound":[{{"tag":"out","protocol":"vless","server":{{"address":"127.0.0.1","port":1}},"settings":{{"uuid":"{UUID}"}}}}],"route":{{"final":"out"}}}}"#
    ))
    .unwrap();
    let weneed_config_adapter::OutboundProtocolPlan::Vless(vless_plan) =
        vless_config.outbounds()[0].protocol()
    else {
        panic!("expected vless outbound");
    };
    let outbound = VlessOutboundRuntime::from_plan(vless_plan).unwrap();
    let pending = outbound.send_request(stream, Destination {
        port: target.local_addr().unwrap().port(),
        address: Address::Domain("cancel.reality.test".to_owned()),
    }).unwrap();
    dns.wait_query("cancel.reality.test");
    let during = control.native_vless_server_snapshot().unwrap();
    assert_eq!((during.handshakes, during.bridge_inflight, during.bridge_active), (0, 1, 1));
    assert_no_target_connection(&target);
    let stopped = Instant::now();
    let report = core.shutdown().unwrap();
    assert!(stopped.elapsed() < Duration::from_secs(2));
    dns.release();
    assert!(pending.read_response().is_err());
    observation_owner.join().unwrap();
    assert_no_target_connection(&target);
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded());
    let network = report.configured_network().unwrap();
    assert!(network.cancelled() >= 1);
    assert_eq!((network.cache_inserts(), network.lookups_succeeded()), (0, 0));
    assert_eq!(counting.purposes(), vec![PlatformNetworkPurpose::RealityTcp,
        PlatformNetworkPurpose::DnsClassicUdp]);
    // One observed connection belongs to the Reality observation target. There
    // is no Freedom business connection before or after the late DNS response.
    assert_eq!(report.platform().connects_started(), 1);
    assert_drained(&control);
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
}


