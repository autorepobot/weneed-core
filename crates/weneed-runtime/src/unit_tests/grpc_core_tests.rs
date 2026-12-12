// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Formal Core acceptance. Test source is a registration, not passing evidence.

#[cfg(feature = "transport-grpc")]
#[path = "grpc_core_tests/enabled.rs"]
mod enabled;

#[cfg(not(feature = "transport-grpc"))]
#[test]
fn grpc_core_prepare_without_feature_rejects_before_listener_effects() {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Duration;

    use weneed_config_adapter::parse_native_config_json;
    use weneed_routing_core::FirstAddress;

    use crate::*;

    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reservation.local_addr().unwrap();
    let plan = parse_native_config_json(
        &serde_json::json!({
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":address.port()},"settings":{"versions":["5"],"udpRelay":false}}],
            "outbound":[{"tag":"grpc","protocol":"vless","server":{"address":"127.0.0.1","port":9},
                "settings":{"uuid":"00000000-0000-0000-0000-000000000001"},
                "transport":{"type":"grpc"}}],
            "route":{"final":"grpc"}
        })
        .to_string(),
    )
    .unwrap();
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(5), poll).unwrap();
    let listener = SocksListenerPolicy::new(4, 4, poll, Duration::from_secs(5), session).unwrap();
    let policy = CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(8)).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none(),
    );
    let prepared =
        CoreInstanceBuilder::new(plan, LoopbackOnly, FirstAddress, platform, policy).prepare();
    assert!(matches!(
        prepared,
        Err(CorePrepareError::GrpcFeatureUnavailable)
    ));
    assert!(reservation.local_addr().is_ok());
    drop(reservation);
    assert!(TcpListener::bind(address).is_ok());
}

#[cfg(not(feature = "transport-grpc"))]
struct LoopbackOnly;

#[cfg(not(feature = "transport-grpc"))]
impl weneed_routing_core::Resolver for LoopbackOnly {
    fn lookup(
        &self,
        _: &weneed_routing_core::DomainName,
        _: weneed_routing_core::ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        panic!("prepare must not resolve any name");
    }
}
