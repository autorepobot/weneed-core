// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::raw_native::EndpointTransport;

#[tokio::test]
async fn disabled_tcp_reports_a_local_relay_failure_on_each_shared_carrier() {
    let plan = stream_config(false);
    let platform = PlatformNetwork::default();
    for (index, node) in plan.outbounds().iter().enumerate() {
        let counts = Arc::new(RawCounters::default());
        let endpoint = prepare(&plan, index, &platform, &counts);
        let EndpointTransport::Stream(raw) = endpoint.transport() else {
            continue;
        };
        let facts = Arc::new(RawSessionFacts::new());
        let result = raw
            .begin_scoped(
                &target(),
                Instant::now() + Duration::from_secs(30),
                &CancellationToken::new(),
                Arc::clone(&facts),
                None,
            )
            .await;
        let failure = result
            .err()
            .expect("disabled relay must reject the request");
        assert_eq!(failure.protocol, Some(node.tag()));
        assert_eq!(failure.kind, Kind::RelayDisabled);
        assert_eq!(
            failure.phase,
            crate::vless_raw_state::VlessRawPhase::Connect
        );
        assert_eq!(facts.snapshot().first_failure, Some(failure));
        assert_eq!(counts.attempts.values().1, 0);
        assert_released(&counts);
    }
}

#[tokio::test]
async fn public_transport_failures_include_the_shared_carrier_identity() {
    let plan = stream_config(true);
    let platform = PlatformNetwork::new(Arc::new(RejectSockets), PlatformNetworkCoverage::all());
    for (index, node) in plan.outbounds().iter().enumerate() {
        if !matches!(node.tag(), "vless" | "vmess" | "trojan" | "shadowsocks") {
            continue;
        }
        let counts = Arc::new(RawCounters::default());
        let endpoint = prepare(&plan, index, &platform, &counts);
        let EndpointTransport::Stream(raw) = endpoint.transport() else {
            panic!("missing shared carrier");
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let cancel = CancellationToken::new();
        let facts = Arc::new(RawSessionFacts::new());
        let failure = raw
            .connect_transport(deadline, &cancel, &facts, None)
            .await
            .err()
            .expect("local socket rejection");
        assert_eq!(failure.protocol, Some(node.tag()));
        assert_eq!(facts.snapshot().first_failure, Some(failure));
        assert!(matches!(
            failure.kind,
            Kind::Platform(PlatformNetworkError::PolicyDenied { .. })
        ));
        assert_released(&counts);
    }
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn datagram_and_mux_carrier_errors_preserve_local_failure_and_protocol() {
    let plan = stream_config(true);
    let platform = PlatformNetwork::new(Arc::new(RejectSockets), PlatformNetworkCoverage::all());
    for (index, node) in plan.outbounds().iter().enumerate() {
        if !matches!(node.tag(), "vless" | "vmess" | "trojan" | "shadowsocks") {
            continue;
        }
        let counts = Arc::new(RawCounters::default());
        let endpoint = prepare(&plan, index, &platform, &counts);
        let EndpointTransport::Stream(raw) = endpoint.transport() else {
            panic!("missing shared carrier");
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let cancel = CancellationToken::new();
        let facts = Arc::new(RawSessionFacts::new());
        let failure = match node.tag() {
            "vmess" => {
                let dst = weneed_vmess_wire::Destination::new(
                    weneed_vmess_wire::Address::Ipv4(Ipv4Addr::LOCALHOST),
                    53,
                );
                raw.open_vmess_udp_io(&dst, deadline, &cancel, None)
                    .await
                    .err()
            }
            "vless" => {
                let dst = weneed_vless_wire::Destination {
                    address: weneed_vless_wire::Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: 53,
                };
                raw.open_vless_udp_io(&dst, deadline, &cancel, None)
                    .await
                    .err()
            }
            "trojan" => raw
                .open_trojan_udp_carrier(deadline, &cancel, Arc::clone(&facts), None)
                .await
                .err(),
            "shadowsocks" => raw
                .open_shadowsocks_mux_carrier(deadline, &cancel, Arc::clone(&facts), None)
                .await
                .err(),
            _ => unreachable!("filtered shared carrier"),
        }
        .expect("local socket rejection");
        assert_eq!(failure.protocol, Some(node.tag()));
        assert!(
            matches!(
                failure.kind,
                Kind::Platform(PlatformNetworkError::PolicyDenied { .. })
            ),
            "{failure}"
        );
        if matches!(node.tag(), "trojan" | "shadowsocks") {
            assert_eq!(facts.snapshot().first_failure, Some(failure));
        }
        assert_released(&counts);
    }
}
