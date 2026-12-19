// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Purpose gates, failure identity and resource accounting on the shared stream operation.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use serde_json::json;
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, FirstAddress, Host, Network};

use super::{OpenPurpose, RawNativeEndpoint, StreamOpenError, StreamRequest};
use crate::rule_set_fetcher::{DialFailureCause, PreparedDetour, open_detour_upload_ready};
use crate::rule_set_manager::prepare_detours_map;
use crate::vless_raw_native::{RawEndpointPrepareContext, WsDomainResolutionMode};
use crate::vless_raw_state::{RawCounters, RawSessionFacts, VlessRawFailureKind as Kind};
use crate::{
    PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkError, PlatformPolicyError,
    PlatformSocketDescriptor, PlatformSocketPolicy, PlatformSocketRef, TcpDispatchError,
};

const UUID: &str = "b2fd7b8e-fd29-4cff-8273-dcdba8731ee8";

#[path = "adapter_tests.rs"]
mod adapter_tests;

#[path = "detour_lifetime_tests.rs"]
mod detour_lifetime_tests;

#[path = "failure_identity_tests.rs"]
mod failure_identity_tests;

fn stream_config(tcp: bool) -> CoreConfigPlan {
    let port = crate::test_ports::free_v4_tcp_port();
    let mut nodes = Vec::new();
    for (name, mut settings) in [
        ("vless", json!({"uuid": UUID})),
        ("vmess", json!({"uuid": UUID, "cipher":"aes-128-gcm"})),
        ("trojan", json!({"password":"test-account"})),
        (
            "shadowsocks",
            json!({"password":"test-account","method":"aes-128-gcm"}),
        ),
        ("socks", json!({"version":"5"})),
        #[cfg(feature = "transport-anytls")]
        ("anytls", json!({"password":"test-account"})),
        #[cfg(feature = "transport-hysteria2")]
        ("hysteria2", json!({"password":"test-account"})),
        #[cfg(feature = "transport-tuic")]
        ("tuic", json!({"uuid":UUID,"password":"test-account"})),
        #[cfg(feature = "transport-nowhere")]
        (
            "nowhere",
            json!({
                "carrier": "tls",
                "key": "0123456789abcdef0123456789abcdef"
            }),
        ),
    ] {
        settings["tcpRelay"] = json!(tcp);
        let mut node = json!({
            "tag":name,"protocol":name,"server":{"address":"127.0.0.1","port":port},
            "settings":settings
        });
        if matches!(name, "anytls" | "trojan" | "hysteria2" | "tuic" | "nowhere") {
            node["security"] = json!({"type":"tls","settings":{"serverName":"test.invalid"}});
        }
        nodes.push(node);
    }
    if tcp {
        nodes.push(json!({
            "tag":"http","protocol":"http","server":{"address":"127.0.0.1","port":port}
        }));
    }
    let mut doc = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1",
            "port":crate::test_ports::free_v4_tcp_port()}}],
        "outbound":nodes,"route":{"final":"vmess"}
    });
    if tcp {
        doc["endpoints"] = json!([{"tag":"wireguard","type":"wireguard","settings":{
            "privateKey":Base64::encode_string(&[0x11;32]),"address":["10.72.0.1/32"],
            "peers":[{"publicKey":Base64::encode_string(&[0x22;32]),
                "endpoint":{"address":"127.0.0.1","port":crate::test_ports::free_v4_udp_port()},
                "allowedIps":["0.0.0.0/0"]}]
        }}]);
    }
    parse_native_config_json(&doc.to_string()).expect("compile stream plans")
}

fn prepare(
    plan: &CoreConfigPlan,
    index: usize,
    network: &PlatformNetwork,
    counts: &Arc<RawCounters>,
) -> RawNativeEndpoint {
    RawNativeEndpoint::prepare(
        &plan.outbounds()[index],
        RawEndpointPrepareContext {
            platform: network.clone(),
            download_platform: None,
            client: None,
            counters: Arc::clone(counts),
            resolution_backend: None,
            selector: Arc::new(FirstAddress),
            ws_domain_mode: WsDomainResolutionMode::Scoped,
            quic_general: plan.quic(),
            quic_limits: plan.quic_limits(),
            resource_budgets: None,
            runtime: None,
        },
        None,
    )
    .expect("prepare selected carrier")
}

fn target() -> Destination {
    Destination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 443)
}

fn forward<'a>(facts: &Arc<RawSessionFacts>, counters: &'a Arc<RawCounters>) -> OpenPurpose<'a> {
    OpenPurpose::Forward {
        facts: Arc::clone(facts),
        counters,
        scope: None,
        source: None,
        local: None,
    }
}

fn assert_released(counters: &RawCounters) {
    for value in [
        &counters.attempts,
        &counters.io,
        &counters.reads,
        &counters.writes,
        &counters.handshakes,
        &counters.tls_handshakes,
        &counters.shutdowns,
        &counters.request_buffers,
        &counters.response_buffers,
    ] {
        assert_eq!(value.values().0, 0);
    }
}

#[tokio::test]
async fn cancelled_and_expired_requests_are_attributed_before_dial() {
    let plan = stream_config(true);
    let network = PlatformNetwork::default();
    let indices = 0..plan.outbounds().len();
    let detours = prepare_detours_map(
        &plan,
        indices.clone(),
        &network,
        None,
        None,
        &mut weneed_routing_core::DetourGroups::default(),
    )
    .expect("prepare all stream-capable detours");
    let dst = target();
    for index in indices {
        let label = plan.outbounds()[index].tag();
        let PreparedDetour::Proxy {
            endpoint, counters, ..
        } = detours[&index].as_ref()
        else {
            panic!("expected a prepared proxy for {label}")
        };
        assert_eq!(endpoint.protocol_label(), label);
        for cancelled in [true, false] {
            let cancel = CancellationToken::new();
            if cancelled {
                cancel.cancel();
            }
            let cause = if cancelled {
                Kind::Cancelled
            } else {
                Kind::Deadline
            };
            let facts = Arc::new(RawSessionFacts::new());
            for purpose in [
                forward(&facts, counters),
                OpenPurpose::Probe,
                OpenPurpose::Detour { counters },
            ] {
                let result = endpoint
                    .open_stream(StreamRequest {
                        target: &dst,
                        deadline: Instant::now(),
                        cancel: &cancel,
                        purpose,
                    })
                    .await;
                let Err(StreamOpenError::Transport(failure)) = result else {
                    panic!("unexpected stream result for {label}")
                };
                assert_eq!(failure.protocol, Some(label));
                assert_eq!(failure.kind, cause);
                assert_released(counters);
            }
            let recorded = facts
                .snapshot()
                .first_failure
                .expect("recorded forwarding failure");
            assert_eq!((recorded.protocol, recorded.kind), (Some(label), cause));
            let detour =
                open_detour_upload_ready(endpoint, counters, &dst, Instant::now(), &cancel).await;
            assert!(matches!(detour, Err(DialFailureCause::Outbound(error))
                if error.kind == cause && error.protocol == Some(label)));
        }
        assert_eq!(counters.attempts.values().1, 0, "{label}");
    }
    assert_eq!(network.report().sockets_created(), 0);
    assert_eq!(network.network_authority().snapshot().active_leases, 0);
}

#[tokio::test]
async fn datagram_only_plans_cannot_be_opened_as_streams_or_rule_detours() {
    let plan = stream_config(false);
    let network = PlatformNetwork::default();
    let dst = target();
    let cancel = CancellationToken::new();
    for index in 0..plan.outbounds().len() {
        let counts = Arc::new(RawCounters::default());
        let ep = prepare(&plan, index, &network, &counts);
        let facts = Arc::new(RawSessionFacts::new());
        for purpose in [
            forward(&facts, &counts),
            OpenPurpose::Probe,
            OpenPurpose::Detour { counters: &counts },
        ] {
            let result = ep
                .open_stream(StreamRequest {
                    target: &dst,
                    deadline: Instant::now() + Duration::from_secs(30),
                    cancel: &cancel,
                    purpose,
                })
                .await;
            assert!(
                matches!(result, Err(StreamOpenError::RelayDisabled)),
                "{}",
                ep.protocol_label()
            );
        }
        assert!(
            prepare_detours_map(
                &plan,
                [index],
                &network,
                None,
                None,
                &mut weneed_routing_core::DetourGroups::default()
            )
            .is_err()
        );
        assert_released(&counts);
        assert_eq!(counts.attempts.values().1, 0);
    }
    assert_eq!(network.report().sockets_created(), 0);
}

#[tokio::test]
async fn reverse_endpoint_cannot_become_a_bootstrap_detour() {
    let doc = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"portal","protocol":"vless","listen":{"address":"127.0.0.1",
            "port":crate::test_ports::free_v4_tcp_port()},"settings":{"users":[{"uuid":UUID,"name":"bridge"}]}}],
        "outbound":[{"tag":"reverse","protocol":"vlessReverse","settings":{"inbound":"portal","users":[UUID]}}],
        "route":{"final":"reverse"}
    });
    let plan = parse_native_config_json(&doc.to_string()).expect("reverse endpoint");
    let network = PlatformNetwork::default();
    let counts = Arc::new(RawCounters::default());
    let ep = prepare(&plan, 0, &network, &counts);
    let result = ep
        .open_stream(StreamRequest {
            target: &target(),
            deadline: Instant::now() + Duration::from_secs(30),
            cancel: &CancellationToken::new(),
            purpose: OpenPurpose::Detour { counters: &counts },
        })
        .await;
    assert!(matches!(result, Err(StreamOpenError::UnsupportedPurpose)));
    assert!(
        prepare_detours_map(&plan, [0], &network, None, None, &mut weneed_routing_core::DetourGroups::default()).is_err()
    );
    assert_eq!(network.report().sockets_created(), 0);
    assert_released(&counts);
}

#[cfg(feature = "transport-nowhere")]
#[tokio::test]
async fn nowhere_egress_endpoint_cannot_become_a_bootstrap_detour() {
    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "portal",
            "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": crate::test_ports::free_v4_tcp_port()},
            "settings": {"key": "0123456789abcdef0123456789abcdef"},
            "security": {
                "type": "tls",
                "settings": {"certificates": [{"cert": "/tmp/nw.crt", "key": "/tmp/nw.key"}]}
            }
        }],
        "outbound": [{
            "tag": "egress",
            "protocol": "nowhereEgress",
            "settings": {"inbound": "portal"}
        }],
        "route": {"final": "egress"}
    });
    let plan = parse_native_config_json(&doc.to_string()).expect("nowhereEgress endpoint");
    assert!(plan.outbounds()[0].protocol().descriptor().forbids_detour);
    let network = PlatformNetwork::default();
    let counts = Arc::new(RawCounters::default());
    let ep = prepare(&plan, 0, &network, &counts);
    let result = ep
        .open_stream(StreamRequest {
            target: &target(),
            deadline: Instant::now() + Duration::from_secs(30),
            cancel: &CancellationToken::new(),
            purpose: OpenPurpose::Detour { counters: &counts },
        })
        .await;
    assert!(matches!(result, Err(StreamOpenError::UnsupportedPurpose)));
    assert!(
        prepare_detours_map(
            &plan,
            [0],
            &network,
            None,
            None,
            &mut weneed_routing_core::DetourGroups::default()
        )
        .is_err()
    );
    assert_eq!(network.report().sockets_created(), 0);
    assert_released(&counts);
}

struct RejectSockets;
impl PlatformSocketPolicy for RejectSockets {
    fn protect(
        &self,
        _: PlatformSocketDescriptor,
        _: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        Err(PlatformPolicyError::Denied)
    }
}

#[tokio::test]
async fn local_policy_denial_reaches_probes_before_contacting_any_server() {
    let plan = stream_config(true);
    for (index, outbound) in plan.outbounds().iter().enumerate() {
        if matches!(
            outbound.protocol(),
            weneed_config_adapter::OutboundProtocolPlan::Wireguard(_)
        ) {
            continue;
        }
        let label = outbound.tag();
        let network = PlatformNetwork::new(Arc::new(RejectSockets), PlatformNetworkCoverage::all());
        let counts = Arc::new(RawCounters::default());
        let ep = prepare(&plan, index, &network, &counts);
        let result = ep
            .open_stream(StreamRequest {
                target: &target(),
                deadline: Instant::now() + Duration::from_secs(30),
                cancel: &CancellationToken::new(),
                purpose: OpenPurpose::Probe,
            })
            .await;
        let Err(StreamOpenError::Transport(failure)) = result else {
            panic!("expected a probe policy rejection for {label}")
        };
        assert_eq!(failure.protocol, Some(label));
        assert_eq!(
            failure.kind,
            Kind::Platform(PlatformNetworkError::PolicyDenied {
                reason: PlatformPolicyError::Denied,
            }),
            "{label}"
        );
        assert_eq!(network.report().connects_completed(), 0, "{label}");
        assert_eq!(
            network.network_authority().snapshot().active_leases,
            0,
            "{label}"
        );
        assert_released(&counts);
    }
}

#[tokio::test]
async fn shared_carriers_keep_protocol_and_local_failure_after_preparation() {
    let plan = stream_config(true);
    for label in ["vless", "vmess", "trojan", "shadowsocks"] {
        let network = PlatformNetwork::new(Arc::new(RejectSockets), PlatformNetworkCoverage::all());
        let index = plan
            .outbounds()
            .iter()
            .position(|ob| ob.tag() == label)
            .expect("registered test outbound");
        let counts = Arc::new(RawCounters::default());
        let ep = prepare(&plan, index, &network, &counts);
        let facts = Arc::new(RawSessionFacts::new());
        let result = ep
            .open_stream(StreamRequest {
                target: &target(),
                deadline: Instant::now() + Duration::from_secs(30),
                cancel: &CancellationToken::new(),
                purpose: forward(&facts, &counts),
            })
            .await;
        let Err(StreamOpenError::Transport(failure)) = result else {
            panic!("expected socket denial for {label}")
        };
        assert_eq!(failure.protocol, Some(label));
        assert_eq!(facts.snapshot().first_failure, Some(failure));
        let denial = PlatformNetworkError::PolicyDenied {
            reason: PlatformPolicyError::Denied,
        };
        assert_eq!(failure.kind, Kind::Platform(denial));
        assert_eq!(
            ep.dispatch_error(StreamOpenError::Transport(failure)),
            TcpDispatchError::Platform(denial)
        );
        let mut transport = failure;
        transport.kind = Kind::HandshakeEof;
        assert_eq!(
            ep.dispatch_error(StreamOpenError::Transport(transport)),
            TcpDispatchError::EndpointEstablishment { protocol: label }
        );
        assert_eq!(network.report().connects_completed(), 0);
        assert_eq!(network.network_authority().snapshot().active_leases, 0);
        assert_released(&counts);
    }
}
