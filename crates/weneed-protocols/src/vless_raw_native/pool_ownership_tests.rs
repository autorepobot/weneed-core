// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pool ownership and socket coverage for prepared protocol variants.

use serde_json::{Value, json};
use std::sync::Arc;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

use super::{
    RawEndpoint, RawEndpointPrepareContext, RawEndpointRuntime, VlessRawPrepareError,
    WsDomainResolutionMode,
};
use weneed_platform_net::ntp_clock::NtpClock;
use crate::vless_raw_state::RawCounters;
use crate::{
    AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
};

fn prepare(
    node: &Value,
    network: PlatformNetworkCoverage,
    owner: Option<&Arc<NtpClock>>,
) -> Result<RawEndpoint, VlessRawPrepareError> {
    let input = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[node],"route":{"final":"relay"}
    });
    let config = parse_native_config_json(&input.to_string()).expect("valid outbound");
    RawEndpoint::prepare(
        &config.outbounds()[0],
        RawEndpointPrepareContext {
            platform: PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), network),
            download_platform: None,
            client: None,
            counters: Arc::new(RawCounters::default()),
            resolution_backend: None,
            selector: Arc::new(FirstAddress),
            ws_domain_mode: WsDomainResolutionMode::Scoped,
            quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            resource_budgets: None,
            runtime: owner.map(RawEndpointRuntime::new),
        },
    )
}

fn node(protocol: &str) -> Value {
    let mut node = json!({
        "tag":"relay","protocol":protocol,"server":{"address":"127.0.0.1","port":443},
        "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff","udpEncoding":"xudp","xudpMux":{"enabled":true}}
    });
    if protocol == "trojan" {
        node["settings"] =
            json!({"password":"local-test","flow":"vision","xudpMux":{"enabled":true}});
        node["security"] = json!({"type":"tls","settings":{"serverName":"test.invalid","minVersion":"1.3","insecure":true}});
    }
    node
}

#[test]
fn auxiliary_datagram_pools_always_require_a_runtime_owner() {
    let owner = Arc::new(NtpClock::new(false));
    for protocol in ["vless", "vmess", "trojan"] {
        let config = node(protocol);
        let standalone =
            prepare(&config, PlatformNetworkCoverage::all(), None).expect("standalone");
        assert!(
            standalone.xudp_mux_pool.is_none(),
            "{protocol} leaked an auxiliary pool into a standalone client"
        );
        let managed =
            prepare(&config, PlatformNetworkCoverage::all(), Some(&owner)).expect("managed");
        let pool = managed.xudp_mux_pool.as_ref().expect("managed XUDP pool");
        let weak = Arc::downgrade(pool);
        drop(managed);
        assert!(
            weak.upgrade().is_none(),
            "{protocol} retained a circular pool reference"
        );
    }
}

#[test]
fn ordinary_trojan_still_requires_its_own_network_coverage() {
    let config = node("trojan");
    assert!(matches!(
        prepare(&config, PlatformNetworkCoverage::none(), None),
        Err(VlessRawPrepareError::Platform(_))
    ));
    let network = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::TrojanRawTcp);
    prepare(&config, network, None).expect("TCP coverage");
}

#[cfg(unix)]
#[test]
fn a_unix_trojan_carrier_does_not_require_ip_socket_coverage() {
    let mut config = node("trojan");
    config["server"] = json!({"unixPath":"/tmp/weneed-no-connection.sock"});
    config["settings"] = json!({"password":"local-fixture","udpRelay":false});
    config["security"] = json!({"type":"none"});
    let endpoint =
        prepare(&config, PlatformNetworkCoverage::none(), None).expect("local socket preparation");
    assert!(matches!(
        &endpoint.dial.server,
        super::PhysicalServer::Unix(_)
    ));
}

#[test]
fn each_physical_candidate_uses_its_own_source_family() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let mut config = node("vless");
    config["dial"] = json!({"bindAddress4":"127.0.0.9","bindAddress6":"::1"});
    let owner = Arc::new(NtpClock::new(false));
    let endpoint = prepare(&config, PlatformNetworkCoverage::all(), Some(&owner))
        .expect("dual-stack endpoint");
    let pool = Arc::downgrade(endpoint.xudp_mux_pool.as_ref().expect("managed pool"));
    let redial = Arc::clone(&endpoint.dial);
    drop(endpoint);
    assert!(
        pool.upgrade().is_none(),
        "a redial must not retain the pool"
    );
    for (remote, expected) in [
        (
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)),
        ),
        (
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ),
        (
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)),
        ),
    ] {
        assert_eq!(redial.source(SocketAddr::new(remote, 443)), Some(expected));
    }
}

#[cfg(all(feature = "transport-xhttp", feature = "experimental-h3"))]
#[test]
fn split_xhttp_validates_the_independent_download_during_preparation() {
    let mut config = node("vless");
    config["settings"] = json!({"uuid":"00112233-4455-6677-8899-aabbccddeeff"});
    config["transport"] = json!({
        "type":"xhttp","settings":{
            "httpVersion":"h1","mode":"stream-up","host":"example.invalid","path":"/split/",
            "download":{
                "server":{"address":"127.0.0.1","port":8443},
                "security":{"type":"tls","settings":{"serverName":"example.invalid","alpn":["h3"]}},
                "httpVersion":"h3","host":"example.invalid"
            }
        }
    });
    // No socket is opened. Even an H1 upload must validate the H3 leg.
    let result = prepare(&config, PlatformNetworkCoverage::all(), None);
    #[cfg(not(feature = "transport-xhttp-h3"))]
    assert!(matches!(
        result,
        Err(VlessRawPrepareError::Unsupported(
            "XHTTP/H3 download transport is unavailable"
        ))
    ));
    #[cfg(feature = "transport-xhttp-h3")]
    assert!(matches!(
        result,
        Err(VlessRawPrepareError::Configuration(
            "XHTTP/H3 TLS client dependencies required"
        ))
    ));
}
