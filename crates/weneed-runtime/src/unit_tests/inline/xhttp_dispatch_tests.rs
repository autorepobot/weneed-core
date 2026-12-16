// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};

use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery};

use crate::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstanceBuilder, PendingSocksConnect,
    PlatformNetworkCoverage, PlatformNetworkReport, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

use super::*;

const VLESS: &str = r#"{
    "protocol":"vless","tag":"native",
    "server":{"address":"127.0.0.1","port":19080},
    "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},
    "transport":{"type":"xhttp","settings":{
        "httpVersion":"h1",
        "host":"example.com","path":"/xhttp/","mode":"packet-up",
        "headers":{"User-Agent":"curl"},
        "placement":{"uplinkData":{"in":"body"}},
        "xmux":{"maxEntries":1,"maxRequests":100000}
    }}
}"#;

struct CountingResolver(Arc<AtomicUsize>);

impl Resolver for CountingResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.fetch_add(1, Ordering::AcqRel);
        panic!("native IPv4/AsIs routing must not execute the supplied resolver")
    }
}

fn config_json(outbounds: &str, route: &str, extra: &str) -> String {
    format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{"protocol":"socks","tag":"local",
                "listen":{{"address":"127.0.0.1","port":1080}},
                "settings":{{"versions":["5"],"udpRelay":false}}}}],
            "outbound":[{outbounds}],
            "route":{route}{extra}
        }}"#
    )
}

fn config(outbounds: &str, route: &str, extra: &str) -> CoreConfigPlan {
    parse_native_config_json(&config_json(outbounds, route, extra)).unwrap()
}

fn prepare(
    config: &CoreConfigPlan,
    calls: &Arc<AtomicUsize>,
    platform: &PlatformNetwork,
) -> Result<(TcpDispatcher<CountingResolver, FirstAddress>, Vec<usize>), TcpDispatcherBuildError> {
    TcpDispatcher::from_native_plans(
        config.outbounds(),
        config.routing(),
        CountingResolver(Arc::clone(calls)),
        FirstAddress,
        platform,
    )
}

fn host_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let second = Duration::from_secs(1);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(second, poll).unwrap(),
        second,
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(4, 4, poll, second, session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, second).unwrap()
}

fn prepare_core(
    config: CoreConfigPlan,
    calls: &Arc<AtomicUsize>,
    platform: &PlatformNetwork,
) -> Result<crate::PreparedCorePlan, crate::CorePrepareError> {
    CoreInstanceBuilder::new(
        config,
        CountingResolver(Arc::clone(calls)),
        FirstAddress,
        platform.clone(),
        host_policy(),
    )
    .prepare()
}

fn select(
    routes: &TcpDispatcher<CountingResolver, FirstAddress>,
    calls: &Arc<AtomicUsize>,
    request: &PendingSocksConnect,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<(Destination, usize), TcpDispatchError> {
    check_dispatch_lifetime(deadline, cancellation)?;
    let target = destination(request.host().clone(), request.port())?;
    let route_decision = routes.route_target_with_resolver(
        &target,
        &CountingResolver(Arc::clone(calls)),
        cancellation,
        &weneed_routing_core::IngressContext::default(),
    )?;
    Ok((route_decision.target, route_decision.outbound_index))
}

fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn pending(address: Ipv4Addr, port: u16) -> PendingSocksConnect {
    PendingSocksConnect::new(
        SocksConnectHost::Ip(IpAddr::V4(address)),
        port,
        b"prefix".to_vec(),
    )
}

#[test]
fn native_preparation_and_rejected_routes_have_no_side_effects() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let configuration = config(VLESS, r#"{"rules":[{"action":{"type":"reject"}}]}"#, "");
    let prepared = prepare(&configuration, &calls, &platform).unwrap();
    let cancellation = CancellationToken::new();
    assert_eq!(
        select(
            &prepared.0,
            &calls,
            &pending(Ipv4Addr::LOCALHOST, 443),
            Instant::now() + Duration::from_secs(1),
            &cancellation,
        )
        .unwrap_err(),
        TcpDispatchError::RouteRejected
    );
    let invalid = PendingSocksConnect::new(
        SocksConnectHost::Domain(b"target.example".to_vec().into_boxed_slice()),
        443,
        Vec::new(),
    );
    assert!(
        select(
            &prepared.0,
            &calls,
            &invalid,
            Instant::now() + Duration::from_secs(1),
            &cancellation
        )
        .is_err()
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_preparation_and_ordered_as_is_routes_have_no_side_effects() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let configuration = config(
        VLESS,
        r#"{
            "rules":[
                {"when":{"all":[{"dstIp":["192.0.2.0/24"]},{"dstPort":[443]}]},"action":{"type":"reject"}},
                {"when":{"dstIp":["192.0.2.0/24"]},"action":{"type":"route","outbound":"native"}}
            ],
            "final":"native"
        }"#,
        "",
    );
    let prepared = prepare(&configuration, &calls, &platform).unwrap();
    let cancellation = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    let blocked_request = pending(Ipv4Addr::new(192, 0, 2, 7), 443);
    assert_eq!(
        select(
            &prepared.0,
            &calls,
            &blocked_request,
            deadline,
            &cancellation
        )
        .unwrap_err(),
        TcpDispatchError::RouteRejected
    );
    assert_eq!(blocked_request.initial_payload(), b"prefix");
    for (host, port, expected) in [
        (Ipv4Addr::new(192, 0, 2, 7), 80, 0),
        (Ipv4Addr::LOCALHOST, 443, 0),
    ] {
        let request = pending(host, port);
        let (_, selected) = select(&prepared.0, &calls, &request, deadline, &cancellation)
            .expect("select the configured XHTTP route");
        assert_eq!(selected, expected);
        assert_eq!(request.initial_payload(), b"prefix");
    }
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_no_route_default_preserves_first_outbound_in_both_orders() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let prepared = prepare(
        &config(VLESS, r#"{"final":"native"}"#, ""),
        &calls,
        &platform,
    )
    .unwrap();
    assert_eq!(prepared.1, [0]);
    let (_, selected) = select(
        &prepared.0,
        &calls,
        &pending(Ipv4Addr::LOCALHOST, 443),
        Instant::now() + Duration::from_secs(2),
        &CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(selected, 0);
    let reject_only = prepare(
        &config(VLESS, r#"{"rules":[{"action":{"type":"reject"}}]}"#, ""),
        &calls,
        &platform,
    )
    .unwrap();
    assert_eq!(reject_only.1, [0]);
    assert_eq!(
        select(
            &reject_only.0,
            &calls,
            &pending(Ipv4Addr::LOCALHOST, 443),
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .unwrap_err(),
        TcpDispatchError::RouteRejected
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_reuses_tag_and_route_reference_validation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    assert!(
        parse_native_config_json(&config_json(
            &format!("{VLESS},{VLESS}"),
            r#"{"final":"native"}"#,
            "",
        ))
        .is_err()
    );
    assert!(
        parse_native_config_json(&config_json(
            VLESS,
            r#"{"rules":[{"when":{"dstPort":[443]},"action":{"type":"route","outbound":"absent"}}]}"#,
            "",
        ))
        .is_err()
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn xhttp_preparation_accepts_native_addresses_modes_and_route_combinations_without_dialing() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let other = VLESS.replace("\"native\"", "\"alternate\"");
    for (outbound, final_tag, extra) in [
        (VLESS.replace("127.0.0.1", "server.example"), "native", ""),
        (VLESS.replace("127.0.0.1", "::1"), "native", ""),
        (VLESS.replace("\"transport\":", r#""security":{"type":"tls","settings":{"serverName":"example.com","alpn":["http/1.1"]}},"transport":"#), "native", ""),
        (VLESS.replace("\"mode\":\"packet-up\"", "\"mode\":\"stream-up\""), "native", ""),
        (format!("{VLESS},{other}"), "alternate", ""),
        (format!(r#"{VLESS},{{"protocol":"direct","tag":"direct"}}"#), "native", ""),
        (r#"{"protocol":"direct","tag":"direct"}"#.to_owned(), "direct", ""),
        (VLESS.to_owned(), "native", r#","dns":{"resolvers":[{"tag":"r","type":"udp","server":{"address":"127.0.0.1","port":53}}],"final":"r"}"#),
    ] {
        let route = format!(r#"{{"final":"{final_tag}"}}"#);
        let cfg = config(&outbound, &route, extra);
        if extra.is_empty() {
            prepare_core(cfg, &calls, &platform).unwrap();
        } else {
            // An injected host resolver does not own the configured DNS network.
            assert!(matches!(prepare_core(cfg, &calls, &platform),
                Err(crate::CorePrepareError::ConfiguredDnsOwnerRequired)));
            crate::ConfiguredCoreInstanceBuilder::new(
                config(&outbound, &route, extra), FirstAddress, platform.clone(), host_policy(),
            ).prepare().unwrap();
        }
    }
    for invalid in [
        VLESS.replace(
            "\"tag\":\"native\"",
            r#""tag":"native","dial":{"bindAddress4":"::1"}"#,
        ),
        VLESS.replace(
            "\"tag\":\"native\"",
            r#""tag":"native","dial":{"bindAddress6":"127.0.0.1"}"#,
        ),
        VLESS.replace("\"uuid\":", r#""flow":"vision","uuid":"#),
    ] {
        assert!(
            parse_native_config_json(&config_json(&invalid, r#"{"final":"native"}"#, "")).is_err()
        );
    }
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_rejects_missing_platform_coverage_before_effects() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none(),
    );
    assert!(matches!(
        prepare_core(
            config(VLESS, r#"{"final":"native"}"#, ""),
            &calls,
            &platform
        ),
        Err(crate::CorePrepareError::NativeRawSocks(
            crate::CoreNativeRawSocksPrepareError::Endpoint(crate::VlessRawPrepareError::Platform(
                _
            ))
        ))
    ));
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_domain_and_ipv6_routes_preserve_the_unsubmitted_prefix() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let prepared = prepare(
        &config(VLESS, r#"{"final":"native"}"#, ""),
        &calls,
        &platform,
    )
    .unwrap();
    for host in [
        SocksConnectHost::Domain(b"target.example".to_vec().into_boxed_slice()),
        SocksConnectHost::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    ] {
        let request = PendingSocksConnect::new(host, 443, b"prefix".to_vec());
        let (target, index) = select(
            &prepared.0,
            &calls,
            &request,
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(index, 0);
        assert_eq!(target, destination(request.host().clone(), 443).unwrap());
        assert_eq!(request.initial_payload(), b"prefix");
    }
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}
