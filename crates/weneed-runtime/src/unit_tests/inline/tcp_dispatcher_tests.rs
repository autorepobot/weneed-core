// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_socks_wire::SocksReplyCode;

use crate::{
    AllowAllSocketPolicy, PendingSocksConnect, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose, PlatformNetworkReport, SocksConnectHost,
};

use super::*;

fn plan_json(outbounds: &str, route: &str) -> String {
    format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "protocol":"socks","tag":"local",
                "listen":{{"address":"127.0.0.1","port":1080}},
                "settings":{{"versions":["5"],"udpRelay":false}}
            }}],
            "outbound":{outbounds},
            "route":{route}
        }}"#
    )
}

fn plan(outbounds: &str, route: &str) -> CoreConfigPlan {
    parse_native_config_json(&plan_json(outbounds, route)).unwrap()
}

fn pending_ip(address: IpAddr, port: u16, payload: &[u8]) -> PendingSocksConnect {
    PendingSocksConnect::new(SocksConnectHost::Ip(address), port, payload.to_vec())
}

fn pending_domain(domain: &[u8], port: u16) -> PendingSocksConnect {
    PendingSocksConnect::new(
        SocksConnectHost::Domain(domain.to_vec().into_boxed_slice()),
        port,
        Vec::new(),
    )
}

struct NeverResolver;

impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("resolver must not run")
    }
}

struct TestResolver {
    result: Result<Vec<IpAddr>, ResolveError>,
    calls: Arc<AtomicUsize>,
}

impl Resolver for TestResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.result.clone()
    }
}

fn platform(coverage: PlatformNetworkCoverage) -> PlatformNetwork {
    PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage)
}

fn dispatch_deadline() -> Instant {
    Instant::now() + Duration::from_secs(2)
}

#[test]
fn blackhole_has_no_dns_or_platform_side_effect() {
    let plan = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"rules":[{"action":{"type":"reject"}}]}"#,
    );
    let platform =
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
    let dispatcher = TcpDispatcher::from_plans(
        plan.outbounds(),
        plan.routing(),
        NeverResolver,
        FirstAddress,
        platform.clone(),
        Duration::from_millis(10),
    )
    .unwrap();
    let outcome = dispatcher
        .dispatch(
            pending_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 9, b"discarded"),
            dispatch_deadline(),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(matches!(outcome, TcpDispatchOutcome::Blocked));
    assert_eq!(outcome.socks_reply(), SocksReplyCode::ConnectionNotAllowed);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
    assert_eq!(dispatcher.report().blocked(), 1);
    assert_eq!(dispatcher.report().established(), 0);
}

#[test]
fn freedom_ip_connects_once_through_platform_and_retains_prefix() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let plan = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let platform =
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
    let dispatcher = TcpDispatcher::from_plans(
        plan.outbounds(),
        plan.routing(),
        NeverResolver,
        FirstAddress,
        platform.clone(),
        Duration::from_millis(10),
    )
    .unwrap();
    let TcpDispatchOutcome::Established(session) = dispatcher
        .dispatch(
            pending_ip(target.ip(), target.port(), b"first payload"),
            dispatch_deadline(),
            &CancellationToken::new(),
        )
        .unwrap()
    else {
        panic!("Freedom must establish");
    };
    let (accepted, _) = listener.accept().unwrap();
    drop(accepted);
    assert_eq!(session.initial_payload(), b"first payload");
    assert_eq!(platform.report().connects_completed(), 1);
    assert_eq!(dispatcher.report().established(), 1);
    assert_eq!(session.socks_reply(), SocksReplyCode::Succeeded);
}

#[test]
fn ordered_route_and_domain_freedom_share_the_injected_resolver() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let plan = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{
            "rules":[
                {
                    "when":{"domain":["allowed.test"]},
                    "action":{"type":"route","outbound":"direct"}
                },
                {
                    "action":{"type":"reject"}
                }
            ]
        }"#,
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = TestResolver {
        result: Ok(vec![target.ip()]),
        calls: Arc::clone(&calls),
    };
    let platform =
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
    let dispatcher = TcpDispatcher::from_plans(
        plan.outbounds(),
        plan.routing(),
        resolver,
        FirstAddress,
        platform,
        Duration::from_millis(10),
    )
    .unwrap();

    assert!(matches!(
        dispatcher
            .dispatch(
                pending_domain(b"blocked.test", target.port()),
                dispatch_deadline(),
                &CancellationToken::new(),
            )
            .unwrap(),
        TcpDispatchOutcome::Blocked
    ));
    assert_eq!(calls.load(Ordering::Acquire), 0);

    assert!(matches!(
        dispatcher
            .dispatch(
                pending_domain(b"allowed.test", target.port()),
                dispatch_deadline(),
                &CancellationToken::new(),
            )
            .unwrap(),
        TcpDispatchOutcome::Established(_)
    ));
    let (accepted, _) = listener.accept().unwrap();
    drop(accepted);
    assert_eq!(calls.load(Ordering::Acquire), 1);
}

#[test]
fn preparation_closes_tags_references_capabilities_and_platform_coverage() {
    let invalid_cases = [
        plan_json(r#"[{"protocol":"direct"}]"#, r#"{"final":"direct"}"#),
        plan_json(
            r#"[
                {"protocol":"direct","tag":"same"},
                {"protocol":"direct","tag":"same"}
            ]"#,
            r#"{"final":"same"}"#,
        ),
        plan_json(
            r#"[{"protocol":"direct","tag":"direct"}]"#,
            r#"{"rules":[{"when":{"dstPort":[80]},"action":{"type":"route","outbound":"missing"}}]}"#,
        ),
    ];
    for raw in invalid_cases {
        assert!(parse_native_config_json(&raw).is_err());
    }

    let freedom = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let platform = platform(PlatformNetworkCoverage::none());
    assert!(matches!(
        TcpDispatcher::from_plans(
            freedom.outbounds(),
            freedom.routing(),
            NeverResolver,
            FirstAddress,
            platform.clone(),
            Duration::from_millis(10),
        ),
        Err(TcpDispatcherBuildError::PlatformCoverage(
            crate::PlatformNetworkError::UnsupportedPurpose {
                purpose: PlatformNetworkPurpose::FreedomTcp
            }
        ))
    ));
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn dispatch_failures_map_to_stable_socks_replies_without_lower_text() {
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = TestResolver {
        result: Err(ResolveError::failed("private resolver text")),
        calls,
    };
    let plan = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let dispatcher = TcpDispatcher::from_plans(
        plan.outbounds(),
        plan.routing(),
        resolver,
        FirstAddress,
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp)),
        Duration::from_millis(10),
    )
    .unwrap();
    let error = dispatcher
        .dispatch(
            pending_domain(b"unavailable.test", 443),
            dispatch_deadline(),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.socks_reply(), SocksReplyCode::NetworkUnreachable);
    assert!(!format!("{error:?}").contains("private resolver text"));
    assert!(!format!("{error}").contains("unavailable.test"));

    assert_eq!(
        TcpDispatchError::DnsNoAddress.socks_reply(),
        SocksReplyCode::HostUnreachable
    );
    assert_eq!(
        TcpDispatchError::DeadlineExceeded.socks_reply(),
        SocksReplyCode::TtlExpired
    );
    assert_eq!(
        TcpDispatchError::InvalidDestination.socks_reply(),
        SocksReplyCode::HostUnreachable
    );
    assert_eq!(
        TcpDispatchError::Platform(PlatformNetworkError::Connect {
            kind: crate::PlatformIoErrorKind::PermissionDenied,
        })
        .socks_reply(),
        SocksReplyCode::ConnectionNotAllowed
    );
}
#[test]
fn freedom_into_parts_transfers_lease_to_the_relay_abort_owner() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let plan = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let platform =
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
    let authority = platform.network_authority().clone();
    let dispatcher = TcpDispatcher::from_plans(
        plan.outbounds(),
        plan.routing(),
        NeverResolver,
        FirstAddress,
        platform,
        Duration::from_millis(10),
    )
    .unwrap();
    let TcpDispatchOutcome::Established(session) = dispatcher
        .dispatch(
            pending_ip(target.ip(), target.port(), &[]),
            dispatch_deadline(),
            &CancellationToken::new(),
        )
        .unwrap()
    else {
        panic!("Freedom must establish");
    };
    let (accepted, _) = listener.accept().unwrap();
    assert_eq!(authority.snapshot().active_leases, 1);
    let relay_parts = session.into_parts();
    assert_eq!(authority.snapshot().active_leases, 1);
    drop(relay_parts);
    drop(accepted);
    assert_eq!(authority.snapshot().active_leases, 0);
}

struct FixedFamilyResolver {
    addr: IpAddr,
}

impl Resolver for FixedFamilyResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Ok(vec![self.addr])
    }
}

#[test]
fn single_stack_ip_strategy_rejects_mismatched_dns_family_pool() {
    for (ip_strategy, dns_addr) in [
        ("ipv4Only", "2001:db8::1".parse::<IpAddr>().unwrap()),
        ("ipv6Only", "198.51.100.1".parse::<IpAddr>().unwrap()),
    ] {
        let plan = weneed_config_adapter::parse_native_config_json(&format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "local",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": 1080}},
                    "settings": {{"udpRelay": false}}
                }}],
                "outbound": [{{
                    "tag": "direct",
                    "protocol": "direct",
                    "dial": {{"ipStrategy": "{ip_strategy}"}}
                }}],
                "route": {{"final": "direct"}}
            }}"#
        ))
        .unwrap();
        let platform =
            platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
        let dispatcher = TcpDispatcher::from_plans(
            plan.outbounds(),
            plan.routing(),
            FixedFamilyResolver { addr: dns_addr },
            FirstAddress,
            platform.clone(),
            Duration::from_millis(10),
        )
        .unwrap();
        let err = dispatcher
            .dispatch(
                pending_domain(b"example.test", 443),
                dispatch_deadline(),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert_eq!(err, TcpDispatchError::DnsNoAddress);
        assert_eq!(platform.report().sockets_created(), 0);
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn native_bind_wait_timeout_honors_global_inbound_and_user_profiles() {

    let plan = weneed_config_adapter::parse_native_config_json(
        r#"{
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "bindWaitTimeoutSecs": 17,
                    "profiles": {
                        "fast_bind": {"bindWaitTimeoutSecs": 5},
                        "vip_bind": {"bindWaitTimeoutSecs": 3}
                    }
                }
            },
            "inbound": [
                {
                    "tag": "in_default",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 10801},
                    "settings": {"udpRelay": false}
                },
                {
                    "tag": "in_fast",
                    "protocol": "socks",
                    "policy": "fast_bind",
                    "listen": {"address": "127.0.0.1", "port": 10802},
                    "settings": {"udpRelay": false}
                }
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#,
    )
    .unwrap();
    let net_platform = platform(PlatformNetworkCoverage::all());
    let poll = Duration::from_millis(10);
    let deadline = Duration::from_secs(2);
    let handshake = crate::SocksHandshakePolicy::new(deadline, poll).unwrap();
    let session = crate::SocksSessionPolicy::new(handshake, deadline, poll).unwrap();
    let listener = crate::SocksListenerPolicy::new(4, 4, poll, deadline, session).unwrap();
    let policy = crate::CoreHostPolicy::new(2, listener, poll, poll, deadline).unwrap();
    let dispatcher = crate::tcp_outbound::raw::prepare(
        &plan, NeverResolver, FirstAddress, net_platform, policy, None, None,
    ).unwrap().dispatcher;

    assert_eq!(
        dispatcher.bind_wait_timeout(Some("in_default"), None),
        Duration::from_secs(17),
        "default inbound must inherit global bindWaitTimeoutSecs"
    );
    assert_eq!(
        dispatcher.bind_wait_timeout(Some("in_fast"), None),
        Duration::from_secs(5),
        "inbound profile must override global bindWaitTimeoutSecs"
    );
    assert_eq!(
        dispatcher.bind_wait_timeout(Some("in_fast"), Some("vip_bind")),
        Duration::from_secs(3),
        "user profile must override inbound bindWaitTimeoutSecs"
    );
}
