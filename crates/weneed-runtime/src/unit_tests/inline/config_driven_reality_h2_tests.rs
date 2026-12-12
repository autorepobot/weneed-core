// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::{TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

const VLESS_UUID: &str = "b820ce30-20e4-423e-8647-372a872d614f";
const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[derive(Clone, Default)]
struct CancellationFlags {
    resolver: Arc<AtomicBool>,
    dialer: Arc<AtomicBool>,
}

struct TestResolver {
    cancelled: Arc<AtomicBool>,
    cancellation_bound: Duration,
}

impl Resolver for TestResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("test resolver was not configured"))
    }
}

impl ConfigDrivenResolver for TestResolver {
    fn cancellation_bound(&self) -> Duration {
        self.cancellation_bound
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

struct TestDialer {
    cancelled: Arc<AtomicBool>,
    cancellation_bound: Duration,
}

impl Dialer for TestDialer {
    type Connection = TcpStream;

    fn dial(&self, _target: &Destination) -> Result<TcpStream, DialError> {
        Err(DialError::new("test dialer was not configured"))
    }
}

impl ConfigDrivenTcpDialer for TestDialer {
    fn cancellation_bound(&self) -> Duration {
        self.cancellation_bound
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

fn dependencies(
    target_port: u16,
    flags: &CancellationFlags,
) -> ConfigDrivenNetworkDependencies<TestResolver, TestDialer, FirstAddress> {
    dependencies_with_bounds(
        target_port,
        flags,
        Duration::from_millis(10),
        Duration::from_millis(10),
    )
}

fn dependencies_with_bounds(
    target_port: u16,
    flags: &CancellationFlags,
    resolver_bound: Duration,
    dialer_bound: Duration,
) -> ConfigDrivenNetworkDependencies<TestResolver, TestDialer, FirstAddress> {
    ConfigDrivenNetworkDependencies::new(
        SocketAddr::from(([127, 0, 0, 1], target_port)),
        TestResolver {
            cancelled: Arc::clone(&flags.resolver),
            cancellation_bound: resolver_bound,
        },
        TestDialer {
            cancelled: Arc::clone(&flags.dialer),
            cancellation_bound: dialer_bound,
        },
        FirstAddress,
    )
}

fn policy() -> ConfigDrivenRealityH2Policy {
    ConfigDrivenRealityH2Policy::new(
        RealityServerExecutionLimits::new(4, 2, Duration::from_millis(10)).unwrap(),
        RealityXhttpH2EndpointPolicy::new(
            8,
            4,
            Duration::from_millis(10),
            Duration::from_secs(1),
        )
        .unwrap(),
    )
}

fn unused_port() -> u16 {
    crate::test_ports::free_v4_tcp_port()
}

fn base_json(listener_port: u16, target_port: u16) -> String {
    format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"public-h2",
                "listen":{{"address":"127.0.0.1","port":{listener_port}}},
                "protocol":"vless",
                "settings":{{
                    "users":[{{
                        "uuid":"{VLESS_UUID}",
                        "name":"reality-h2@example.test"
                    }}]
                }},
                "transport":{{
                    "type":"xhttp",
                    "settings":{{
                        "httpVersions":["h2"],
                        "host":"www.microsoft.com",
                        "path":"/xhttp/",
                        "mode":"packet-up",
                        "streamUpKeepAliveSecs":20,
                        "limits":{{
                            "maxEachPostBytes":4096,
                            "maxBufferedPosts":8
                        }}
                    }}
                }},
                "security":{{
                    "type":"reality",
                    "settings":{{
                        "dest":"127.0.0.1:{target_port}",
                        "serverNames":["www.microsoft.com"],
                        "privateKey":"{ZERO_KEY}",
                        "shortIds":["1020304050607080"]
                    }}
                }}
            }}],
            "outbound":[{{"protocol":"direct","tag":"direct"}}],
            "route":{{
                "rules":[{{
                    "when":{{"network":["tcp"]}},
                    "action":{{"type":"route","outbound":"direct"}}
                }}],
                "final":"direct"
            }}
        }}"#
    )
}

fn plan(listener_port: u16, target_port: u16) -> CoreConfigPlan {
    parse_native_config_json(&base_json(listener_port, target_port)).unwrap()
}

fn assert_cancelled(flags: &CancellationFlags) {
    assert!(flags.resolver.load(Ordering::Acquire));
    assert!(flags.dialer.load(Ordering::Acquire));
}

fn assert_capability_rejected_before_factory(source: &str) {
    let plan = parse_native_config_json(source).unwrap();
    let called = Arc::new(AtomicBool::new(false));
    let factory_called = Arc::clone(&called);
    let result = ConfigDrivenRealityH2Runtime::spawn(
        plan,
        move |_target: &RealityTargetPlan| -> ConfigDrivenNetworkBuildResult<_, _, _> {
            factory_called.store(true, Ordering::Release);
            Ok(dependencies(1, &CancellationFlags::default()))
        },
        policy(),
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::Capability(_))
    ));
    assert!(!called.load(Ordering::Acquire));
}

#[test]
fn capability_preflight_accepts_the_exact_reality_h2_topology() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let plan = plan(listener_port, target_port);
    let executable = ExecutablePlan::validate(&plan).unwrap();
    assert_eq!(executable.listen_ip, IpAddr::from([127, 0, 0, 1]));
    assert_eq!(executable.port, listener_port);
    assert_eq!(executable.inbound.tag(), "public-h2");
}

#[test]
fn reality_h2_server_owner_rejects_socks_inbound_before_dependency_construction() {
    let source = format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"local-socks","listen":{{"address":"127.0.0.1","port":{}}},
                "protocol":"socks",
                "settings":{{"versions":["5"],"udpRelay":false}}
            }}],
            "outbound":[{{"protocol":"direct","tag":"direct"}}],
            "route":{{"final":"direct"}}
        }}"#,
        unused_port()
    );
    let plan = parse_native_config_json(&source).unwrap();
    assert!(matches!(
        ExecutablePlan::validate(&plan),
        Err(ConfigDrivenRealityH2CapabilityError::UnsupportedInboundProtocol)
    ));
    assert_capability_rejected_before_factory(&source);
}

#[test]
fn effective_unsupported_plans_fail_before_dependency_construction() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let base = base_json(listener_port, target_port);

    let wildcard = base.replace(
        &format!(r#""listen":{{"address":"127.0.0.1","port":{listener_port}}}"#),
        &format!(r#""listen":{{"address":"0.0.0.0","port":{listener_port}}}"#),
    );
    assert!(parse_native_config_json(&wildcard).is_ok());

    let udp = base.replace(r#""network":["tcp"]"#, r#""network":["udp"]"#);
    let _ = parse_native_config_json(&udp).unwrap();

    let unknown_tag = base.replace(r#""outbound":"direct""#, r#""outbound":"missing""#);
    assert!(parse_native_config_json(&unknown_tag).is_err());

    let long_tag = base.replace(
        "\"tag\":\"public-h2\"",
        &format!("\"tag\":\"{}\"", "t".repeat(257)),
    );
    assert_capability_rejected_before_factory(&long_tag);

    let invalid_xhttp = base.replace(
        "\"mode\":\"packet-up\",",
        "\"mode\":\"packet-up\",\"padding\":{\"obfsMode\":true,\"in\":\"header\",\"header\":\"bad header\"},",
    );
    assert!(parse_native_config_json(&invalid_xhttp).is_err());

    let tcp_transport = base.replace(
        r#""type":"xhttp","#,
        r#""type":"ws","#,
    );
    assert!(parse_native_config_json(&tcp_transport).is_err());
}

fn with_dns(mut source: String, dns: &str) -> String {
    assert_eq!(source.pop(), Some('}'));
    source.push_str(",\"dns\":");
    source.push_str(dns);
    source.push('}');
    source
}

#[test]
fn default_dns_still_invokes_the_legacy_factory() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let plan = parse_native_config_json(&base_json(listener_port, target_port)).unwrap();
    let called = Arc::new(AtomicBool::new(false));
    let factory_called = Arc::clone(&called);
    let result = ConfigDrivenRealityH2Runtime::spawn(
        plan,
        move |_target: &RealityTargetPlan| -> ConfigDrivenNetworkBuildResult<
            TestResolver,
            TestDialer,
            FirstAddress,
        > {
            factory_called.store(true, Ordering::Release);
            Err(ConfigDrivenNetworkBuildFailure::Unavailable)
        },
        policy(),
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::NetworkDependencies(
            ConfigDrivenNetworkBuildFailure::Unavailable
        ))
    ));
    assert!(called.load(Ordering::Acquire));
}

#[test]
fn effective_dns_rejects_a_legacy_factory_without_calling_it() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let plan = parse_native_config_json(&with_dns(
        base_json(listener_port, target_port),
        r#"{"resolvers":[{"tag":"r","type":"udp","server":{"address":"127.0.0.1","port":53}}],"final":"r"}"#,
    ))
    .unwrap();
    let called = Arc::new(AtomicBool::new(false));
    let factory_called = Arc::clone(&called);
    let result = ConfigDrivenRealityH2Runtime::spawn(
        plan,
        move |_target: &RealityTargetPlan| -> ConfigDrivenNetworkBuildResult<
            TestResolver,
            TestDialer,
            FirstAddress,
        > {
            factory_called.store(true, Ordering::Release);
            Err(ConfigDrivenNetworkBuildFailure::Unavailable)
        },
        policy(),
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::NetworkDependencies(
            ConfigDrivenNetworkBuildFailure::ConfiguredDnsUnsupported
        ))
    ));
    assert!(!called.load(Ordering::Acquire));
}

#[test]
fn configured_dns_compiler_error_precedes_factory_side_effects() {
    for dns in [
        r#"{"resolvers":[{"tag":"r","type":"https","settings":{"url":"https://dns.example/dns-query"}}],"final":"r"}"#,
        r#"{"resolvers":[{"tag":"r","type":"tcp","server":{"address":"resolver.test","port":53}}],"final":"r"}"#,
    ] {
        let listener_port = unused_port();
        let target_port = unused_port();
        assert!(
            parse_native_config_json(&with_dns(base_json(listener_port, target_port), dns))
                .is_err(),
            "{dns}"
        );
    }
}

struct ContextProbe {
    observed: Arc<AtomicBool>,
}

impl ConfigDrivenNetworkFactory for ContextProbe {
    type Resolver = TestResolver;
    type Dialer = TestDialer;
    type Selector = FirstAddress;

    fn build(
        self,
        _target: &RealityTargetPlan,
    ) -> ConfigDrivenNetworkBuildResult<Self::Resolver, Self::Dialer, Self::Selector> {
        panic!("configured build must not bypass the prepared context")
    }

    fn build_configured(
        self,
        context: ConfigDrivenNetworkBuildContext<'_>,
    ) -> ConfigDrivenNetworkBuildResult<Self::Resolver, Self::Dialer, Self::Selector> {
        assert!(context.has_effective_dns());
        assert_eq!(
            context.prepared_dns().query_timeout(),
            Duration::from_secs(2)
        );
        self.observed.store(true, Ordering::Release);
        Err(ConfigDrivenNetworkBuildFailure::Unavailable)
    }
}

#[test]
fn configured_factory_receives_the_exact_compiled_dns_plan() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let plan = parse_native_config_json(&with_dns(
        base_json(listener_port, target_port),
        r#"{"timeoutSecs":2,"resolvers":[{"tag":"r","type":"tcp","server":{"address":"127.0.0.1","port":53}}],"final":"r"}"#,
    ))
    .unwrap();
    let observed = Arc::new(AtomicBool::new(false));
    let result = ConfigDrivenRealityH2Runtime::spawn(
        plan,
        ContextProbe {
            observed: Arc::clone(&observed),
        },
        policy(),
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::NetworkDependencies(
            ConfigDrivenNetworkBuildFailure::Unavailable
        ))
    ));
    assert!(observed.load(Ordering::Acquire));
}

#[test]
fn configured_factory_receives_compiled_remote_tcp_dispatcher() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let plan = parse_native_config_json(&with_dns(
        base_json(listener_port, target_port),
        r#"{"timeoutSecs":2,"resolvers":[{"tag":"r","type":"tcp","server":{"address":"127.0.0.1","port":5353}}],"final":"r"}"#,
    ))
    .unwrap();
    let observed = Arc::new(AtomicBool::new(false));
    let result = ConfigDrivenRealityH2Runtime::spawn(
        plan,
        ContextProbe {
            observed: Arc::clone(&observed),
        },
        policy(),
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::NetworkDependencies(
            ConfigDrivenNetworkBuildFailure::Unavailable
        ))
    ));
    assert!(observed.load(Ordering::Acquire));
}

#[test]
fn configured_factory_receives_compiled_remote_tcp_domain_dispatcher() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let plan = parse_native_config_json(&with_dns(
        base_json(listener_port, target_port),
        r#"{
            "timeoutSecs":2,
            "resolvers":[
                {"tag":"hosts","type":"hosts","settings":{"entries":{"resolver.test":"127.0.0.1"}}},
                {"tag":"r","type":"tcp","server":{"address":"resolver.test","port":5353},"dial":{"domainResolver":"hosts"}}
            ],
            "final":"r"
        }"#,
    ))
    .unwrap();
    let observed = Arc::new(AtomicBool::new(false));
    let result = ConfigDrivenRealityH2Runtime::spawn(
        plan,
        ContextProbe {
            observed: Arc::clone(&observed),
        },
        policy(),
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::NetworkDependencies(
            ConfigDrivenNetworkBuildFailure::Unavailable
        ))
    ));
    assert!(observed.load(Ordering::Acquire));
}

#[test]
fn configured_target_failure_keeps_primary_category_and_rollback_flag() {
    let cases = [
        (
            ConfiguredRealityTargetError::InvalidTarget,
            ConfigDrivenTargetResolutionFailure::UnsupportedRealityTarget,
        ),
        (
            ConfiguredRealityTargetError::Cancelled,
            ConfigDrivenTargetResolutionFailure::Cancelled,
        ),
        (
            ConfiguredRealityTargetError::DeadlineExceeded,
            ConfigDrivenTargetResolutionFailure::DeadlineExceeded,
        ),
        (
            ConfiguredRealityTargetError::NoUpstream,
            ConfigDrivenTargetResolutionFailure::Unavailable,
        ),
        (
            ConfiguredRealityTargetError::Resolution,
            ConfigDrivenTargetResolutionFailure::Unavailable,
        ),
        (
            ConfiguredRealityTargetError::EmptyResponse,
            ConfigDrivenTargetResolutionFailure::Unavailable,
        ),
    ];
    for (source, expected) in cases {
        for rollback_failed in [false, true] {
            let network = configured_target_resolution_failure(source, rollback_failed);
            assert!(matches!(
                network,
                ConfigDrivenNetworkBuildFailure::ConfiguredDnsTargetResolution {
                    primary,
                    network_owner_rollback_failed
                } if primary == expected
                    && network_owner_rollback_failed == rollback_failed
            ));
            assert_eq!(network.network_owner_rollback_failed(), rollback_failed);
            let outer = ConfigDrivenRealityH2BuildError::NetworkDependencies(network);
            assert_eq!(outer.network_owner_rollback_failed(), rollback_failed);
        }
    }
}

#[test]
fn effective_dns_opens_route_and_inner_freedom_strategies_but_not_outer_strategy() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let base = with_dns(
        base_json(listener_port, target_port),
        r#"{"resolvers":[{"tag":"r","type":"udp","server":{"address":"127.0.0.1","port":53}}],"final":"r"}"#,
    );

    for strategy in ["preferIpv4", "preferIpv6", "ipv4Only", "ipv6Only"] {
        let freedom = base.replace(
            r#""protocol":"direct","tag":"direct""#,
            &format!(
                r#""protocol":"direct","tag":"direct","dial":{{"ipStrategy":"{strategy}"}}"#
            ),
        );
        assert!(
            ExecutablePlan::validate(&parse_native_config_json(&freedom).unwrap()).is_ok(),
            "direct dial strategy {strategy}"
        );
    }

    let outer = base.replace(
        r#""protocol":"direct","tag":"direct""#,
        r#""protocol":"direct","tag":"direct","targetStrategy":"UseIP""#,
    );
    assert!(parse_native_config_json(&outer).is_err());
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
}

#[test]
fn builtin_configured_factory_owns_and_reports_the_idle_network_runtime() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let plan = parse_native_config_json(&with_dns(
        base_json(listener_port, target_port),
        r#"{"resolvers":[{"tag":"r","type":"udp","server":{"address":"127.0.0.1","port":53}}],"final":"r"}"#,
    ))
    .unwrap();

    let runtime =
        ConfigDrivenRealityH2Runtime::spawn(plan, ConfigDrivenDnsNetworkFactory, policy())
            .unwrap();
    let report = runtime.shutdown().unwrap();
    assert!(report.server().is_some());
    assert!(report.endpoint().is_some());
    let network = report.configured_network().unwrap();
    assert_eq!(network.commands_admitted(), 0);
    assert_eq!(network.commands_rejected(), 0);
    assert_eq!(network.lookups_succeeded(), 0);
    assert_eq!(network.dials_succeeded(), 0);
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
}

#[test]
fn builtin_factory_owns_idle_remote_tcp_dispatcher_without_dialing() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let remote_port = unused_port();
    let plan = parse_native_config_json(&with_dns(
        base_json(listener_port, target_port),
        &format!(
            r#"{{"timeoutSecs":2,"resolvers":[{{"tag":"r","type":"tcp","server":{{"address":"127.0.0.1","port":{remote_port}}}}}],"final":"r"}}"#
        ),
    ))
    .unwrap();

    let runtime =
        ConfigDrivenRealityH2Runtime::spawn(plan, ConfigDrivenDnsNetworkFactory, policy())
            .unwrap();
    let report = runtime.shutdown().unwrap();
    let network = report.configured_network().unwrap();
    assert_eq!(network.commands_admitted(), 0);
    assert_eq!(network.remote_tcp_dispatches(), 0);
    assert_eq!(network.configured_tcp_connects(), 0);
    assert_eq!(network.configured_tcp_failures(), 0);
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
    TcpListener::bind(("127.0.0.1", remote_port)).unwrap();
}

#[test]
fn builtin_factory_owns_idle_remote_tcp_domain_dispatcher_without_dialing() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let remote_port = unused_port();
    let plan = parse_native_config_json(&with_dns(
        base_json(listener_port, target_port),
        &format!(
            r#"{{
                "timeoutSecs":2,
                "resolvers":[
                    {{"tag":"hosts","type":"hosts","settings":{{"entries":{{"resolver.test":"127.0.0.1"}}}}}},
                    {{"tag":"r","type":"tcp","server":{{"address":"resolver.test","port":{remote_port}}},"dial":{{"domainResolver":"hosts"}}}}
                ],
                "final":"r"
            }}"#
        ),
    ))
    .unwrap();

    let runtime =
        ConfigDrivenRealityH2Runtime::spawn(plan, ConfigDrivenDnsNetworkFactory, policy())
            .unwrap();
    let report = runtime.shutdown().unwrap();
    let network = report.configured_network().unwrap();
    assert_eq!(network.commands_admitted(), 0);
    assert_eq!(network.remote_tcp_dispatches(), 0);
    assert_eq!(network.configured_tcp_connects(), 0);
    assert_eq!(network.configured_tcp_failures(), 0);
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
    TcpListener::bind(("127.0.0.1", remote_port)).unwrap();
}

#[test]
fn builtin_factory_resolves_domain_reality_target_from_exact_hosts_plan() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let source = base_json(listener_port, target_port).replace(
        &format!("\"dest\":\"127.0.0.1:{target_port}\""),
        &format!("\"dest\":\"reality-target.test:{target_port}\""),
    );
    let plan = parse_native_config_json(&with_dns(
        source,
        r#"{"resolvers":[{"tag":"hosts","type":"hosts","settings":{"entries":{"reality-target.test":"127.0.0.1"}}}],"final":"hosts"}"#,
    ))
    .unwrap();

    let runtime =
        ConfigDrivenRealityH2Runtime::spawn(plan, ConfigDrivenDnsNetworkFactory, policy())
            .unwrap();
    let report = runtime.shutdown().unwrap();
    let network = report.configured_network().unwrap();
    assert_eq!(network.commands_admitted(), 1);
    assert_eq!(network.lookups_succeeded(), 1);
    assert_eq!(network.dials_succeeded(), 0);
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
}

#[test]
fn builtin_factory_target_lookup_failure_is_primary_and_owner_joins() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let source = base_json(listener_port, target_port).replace(
        &format!("\"dest\":\"127.0.0.1:{target_port}\""),
        &format!("\"dest\":\"reality-target.test:{target_port}\""),
    );
    let plan = parse_native_config_json(&with_dns(
        source,
        r#"{
            "ipStrategy":"ipv6Only",
            "resolvers":[{"tag":"hosts","type":"hosts","settings":{"entries":{"reality-target.test":"127.0.0.1"}}}],
            "final":"hosts"
        }"#,
    ))
    .unwrap();

    let error =
        ConfigDrivenRealityH2Runtime::spawn(plan, ConfigDrivenDnsNetworkFactory, policy())
            .unwrap_err();
    assert!(!error.network_owner_rollback_failed());
    assert!(matches!(
        error,
        ConfigDrivenRealityH2BuildError::NetworkDependencies(
            ConfigDrivenNetworkBuildFailure::ConfiguredDnsTargetResolution {
                primary: ConfigDrivenTargetResolutionFailure::Unavailable,
                network_owner_rollback_failed: false,
            }
        )
    ));
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
}

#[test]
fn dependency_failure_occurs_before_listener_or_endpoint_startup() {
    let listener_port = unused_port();
    let result = ConfigDrivenRealityH2Runtime::spawn(
        plan(listener_port, unused_port()),
        |_target: &RealityTargetPlan| -> ConfigDrivenNetworkBuildResult<
            TestResolver,
            TestDialer,
            FirstAddress,
        > { Err(ConfigDrivenNetworkBuildFailure::Unavailable) },
        policy(),
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::NetworkDependencies(_))
    ));
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
}

#[test]
fn invalid_dependency_cancellation_bound_fails_closed_and_cancels_both() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let flags = CancellationFlags::default();
    let factory_flags = flags.clone();
    let result = ConfigDrivenRealityH2Runtime::spawn(
        plan(listener_port, target_port),
        move |_target: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(dependencies_with_bounds(
                target_port,
                &factory_flags,
                Duration::ZERO,
                Duration::from_secs(2),
            ))
        },
        policy(),
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::NetworkContract {
            source: ConfigDrivenNetworkContractError::ZeroResolverCancellationBound,
            network_owner_rollback_failed: false,
        })
    ));
    assert_cancelled(&flags);
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
}

#[test]
fn excessive_dialer_cancellation_bound_fails_closed_and_cancels_both() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let flags = CancellationFlags::default();
    let factory_flags = flags.clone();
    let result = ConfigDrivenRealityH2Runtime::spawn(
        plan(listener_port, target_port),
        move |_target: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(dependencies_with_bounds(
                target_port,
                &factory_flags,
                Duration::from_millis(10),
                Duration::from_secs(2),
            ))
        },
        policy(),
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::NetworkContract {
            source: ConfigDrivenNetworkContractError::DialerCancellationBoundExceedsShutdown { .. },
            network_owner_rollback_failed: false,
        })
    ));
    assert_cancelled(&flags);
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
}

struct FailingEndpointStarter;

impl EndpointStarter<TestResolver, TestDialer, FirstAddress> for FailingEndpointStarter {
    fn start(
        &self,
        _plan: &XhttpPlan,
        _service: Arc<
            VlessTcpService<
                SharedConfigResolver<TestResolver>,
                SharedConfigDialer<TestDialer>,
                FirstAddress,
            >,
        >,
        _cancellation: CancellationToken,
        _policy: RealityXhttpH2EndpointPolicy,
    ) -> Result<RealityXhttpH2Endpoint, RealityXhttpH2EndpointBuildError> {
        Err(RealityXhttpH2EndpointBuildError::OwnerThread(
            io::Error::other("injected endpoint thread failure"),
        ))
    }
}

#[test]
fn endpoint_thread_failure_cancels_dependencies_without_binding() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let flags = CancellationFlags::default();
    let factory_flags = flags.clone();
    let result = ConfigDrivenRealityH2Runtime::spawn_with(
        plan(listener_port, target_port),
        move |_target: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(dependencies(target_port, &factory_flags))
        },
        policy(),
        &FailingEndpointStarter,
        &SystemSupervisorSpawner,
    );
    let rendered = format!("{result:?} {}", result.as_ref().unwrap_err());
    assert!(!rendered.contains("injected endpoint thread failure"));
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::Endpoint {
            source: ConfigDrivenEndpointBuildFailure::OwnerThread,
            network_owner_rollback_failed: false,
        })
    ));
    assert_cancelled(&flags);
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
}

#[test]
fn supervisor_cleanup_runs_during_unwind_without_exposing_panic_payload() {
    struct ObservedShutdown(Arc<AtomicBool>);
    struct OpaquePanicPayload;

    impl NetworkShutdown for ObservedShutdown {
        fn cancel(&self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let network_cancelled = Arc::new(AtomicBool::new(false));
    let endpoint = CancellationToken::new();
    let unwind_endpoint = endpoint.clone();
    let unwind_network: Arc<dyn NetworkShutdown> =
        Arc::new(ObservedShutdown(Arc::clone(&network_cancelled)));
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _cleanup = SupervisorCleanup {
            network: unwind_network,
            endpoint: unwind_endpoint,
        };
        std::panic::panic_any(OpaquePanicPayload);
    }));

    assert!(panic.is_err());
    assert!(network_cancelled.load(Ordering::Acquire));
    assert!(endpoint.is_cancelled());
}

#[derive(Clone, Copy)]
enum FinishBehavior {
    Error,
    Panic,
}

struct LifecycleShutdown {
    events: Arc<Mutex<Vec<&'static str>>>,
    finish_behavior: FinishBehavior,
}

impl NetworkShutdown for LifecycleShutdown {
    fn cancel(&self) {
        lock_recover(&self.events).push("cancel");
    }

    fn finish(&self) -> Result<Option<ConfiguredNetworkReport>, ConfiguredNetworkOwnerFailure> {
        lock_recover(&self.events).push("finish");
        match self.finish_behavior {
            FinishBehavior::Error => Err(ConfiguredNetworkOwnerFailure::OwnerPanicked),
            FinishBehavior::Panic => panic!("injected non-secret finish panic"),
        }
    }
}

#[test]
fn control_cancellation_is_non_joining() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let network: Arc<dyn NetworkShutdown> = Arc::new(LifecycleShutdown {
        events: Arc::clone(&events),
        finish_behavior: FinishBehavior::Error,
    });
    let physical = CancellationToken::new();
    let control = ConfigDrivenRealityH2Control {
        physical: physical.clone(),
        network: Arc::downgrade(&network),
    };

    control.cancel();
    assert!(physical.is_cancelled());
    assert_eq!(&*lock_recover(&events), &["cancel"]);
}

#[test]
fn startup_network_rollback_cancels_then_finishes_once() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let network = LifecycleShutdown {
        events: Arc::clone(&events),
        finish_behavior: FinishBehavior::Error,
    };

    assert!(rollback_network(&network));
    assert_eq!(&*lock_recover(&events), &["cancel", "finish"]);
}

#[test]
fn finish_panic_is_captured_as_a_typed_owner_failure_flag() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let network = LifecycleShutdown {
        events: Arc::clone(&events),
        finish_behavior: FinishBehavior::Panic,
    };

    let (report, failed) = finish_network(&network);
    assert!(report.is_none());
    assert!(failed);
    assert_eq!(&*lock_recover(&events), &["finish"]);
}

struct OrderedShutdown {
    physical: CancellationToken,
    endpoint: CancellationToken,
    events: Arc<Mutex<Vec<&'static str>>>,
}

impl NetworkShutdown for OrderedShutdown {
    fn cancel(&self) {
        assert!(self.physical.is_cancelled());
        lock_recover(&self.events).push("network_cancel_after_physical");
    }

    fn finish(&self) -> Result<Option<ConfiguredNetworkReport>, ConfiguredNetworkOwnerFailure> {
        assert!(self.endpoint.is_cancelled());
        lock_recover(&self.events).push("network_finish_after_endpoint");
        Err(ConfiguredNetworkOwnerFailure::OwnerPanicked)
    }
}

struct NoopShutdown;

impl NetworkShutdown for NoopShutdown {
    fn cancel(&self) {}
}

struct ObservedConfiguredNetwork {
    resolver: Arc<ConfiguredDnsResolver>,
    dialer: Arc<ConfiguredTcpDialer>,
    owner: ConfiguredNetworkOwner,
    resolver_count_at_finish: Arc<AtomicUsize>,
    dialer_count_at_finish: Arc<AtomicUsize>,
}

impl NetworkShutdown for ObservedConfiguredNetwork {
    fn cancel(&self) {
        ConfigDrivenResolver::cancel(self.resolver.as_ref());
        ConfigDrivenTcpDialer::cancel(self.dialer.as_ref());
        self.owner.cancel();
    }

    fn finish(&self) -> Result<Option<ConfiguredNetworkReport>, ConfiguredNetworkOwnerFailure> {
        self.resolver_count_at_finish
            .store(Arc::strong_count(&self.resolver), Ordering::Release);
        self.dialer_count_at_finish
            .store(Arc::strong_count(&self.dialer), Ordering::Release);
        self.owner.finish().map(Some)
    }
}

struct SilentDnsFixture {
    address: SocketAddr,
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl SilentDnsFixture {
    fn spawn() -> Self {
        let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        dns.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let address = dns.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let fixture_stop = Arc::clone(&stop);
        let fixture_requests = Arc::clone(&requests);
        let join = thread::spawn(move || {
            let mut query = [0_u8; 512];
            while !fixture_stop.load(Ordering::Acquire) {
                if dns.recv_from(&mut query).is_ok() {
                    fixture_requests.fetch_add(1, Ordering::AcqRel);
                }
            }
        });
        Self {
            address,
            requests,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for SilentDnsFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            join.join().unwrap();
        }
    }
}

#[test]
fn shutdown_orders_network_join_after_physical_and_logical_cancellation() {
    let physical = CancellationToken::new();
    let endpoint_cancellation = CancellationToken::new();
    let events = Arc::new(Mutex::new(Vec::new()));
    let network: Arc<dyn NetworkShutdown> = Arc::new(OrderedShutdown {
        physical: physical.clone(),
        endpoint: endpoint_cancellation.clone(),
        events: Arc::clone(&events),
    });
    let mut runtime = ConfigDrivenRealityH2Runtime {
        inbound_tag: "test".into(),
        local_addr: SocketAddr::from(([127, 0, 0, 1], 1)),
        public_key: [0; 32],
        mldsa65_verify_key: None,
        physical,
        endpoint_cancellation,
        network,
        h2: Arc::new(Mutex::new(ConfigDrivenH2RunReport::default())),
        supervisor: None,
        endpoint: None,
    };

    let error = runtime.stop_and_join().unwrap_err();
    assert!(error.network_owner_failed());
    assert!(!error.endpoint_owner_panicked());
    assert!(error.report().configured_network().is_none());
    assert_eq!(
        &*lock_recover(&events),
        &[
            "network_cancel_after_physical",
            "network_cancel_after_physical",
            "network_finish_after_endpoint"
        ]
    );

    // Keep Drop's idempotent safety pass from adding noise to this strict
    // ordering assertion.
    runtime.network = Arc::new(NoopShutdown);
}

#[test]
fn shutdown_joins_real_endpoint_before_real_configured_network_owner() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let plan = parse_native_config_json(&with_dns(
        base_json(listener_port, target_port),
        r#"{"resolvers":[{"tag":"hosts","type":"hosts","settings":{"entries":{"owner-lifecycle.test":"127.0.0.1"}}}],"final":"hosts"}"#,
    ))
    .unwrap();
    let executable = ExecutablePlan::validate(&plan).unwrap();
    let parts = spawn_configured_network(&executable.prepared_dns).unwrap();
    let resolver = Arc::new(parts.resolver);
    let dialer = Arc::new(parts.dialer);
    let service = Arc::new(
        VlessTcpService::from_plans(
            executable.inbound,
            plan.outbounds(),
            plan.routing(),
            SharedConfigResolver(Arc::clone(&resolver)),
            SharedConfigDialer(Arc::clone(&dialer)),
            FirstAddress,
        )
        .unwrap(),
    );
    let endpoint_cancellation = CancellationToken::new();
    let endpoint = SystemEndpointStarter
        .start(
            executable.xhttp,
            service,
            endpoint_cancellation.clone(),
            policy().endpoint(),
        )
        .unwrap();
    let resolver_count_at_finish = Arc::new(AtomicUsize::new(0));
    let dialer_count_at_finish = Arc::new(AtomicUsize::new(0));
    let network: Arc<dyn NetworkShutdown> = Arc::new(ObservedConfiguredNetwork {
        resolver: Arc::clone(&resolver),
        dialer: Arc::clone(&dialer),
        owner: parts.owner,
        resolver_count_at_finish: Arc::clone(&resolver_count_at_finish),
        dialer_count_at_finish: Arc::clone(&dialer_count_at_finish),
    });
    drop(resolver);
    drop(dialer);

    let mut runtime = ConfigDrivenRealityH2Runtime {
        inbound_tag: "test".into(),
        local_addr: SocketAddr::from(([127, 0, 0, 1], 1)),
        public_key: [0; 32],
        mldsa65_verify_key: None,
        physical: CancellationToken::new(),
        endpoint_cancellation,
        network,
        h2: Arc::new(Mutex::new(ConfigDrivenH2RunReport::default())),
        supervisor: None,
        endpoint: Some(endpoint),
    };

    let report = runtime.stop_and_join().unwrap();
    assert!(report.endpoint().is_some());
    assert!(report.configured_network().is_some());
    assert_eq!(resolver_count_at_finish.load(Ordering::Acquire), 1);
    assert_eq!(dialer_count_at_finish.load(Ordering::Acquire), 1);

    runtime.network = Arc::new(NoopShutdown);
}

#[test]
fn shutdown_cancels_active_dns_before_joining_endpoint_and_network_owner() {
    let fixture = SilentDnsFixture::spawn();
    let dns_address = fixture.address;

    let listener_port = unused_port();
    let target_port = unused_port();
    let plan = parse_native_config_json(&with_dns(
        base_json(listener_port, target_port),
        &format!(
            r#"{{"ipStrategy":"ipv4Only","timeoutSecs":2,"resolvers":[{{"tag":"r","type":"udp","server":{{"address":"{}","port":{}}}}}],"final":"r"}}"#,
            dns_address.ip(),
            dns_address.port()
        ),
    ))
    .unwrap();
    let executable = ExecutablePlan::validate(&plan).unwrap();
    let parts = spawn_configured_network(&executable.prepared_dns).unwrap();
    let resolver = Arc::new(parts.resolver);
    let dialer = Arc::new(parts.dialer);
    let service = Arc::new(
        VlessTcpService::from_plans(
            executable.inbound,
            plan.outbounds(),
            plan.routing(),
            SharedConfigResolver(Arc::clone(&resolver)),
            SharedConfigDialer(Arc::clone(&dialer)),
            FirstAddress,
        )
        .unwrap(),
    );
    let endpoint_cancellation = CancellationToken::new();
    let endpoint = SystemEndpointStarter
        .start(
            executable.xhttp,
            service,
            endpoint_cancellation.clone(),
            policy().endpoint(),
        )
        .unwrap();
    let resolver_count_at_finish = Arc::new(AtomicUsize::new(0));
    let dialer_count_at_finish = Arc::new(AtomicUsize::new(0));
    let network: Arc<dyn NetworkShutdown> = Arc::new(ObservedConfiguredNetwork {
        resolver: Arc::clone(&resolver),
        dialer: Arc::clone(&dialer),
        owner: parts.owner,
        resolver_count_at_finish: Arc::clone(&resolver_count_at_finish),
        dialer_count_at_finish: Arc::clone(&dialer_count_at_finish),
    });

    let active_resolver = resolver.as_ref().clone();
    let lookup = thread::spawn(move || {
        active_resolver.lookup(
            &DomainName::new("shutdown-active.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    let wait_deadline = Instant::now() + Duration::from_secs(1);
    while fixture.requests.load(Ordering::Acquire) == 0 && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    drop(resolver);
    drop(dialer);

    let mut runtime = ConfigDrivenRealityH2Runtime {
        inbound_tag: "test".into(),
        local_addr: SocketAddr::from(([127, 0, 0, 1], 1)),
        public_key: [0; 32],
        mldsa65_verify_key: None,
        physical: CancellationToken::new(),
        endpoint_cancellation,
        network,
        h2: Arc::new(Mutex::new(ConfigDrivenH2RunReport::default())),
        supervisor: None,
        endpoint: Some(endpoint),
    };

    let shutdown_started = Instant::now();
    let report = runtime.stop_and_join().unwrap();
    assert!(shutdown_started.elapsed() < Duration::from_secs(1));
    assert!(lookup.join().unwrap().is_err());
    let configured = report.configured_network().unwrap();
    assert_eq!(configured.cache_inserts(), 0);
    assert!(configured.cancelled() >= 1);
    assert_eq!(resolver_count_at_finish.load(Ordering::Acquire), 1);
    assert_eq!(dialer_count_at_finish.load(Ordering::Acquire), 1);

    runtime.network = Arc::new(NoopShutdown);
    drop(fixture);
    UdpSocket::bind(dns_address).unwrap();
}

#[test]
fn mismatched_factory_target_cancels_dependencies_before_endpoint_startup() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let flags = CancellationFlags::default();
    let factory_flags = flags.clone();
    let result = ConfigDrivenRealityH2Runtime::spawn(
        plan(listener_port, target_port),
        move |_target: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(dependencies(
                target_port.wrapping_add(1),
                &factory_flags,
            ))
        },
        policy(),
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::Server {
            endpoint_rollback_failed: false,
            ..
        })
    ));
    assert_cancelled(&flags);
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
}

#[test]
fn listener_bind_conflict_rolls_back_endpoint_and_dependencies() {
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let listener_port = occupied.local_addr().unwrap().port();
    let target_port = unused_port();
    let flags = CancellationFlags::default();
    let factory_flags = flags.clone();
    let started = Instant::now();
    let result = ConfigDrivenRealityH2Runtime::spawn(
        plan(listener_port, target_port),
        move |_target: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(dependencies(target_port, &factory_flags))
        },
        policy(),
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::Server {
            endpoint_rollback_failed: false,
            ..
        })
    ));
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_cancelled(&flags);
    drop(occupied);
}

struct FailingSupervisorSpawner;

impl SupervisorSpawner for FailingSupervisorSpawner {
    fn spawn(&self, _task: SupervisorTask) -> io::Result<JoinHandle<SupervisorResult>> {
        Err(io::Error::other("injected supervisor thread failure"))
    }
}

#[test]
fn supervisor_spawn_failure_releases_listener_endpoint_and_dependencies() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let flags = CancellationFlags::default();
    let factory_flags = flags.clone();
    let result = ConfigDrivenRealityH2Runtime::spawn_with(
        plan(listener_port, target_port),
        move |_target: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(dependencies(target_port, &factory_flags))
        },
        policy(),
        &SystemEndpointStarter,
        &FailingSupervisorSpawner,
    );
    assert!(matches!(
        result,
        Err(ConfigDrivenRealityH2BuildError::SupervisorThread {
            endpoint_rollback_failed: false,
            ..
        })
    ));
    assert_cancelled(&flags);
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
}

#[test]
fn successful_idle_runtime_stops_physical_then_persistent_endpoint() {
    let listener_port = unused_port();
    let target_port = unused_port();
    let flags = CancellationFlags::default();
    let factory_flags = flags.clone();
    let runtime = ConfigDrivenRealityH2Runtime::spawn(
        plan(listener_port, target_port),
        move |_target: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(dependencies(target_port, &factory_flags))
        },
        policy(),
    )
    .unwrap();
    assert_eq!(runtime.local_addr().port(), listener_port);
    assert_eq!(runtime.inbound_tag(), "public-h2");
    assert_ne!(runtime.public_key(), [0; 32]);
    let control = runtime.control();
    assert!(!control.is_cancelled());
    control.cancel();
    assert!(control.is_cancelled());
    assert_cancelled(&flags);

    let started = Instant::now();
    let report = runtime.shutdown().unwrap();
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(report.inbound_tag(), "public-h2");
    assert_eq!(report.local_addr().port(), listener_port);
    assert_eq!(report.server().unwrap().accepted_connections(), 0);
    assert_eq!(report.h2().parents_completed(), 0);
    assert_eq!(report.h2().parents_failed(), 0);
    assert_eq!(report.h2().parents_cancelled(), 0);
    assert!(!report.endpoint().unwrap().shutdown_timed_out());
    assert_cancelled(&flags);
    TcpListener::bind(("127.0.0.1", listener_port)).unwrap();
}

#[test]
fn retained_control_does_not_extend_network_resource_ownership() {
    struct DropResolver(Arc<AtomicUsize>);

    impl Resolver for DropResolver {
        fn lookup(
            &self,
            _domain: &DomainName,
            _query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            Err(ResolveError::failed("drop probe resolver"))
        }
    }

    impl ConfigDrivenResolver for DropResolver {
        fn cancellation_bound(&self) -> Duration {
            Duration::from_millis(10)
        }

        fn cancel(&self) {}
    }

    impl Drop for DropResolver {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    struct DropDialer(Arc<AtomicUsize>);

    impl Dialer for DropDialer {
        type Connection = TcpStream;

        fn dial(&self, _target: &Destination) -> Result<TcpStream, DialError> {
            Err(DialError::new("drop probe dialer"))
        }
    }

    impl ConfigDrivenTcpDialer for DropDialer {
        fn cancellation_bound(&self) -> Duration {
            Duration::from_millis(10)
        }

        fn cancel(&self) {}
    }

    impl Drop for DropDialer {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    let listener_port = unused_port();
    let target_port = unused_port();
    let resolver_drops = Arc::new(AtomicUsize::new(0));
    let dialer_drops = Arc::new(AtomicUsize::new(0));
    let factory_resolver_drops = Arc::clone(&resolver_drops);
    let factory_dialer_drops = Arc::clone(&dialer_drops);
    let runtime = ConfigDrivenRealityH2Runtime::spawn(
        plan(listener_port, target_port),
        move |_target: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(ConfigDrivenNetworkDependencies::new(
                SocketAddr::from(([127, 0, 0, 1], target_port)),
                DropResolver(factory_resolver_drops),
                DropDialer(factory_dialer_drops),
                FirstAddress,
            ))
        },
        policy(),
    )
    .unwrap();
    let control = runtime.control();

    runtime.shutdown().unwrap();
    assert_eq!(resolver_drops.load(Ordering::Acquire), 1);
    assert_eq!(dialer_drops.load(Ordering::Acquire), 1);
    control.cancel();
    assert!(control.is_cancelled());
}

#[test]
fn h2_aggregate_is_saturating_and_cancellation_is_not_a_failure() {
    let mut report = ConfigDrivenH2RunReport {
        parents_completed: usize::MAX,
        ..ConfigDrivenH2RunReport::default()
    };
    report.complete(&XhttpH2ConnectionReport::default());
    assert_eq!(report.parents_completed(), usize::MAX);
    assert_eq!(report.reports_merged(), 1);

    report.fail(&RealityXhttpH2ConnectionError::NestedTokioRuntime, true);
    assert_eq!(report.parents_cancelled(), 1);
    assert_eq!(report.parents_failed(), 0);
    assert!(report.first_parent_failure().is_none());

    report.fail(&RealityXhttpH2ConnectionError::NestedTokioRuntime, false);
    assert_eq!(report.parents_failed(), 1);
    assert_eq!(
        report.first_parent_failure(),
        Some(ConfigDrivenH2ParentFailure::NestedRuntime)
    );
}

#[test]
fn h2_cancellation_classification_comes_from_the_typed_error() {
    assert!(
        RealityXhttpH2ConnectionError::H2(XhttpH2ConnectionError::CancelledDuringHandshake)
            .is_cancellation()
    );
    assert!(
        !RealityXhttpH2ConnectionError::H2(XhttpH2ConnectionError::HandshakeTimedOut)
            .is_cancellation()
    );
    assert!(!RealityXhttpH2ConnectionError::NestedTokioRuntime.is_cancellation());
}
