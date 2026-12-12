// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::thread;

use weneed_routing_core::{
    Destination, DomainName, DomainPattern, Host, IpPrefix, Network, PortRange, ResolveError,
    ResolveQuery, Resolver, RouteConditions, RouteError, RouteResolution, RouteRule, Router,
    RoutingStrategy,
};
use weneed_vless_wire::{
    Address as WireAddress, Command, Destination as WireDestination, HeaderAddons, RequestHeader,
};

type LookupResult = Result<Vec<IpAddr>, ResolveError>;
type SharedResults = Arc<Mutex<VecDeque<LookupResult>>>;

#[derive(Clone, Default)]
struct FakeResolver {
    calls: Arc<Mutex<Vec<(String, ResolveQuery)>>>,
    results: SharedResults,
}

impl FakeResolver {
    fn with_results(results: impl IntoIterator<Item = Result<Vec<IpAddr>, ResolveError>>) -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            results: Arc::new(Mutex::new(results.into_iter().collect())),
        }
    }

    fn calls(&self) -> Vec<(String, ResolveQuery)> {
        self.calls.lock().unwrap().clone()
    }
}

impl Resolver for FakeResolver {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.calls
            .lock()
            .unwrap()
            .push((domain.as_str().to_owned(), query));
        self.results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(ResolveError::EmptyResponse))
    }
}

fn domain_target(value: &str, port: u16) -> Destination {
    Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new(value).unwrap()),
        port,
    )
}

fn ip_target(address: IpAddr, port: u16) -> Destination {
    Destination::new(Network::Tcp, Host::Ip(address), port)
}

fn rule(tag: &str, rule_tag: &str, conditions: RouteConditions) -> RouteRule {
    RouteRule::new(tag, Some(rule_tag), conditions).unwrap()
}

#[test]
fn first_match_wins_and_preserves_original_domain() {
    let target = domain_target("API.Example.COM", 443);
    let rules = vec![
        rule(
            "first",
            "suffix",
            RouteConditions::new()
                .with_networks([Network::Tcp])
                .with_ports([PortRange::single(443)])
                .with_domains([DomainPattern::suffix("example.com").unwrap()]),
        ),
        rule(
            "second",
            "substring",
            RouteConditions::new().with_domains([DomainPattern::substring("api").unwrap()]),
        ),
    ];
    let router = Router::new(RoutingStrategy::AsIs, rules, FakeResolver::default());

    let decision = router.pick_route(&target).unwrap().unwrap();
    assert_eq!(decision.outbound_tag(), "first");
    assert_eq!(decision.rule_tag(), Some("suffix"));
    assert_eq!(decision.target(), &target);
    assert_eq!(decision.resolution(), &RouteResolution::NotUsed);
    assert!(
        matches!(decision.target().host(), Host::Domain(domain) if domain.as_str() == "API.Example.COM")
    );
}

#[test]
fn categories_are_and_values_within_a_category_are_or() {
    let conditions = RouteConditions::new()
        .with_networks([Network::Tcp, Network::Udp])
        .with_ports([PortRange::single(80), PortRange::new(443, 445).unwrap()])
        .with_domains([
            DomainPattern::full("other.example").unwrap(),
            DomainPattern::full("match.example").unwrap(),
        ]);
    let router = Router::new(
        RoutingStrategy::AsIs,
        vec![rule("direct", "and-or", conditions)],
        FakeResolver::default(),
    );

    assert!(
        router
            .pick_route(&domain_target("match.example", 444))
            .unwrap()
            .is_some()
    );
    assert!(
        router
            .pick_route(&domain_target("match.example", 446))
            .unwrap()
            .is_none()
    );
    assert!(
        router
            .pick_route(&domain_target("miss.example", 444))
            .unwrap()
            .is_none()
    );
}

#[test]
fn ip_on_demand_resolves_at_most_once_across_ordered_rules() {
    let answer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let resolver = FakeResolver::with_results([Ok(vec![answer, answer])]);
    let observer = resolver.clone();
    let rules = vec![
        rule(
            "miss",
            "first-ip",
            RouteConditions::new()
                .with_ips([IpPrefix::new("198.51.100.0".parse().unwrap(), 24).unwrap()]),
        ),
        rule(
            "hit",
            "second-ip",
            RouteConditions::new()
                .with_ips([IpPrefix::new("203.0.113.0".parse().unwrap(), 24).unwrap()]),
        ),
    ];
    let router = Router::new(RoutingStrategy::IpOnDemand, rules, resolver);

    let decision = router
        .pick_route(&domain_target("route.example", 443))
        .unwrap()
        .unwrap();
    assert_eq!(decision.outbound_tag(), "hit");
    assert_eq!(
        decision.resolution(),
        &RouteResolution::Resolved(vec![answer])
    );
    assert_eq!(observer.calls().len(), 1);
}

#[test]
fn ip_if_non_match_skips_dns_when_first_pass_matches_domain() {
    let resolver = FakeResolver::with_results([Ok(vec!["203.0.113.9".parse().unwrap()])]);
    let observer = resolver.clone();
    let router = Router::new(
        RoutingStrategy::IpIfNonMatch,
        vec![rule(
            "proxy",
            "domain",
            RouteConditions::new().with_domains([DomainPattern::suffix("example.com").unwrap()]),
        )],
        resolver,
    );

    let decision = router
        .pick_route(&domain_target("www.example.com", 443))
        .unwrap()
        .unwrap();
    assert_eq!(decision.resolution(), &RouteResolution::NotUsed);
    assert_eq!(observer.calls(), Vec::<(String, ResolveQuery)>::new());
}

#[test]
fn without_resolution_uses_logical_domain_and_preserves_rule_order() {
    for strategy in [RoutingStrategy::IpOnDemand, RoutingStrategy::IpIfNonMatch] {
        let resolver = FakeResolver::with_results([Ok(vec!["203.0.113.9".parse().unwrap()])]);
        let observer = resolver.clone();
        let target = domain_target("Resolver.Example", 53);
        let router = Router::new(
            strategy,
            vec![
                rule(
                    "must-not-resolve",
                    "ip",
                    RouteConditions::new()
                        .with_networks([Network::Tcp])
                        .with_ports([PortRange::single(53)])
                        .with_ips([IpPrefix::new("203.0.113.0".parse().unwrap(), 24).unwrap()]),
                ),
                rule(
                    "first-domain",
                    "logical-domain",
                    RouteConditions::new()
                        .with_networks([Network::Tcp])
                        .with_ports([PortRange::single(53)])
                        .with_domains([DomainPattern::full("resolver.example").unwrap()]),
                ),
                rule(
                    "later-domain",
                    "later-logical-domain",
                    RouteConditions::new()
                        .with_domains([DomainPattern::full("resolver.example").unwrap()]),
                ),
            ],
            resolver,
        );

        let decision = router.pick_route_without_resolution(&target).unwrap();
        assert_eq!(decision.outbound_tag(), "first-domain");
        assert_eq!(decision.rule_tag(), Some("logical-domain"));
        assert_eq!(decision.target(), &target);
        assert_eq!(decision.resolution(), &RouteResolution::NotUsed);
        assert!(observer.calls().is_empty(), "strategy: {strategy:?}");
    }
}

#[test]
fn without_resolution_does_not_match_domain_through_ip_rules() {
    for strategy in [RoutingStrategy::IpOnDemand, RoutingStrategy::IpIfNonMatch] {
        let resolver = FakeResolver::with_results([Ok(vec!["203.0.113.9".parse().unwrap()])]);
        let observer = resolver.clone();
        let router = Router::new(
            strategy,
            vec![rule(
                "must-not-resolve",
                "ip",
                RouteConditions::new().with_ips([IpPrefix::new(
                    "203.0.113.0".parse().unwrap(),
                    24,
                )
                .unwrap()]),
            )],
            resolver,
        );

        assert!(
            router
                .pick_route_without_resolution(&domain_target("resolver.example", 53))
                .is_none(),
            "strategy: {strategy:?}"
        );
        assert!(observer.calls().is_empty(), "strategy: {strategy:?}");
    }
}

#[test]
fn without_resolution_still_matches_literal_ip_targets() {
    let resolver = FakeResolver::with_results([Err(ResolveError::failed("must not run"))]);
    let observer = resolver.clone();
    let target = ip_target("203.0.113.9".parse().unwrap(), 53);
    let router = Router::new(
        RoutingStrategy::IpOnDemand,
        vec![rule(
            "literal-ip",
            "ip",
            RouteConditions::new()
                .with_ips([IpPrefix::new("203.0.113.0".parse().unwrap(), 24).unwrap()]),
        )],
        resolver,
    );

    let decision = router.pick_route_without_resolution(&target).unwrap();
    assert_eq!(decision.outbound_tag(), "literal-ip");
    assert_eq!(decision.target(), &target);
    assert_eq!(decision.resolution(), &RouteResolution::NotUsed);
    assert_eq!(observer.calls(), Vec::<(String, ResolveQuery)>::new());
}

#[test]
fn ip_if_non_match_restarts_from_first_rule_with_cached_dns() {
    let answer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 17));
    let resolver = FakeResolver::with_results([Ok(vec![answer])]);
    let rules = vec![
        rule(
            "resolved",
            "ip",
            RouteConditions::new()
                .with_ips([IpPrefix::new("192.0.2.0".parse().unwrap(), 24).unwrap()]),
        ),
        rule(
            "never",
            "domain-miss",
            RouteConditions::new().with_domains([DomainPattern::full("other.example").unwrap()]),
        ),
    ];
    let router = Router::new(RoutingStrategy::IpIfNonMatch, rules, resolver);

    let decision = router
        .pick_route(&domain_target("target.example", 443))
        .unwrap()
        .unwrap();
    assert_eq!(decision.outbound_tag(), "resolved");
    assert_eq!(
        decision.resolution(),
        &RouteResolution::Resolved(vec![answer])
    );
}

#[test]
fn domain_and_ip_in_one_rule_must_both_match() {
    let answer: IpAddr = "192.0.2.44".parse().unwrap();
    let resolver = FakeResolver::with_results([Ok(vec![answer])]);
    let router = Router::new(
        RoutingStrategy::IpOnDemand,
        vec![rule(
            "both",
            "domain-and-ip",
            RouteConditions::new()
                .with_domains([DomainPattern::suffix("example.com").unwrap()])
                .with_ips([IpPrefix::new("192.0.2.0".parse().unwrap(), 24).unwrap()]),
        )],
        resolver,
    );

    assert!(
        router
            .pick_route(&domain_target("api.example.com", 443))
            .unwrap()
            .is_some()
    );

    let resolver = FakeResolver::with_results([Ok(vec![answer])]);
    let router = Router::new(
        RoutingStrategy::IpOnDemand,
        vec![rule(
            "both",
            "domain-and-ip",
            RouteConditions::new()
                .with_domains([DomainPattern::suffix("other.example").unwrap()])
                .with_ips([IpPrefix::new("192.0.2.0".parse().unwrap(), 24).unwrap()]),
        )],
        resolver,
    );
    assert!(
        router
            .pick_route(&domain_target("api.example.com", 443))
            .unwrap()
            .is_none()
    );
}

#[test]
fn as_is_never_resolves_an_ip_condition() {
    let resolver = FakeResolver::with_results([Ok(vec!["203.0.113.1".parse().unwrap()])]);
    let observer = resolver.clone();
    let router = Router::new(
        RoutingStrategy::AsIs,
        vec![rule(
            "ip",
            "no-dns",
            RouteConditions::new()
                .with_ips([IpPrefix::new("203.0.113.0".parse().unwrap(), 24).unwrap()]),
        )],
        resolver,
    );

    assert!(
        router
            .pick_route(&domain_target("example.com", 443))
            .unwrap()
            .is_none()
    );
    assert_eq!(observer.calls(), Vec::<(String, ResolveQuery)>::new());
}

#[test]
fn dns_failure_is_observable_but_does_not_hide_later_independent_match() {
    let resolver = FakeResolver::with_results([Err(ResolveError::failed("offline"))]);
    let rules = vec![
        rule(
            "ip",
            "requires-dns",
            RouteConditions::new()
                .with_ips([IpPrefix::new("203.0.113.0".parse().unwrap(), 24).unwrap()]),
        ),
        rule(
            "domain",
            "independent",
            RouteConditions::new().with_domains([DomainPattern::full("example.com").unwrap()]),
        ),
    ];
    let router = Router::new(RoutingStrategy::IpOnDemand, rules, resolver);

    let decision = router
        .pick_route(&domain_target("example.com", 443))
        .unwrap()
        .unwrap();
    assert_eq!(decision.outbound_tag(), "domain");
    assert_eq!(
        decision.resolution(),
        &RouteResolution::Failed(ResolveError::failed("offline"))
    );
}

#[test]
fn unresolved_required_dns_returns_error_instead_of_direct_fallback() {
    let resolver = FakeResolver::with_results([Err(ResolveError::failed("offline"))]);
    let router = Router::new(
        RoutingStrategy::IpOnDemand,
        vec![rule(
            "ip",
            "requires-dns",
            RouteConditions::new()
                .with_ips([IpPrefix::new("203.0.113.0".parse().unwrap(), 24).unwrap()]),
        )],
        resolver,
    );

    assert!(matches!(
        router.pick_route(&domain_target("example.com", 443)),
        Err(RouteError::ResolutionFailed(ResolveError::Failed(_)))
    ));
}

#[test]
fn direct_ip_matching_never_needs_dns() {
    let resolver = FakeResolver::with_results([Err(ResolveError::failed("must not run"))]);
    let observer = resolver.clone();
    let router = Router::new(
        RoutingStrategy::IpOnDemand,
        vec![rule(
            "direct",
            "ip",
            RouteConditions::new()
                .with_ips([IpPrefix::new("10.0.0.0".parse().unwrap(), 8).unwrap()]),
        )],
        resolver,
    );

    let decision = router
        .pick_route(&ip_target("10.2.3.4".parse().unwrap(), 80))
        .unwrap()
        .unwrap();
    assert_eq!(decision.resolution(), &RouteResolution::NotUsed);
    assert_eq!(observer.calls(), Vec::<(String, ResolveQuery)>::new());
}

#[test]
fn cidr_boundaries_and_families_are_exact() {
    let v4 = IpPrefix::new("192.0.2.129".parse().unwrap(), 24).unwrap();
    assert!(v4.contains("192.0.2.0".parse().unwrap()));
    assert!(v4.contains("192.0.2.255".parse().unwrap()));
    assert!(!v4.contains("192.0.3.0".parse().unwrap()));
    assert!(!v4.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

    let v6 = IpPrefix::new("2001:db8:abcd::1".parse().unwrap(), 48).unwrap();
    assert!(v6.contains("2001:db8:abcd:ffff::1".parse().unwrap()));
    assert!(!v6.contains("2001:db8:abce::1".parse().unwrap()));

    let all_v4 = IpPrefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0).unwrap();
    assert!(all_v4.contains(IpAddr::V4(Ipv4Addr::BROADCAST)));
}

#[test]
fn invalid_rule_inputs_fail_before_runtime() {
    assert!(matches!(
        PortRange::new(100, 99),
        Err(RouteError::InvalidPortRange { .. })
    ));
    assert!(matches!(
        IpPrefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33),
        Err(RouteError::InvalidIpPrefix { .. })
    ));
    assert!(matches!(
        RouteRule::new("direct", None::<Box<str>>, RouteConditions::new()),
        Err(RouteError::EmptyConditions)
    ));
}

#[test]
fn vless_destination_conversion_rejects_control_commands() {
    let request = RequestHeader {
        user_id: [1; 16],
        command: Command::Tcp,
        destination: Some(WireDestination {
            port: 443,
            address: WireAddress::Domain("Example.COM".to_owned()),
        }),
        addons: HeaderAddons::default(),
    };
    let converted = Destination::try_from(&request).unwrap();
    assert!(matches!(converted.host(), Host::Domain(domain) if domain.as_str() == "Example.COM"));

    let mut control = request;
    control.command = Command::Mux;
    control.destination = None;
    assert!(Destination::try_from(&control).is_err());
}

#[test]
fn concurrent_route_calls_keep_per_request_dns_caches_isolated() {
    const WORKERS: usize = 16;
    let answer: IpAddr = "203.0.113.11".parse().unwrap();
    let resolver = FakeResolver::with_results((0..WORKERS).map(|_| Ok(vec![answer])));
    let observer = resolver.clone();
    let router = Arc::new(Router::new(
        RoutingStrategy::IpOnDemand,
        vec![rule(
            "proxy",
            "shared-router",
            RouteConditions::new()
                .with_ips([IpPrefix::new("203.0.113.0".parse().unwrap(), 24).unwrap()]),
        )],
        resolver,
    ));

    let workers: Vec<_> = (0..WORKERS)
        .map(|_| {
            let router = Arc::clone(&router);
            thread::spawn(move || {
                router
                    .pick_route(&domain_target("concurrent.example", 443))
                    .unwrap()
                    .unwrap()
                    .outbound_tag()
                    .to_owned()
            })
        })
        .collect();
    for worker in workers {
        assert_eq!(worker.join().unwrap(), "proxy");
    }
    assert_eq!(observer.calls().len(), WORKERS);
}
