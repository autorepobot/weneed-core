// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use weneed_routing_core::{
    Destination, DialError, Dialer, DomainName, DomainPattern, FirstAddress, FreedomStrategy, Host,
    Network, OutboundHandler, ResolveError, ResolveQuery, Resolver, RouteConditions, RouteRule,
    Router, RoutingStrategy, dispatch,
};

const ORACLE: &str = include_str!("../fixtures/golden-routing-core.txt");

#[derive(Default)]
struct FailingResolver {
    queries: Mutex<Vec<ResolveQuery>>,
}

impl Resolver for FailingResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.queries.lock().unwrap().push(query);
        Err(ResolveError::failed("oracle failure"))
    }
}

#[derive(Default)]
struct CountingDialer(AtomicUsize);

impl Dialer for CountingDialer {
    type Connection = ();

    fn dial(&self, _target: &Destination) -> Result<Self::Connection, DialError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn target(domain: &str) -> Destination {
    Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new(domain).unwrap()),
        443,
    )
}

#[test]
fn domain_match_rows_equal_golden_vectors() {
    for line in ORACLE.lines().filter(|line| line.starts_with("domain|")) {
        let mut fields = line.split('|');
        assert_eq!(fields.next(), Some("domain"));
        let kind = fields.next().unwrap();
        let candidate = fields.next().unwrap();
        let expected = fields.next().unwrap().parse::<bool>().unwrap();
        assert_eq!(fields.next(), None);

        let pattern = match kind {
            "full" => DomainPattern::full("Example.COM").unwrap(),
            "suffix" => DomainPattern::suffix("example.com").unwrap(),
            "substring" => DomainPattern::substring("AMP").unwrap(),
            other => panic!("unknown oracle matcher {other}"),
        };
        let rule = RouteRule::new(
            "matched",
            Some("oracle"),
            RouteConditions::new().with_domains([pattern]),
        )
        .unwrap();
        let router = Router::new(
            RoutingStrategy::AsIs,
            vec![rule],
            FailingResolver::default(),
        );
        assert_eq!(
            router.pick_route(&target(candidate)).unwrap().is_some(),
            expected,
            "{line}"
        );
    }
}

#[test]
fn freedom_strategy_rows_equal_golden_vectors() {
    let strategies = [
        ("AS_IS", FreedomStrategy::AsIs),
        ("USE_IP", FreedomStrategy::UseIp),
        ("USE_IP4", FreedomStrategy::UseIpv4),
        ("USE_IP6", FreedomStrategy::UseIpv6),
        ("USE_IP46", FreedomStrategy::UseIpv4ThenIpv6),
        ("USE_IP64", FreedomStrategy::UseIpv6ThenIpv4),
        ("FORCE_IP", FreedomStrategy::ForceIp),
        ("FORCE_IP4", FreedomStrategy::ForceIpv4),
        ("FORCE_IP6", FreedomStrategy::ForceIpv6),
        ("FORCE_IP46", FreedomStrategy::ForceIpv4ThenIpv6),
        ("FORCE_IP64", FreedomStrategy::ForceIpv6ThenIpv4),
    ];
    let oracle_rows: Vec<_> = ORACLE
        .lines()
        .filter(|line| line.starts_with("strategy|"))
        .collect();
    assert_eq!(oracle_rows.len(), strategies.len());

    for (index, ((name, strategy), expected)) in strategies.into_iter().zip(oracle_rows).enumerate()
    {
        let resolver = FailingResolver::default();
        let dialer = CountingDialer::default();
        let result = dispatch(
            OutboundHandler::Freedom(strategy),
            &target("example.com"),
            &resolver,
            &dialer,
            &FirstAddress,
        );
        let queries = resolver.queries.lock().unwrap().clone();
        let force = result.is_err();
        let has = !queries.is_empty();
        let first = queries.first().copied().unwrap_or(ResolveQuery::BOTH);
        let fallback = queries.len() > 1;
        let second = queries.get(1).copied();
        let actual = format!(
            "strategy|{index}|{name}|has={has}|force={force}|p4={}|p6={}|fallback={fallback}|f4={}|f6={}",
            first.wants_ipv4(),
            first.wants_ipv6(),
            second.is_some_and(ResolveQuery::wants_ipv4),
            second.is_some_and(ResolveQuery::wants_ipv6),
        );
        assert_eq!(actual, expected);
        assert_eq!(dialer.0.load(Ordering::Relaxed), usize::from(!force));
    }
}

#[test]
fn oracle_address_rows_remain_an_explicit_adapter_debt() {
    let rows: Vec<_> = ORACLE
        .lines()
        .filter(|line| line.starts_with("address|"))
        .collect();
    assert_eq!(
        rows,
        [
            "address|1.2.3.4|ipv4|1.2.3.4",
            "address|[2001:db8::1]|ipv6|[2001:db8::1]",
            "address|::ffff:192.0.2.1|ipv4|192.0.2.1",
            "address|Example.COM|domain|Example.COM",
        ]
    );
}
