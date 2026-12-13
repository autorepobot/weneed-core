// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;

use weneed_routing_core::{
    AddressSelector, Destination, DialError, Dialer, DomainName, FirstAddress, FreedomStrategy,
    Host, Network, OutboundError, OutboundHandler, OutboundOutcome, ResolutionReport, ResolveError,
    ResolveQuery, Resolver, dispatch,
};

#[derive(Default)]
struct FakeResolver {
    calls: Mutex<Vec<(String, ResolveQuery)>>,
    results: Mutex<VecDeque<Result<Vec<IpAddr>, ResolveError>>>,
}

impl FakeResolver {
    fn with_results(results: impl IntoIterator<Item = Result<Vec<IpAddr>, ResolveError>>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            results: Mutex::new(results.into_iter().collect()),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    fn queries(&self) -> Vec<ResolveQuery> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|(_, query)| *query)
            .collect()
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

#[derive(Default)]
struct FakeDialer {
    calls: Mutex<Vec<Destination>>,
    failures: Mutex<VecDeque<Result<(), DialError>>>,
}

impl FakeDialer {
    fn with_results(results: impl IntoIterator<Item = Result<(), DialError>>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            failures: Mutex::new(results.into_iter().collect()),
        }
    }

    fn calls(&self) -> Vec<Destination> {
        self.calls.lock().unwrap().clone()
    }
}

impl Dialer for FakeDialer {
    type Connection = usize;

    fn dial(&self, target: &Destination) -> Result<Self::Connection, DialError> {
        let mut calls = self.calls.lock().unwrap();
        calls.push(target.clone());
        let number = calls.len();
        drop(calls);
        self.failures
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Ok(()))?;
        Ok(number)
    }
}

struct LastAddress;

impl AddressSelector for LastAddress {
    fn select(&self, candidates: &[IpAddr]) -> usize {
        candidates.len() - 1
    }
}

struct InvalidSelector;

impl AddressSelector for InvalidSelector {
    fn select(&self, candidates: &[IpAddr]) -> usize {
        candidates.len()
    }
}

fn target() -> Destination {
    Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("Example.COM").unwrap()),
        443,
    )
}

#[test]
fn blackhole_has_no_dns_or_dial_side_effects() {
    let resolver = FakeResolver::with_results([Err(ResolveError::failed("must not run"))]);
    let dialer = FakeDialer::with_results([Err(DialError::new("must not run"))]);

    let outcome = dispatch(
        OutboundHandler::Blackhole,
        &target(),
        &resolver,
        &dialer,
        &FirstAddress,
    )
    .unwrap();
    assert!(matches!(outcome, OutboundOutcome::Blocked { .. }));
    assert_eq!(resolver.call_count(), 0);
    assert_eq!(dialer.calls(), Vec::<Destination>::new());
}

#[test]
fn as_is_passes_original_domain_to_one_dial() {
    let resolver = FakeResolver::default();
    let dialer = FakeDialer::default();

    let outcome = dispatch(
        OutboundHandler::Freedom(FreedomStrategy::AsIs),
        &target(),
        &resolver,
        &dialer,
        &FirstAddress,
    )
    .unwrap();
    let OutboundOutcome::Connected(connection) = outcome else {
        panic!("expected connection");
    };
    assert_eq!(connection.resolution, ResolutionReport::NotUsed);
    assert_eq!(connection.requested, target());
    assert_eq!(connection.dialed, target());
    assert_eq!(resolver.call_count(), 0);
    assert_eq!(dialer.calls(), vec![target()]);
}

#[test]
fn resolved_answers_are_deduplicated_and_selector_is_explicit() {
    let first: IpAddr = "192.0.2.1".parse().unwrap();
    let second: IpAddr = "2001:db8::1".parse().unwrap();
    let resolver = FakeResolver::with_results([Ok(vec![first, first, second])]);
    let dialer = FakeDialer::default();

    let outcome = dispatch(
        OutboundHandler::Freedom(FreedomStrategy::UseIp),
        &target(),
        &resolver,
        &dialer,
        &LastAddress,
    )
    .unwrap();
    let OutboundOutcome::Connected(connection) = outcome else {
        panic!("expected connection");
    };
    assert_eq!(
        connection.resolution,
        ResolutionReport::Resolved {
            addresses: vec![first, second],
            selected: second,
        }
    );
    assert!(matches!(connection.dialed.host(), Host::Ip(address) if *address == second));
    assert_eq!(dialer.calls().len(), 1);
}

#[test]
fn ordered_family_fallback_matches_strategy_shape() {
    let ipv6: IpAddr = "2001:db8::5".parse().unwrap();
    let resolver = FakeResolver::with_results([Err(ResolveError::EmptyResponse), Ok(vec![ipv6])]);
    let dialer = FakeDialer::default();

    let outcome = dispatch(
        OutboundHandler::Freedom(FreedomStrategy::UseIpv4ThenIpv6),
        &target(),
        &resolver,
        &dialer,
        &FirstAddress,
    )
    .unwrap();
    assert!(matches!(outcome, OutboundOutcome::Connected(_)));
    assert_eq!(
        resolver.queries(),
        vec![ResolveQuery::IPV4, ResolveQuery::IPV6]
    );
    assert!(matches!(dialer.calls()[0].host(), Host::Ip(address) if *address == ipv6));
}

#[test]
fn non_forcing_failure_falls_back_to_domain_but_remains_observable() {
    let resolver = FakeResolver::with_results([Err(ResolveError::failed("offline"))]);
    let dialer = FakeDialer::default();

    let outcome = dispatch(
        OutboundHandler::Freedom(FreedomStrategy::UseIpv4),
        &target(),
        &resolver,
        &dialer,
        &FirstAddress,
    )
    .unwrap();
    let OutboundOutcome::Connected(connection) = outcome else {
        panic!("expected domain fallback connection");
    };
    assert!(matches!(
        connection.resolution,
        ResolutionReport::DomainFallback { ref errors }
            if errors == &[ResolveError::failed("offline")]
    ));
    assert_eq!(connection.dialed, target());
    assert_eq!(dialer.calls().len(), 1);
}

#[test]
fn forcing_failure_does_not_dial() {
    let resolver = FakeResolver::with_results([Err(ResolveError::failed("offline"))]);
    let dialer = FakeDialer::default();

    assert!(matches!(
        dispatch(
            OutboundHandler::Freedom(FreedomStrategy::ForceIpv6),
            &target(),
            &resolver,
            &dialer,
            &FirstAddress,
        ),
        Err(OutboundError::ResolutionExhausted(errors)) if errors.len() == 1
    ));
    assert_eq!(dialer.calls(), Vec::<Destination>::new());
}

#[test]
fn invalid_selector_fails_before_dial() {
    let resolver = FakeResolver::with_results([Ok(vec!["192.0.2.1".parse().unwrap()])]);
    let dialer = FakeDialer::default();

    assert!(matches!(
        dispatch(
            OutboundHandler::Freedom(FreedomStrategy::ForceIp),
            &target(),
            &resolver,
            &dialer,
            &InvalidSelector,
        ),
        Err(OutboundError::InvalidSelection { .. })
    ));
    assert_eq!(dialer.calls(), Vec::<Destination>::new());
}

#[test]
fn outbound_dispatch_does_not_retry_dial_failures() {
    let resolver = FakeResolver::default();
    let dialer = FakeDialer::with_results([Err(DialError::new("unreachable")), Ok(())]);

    assert!(matches!(
        dispatch(
            OutboundHandler::Freedom(FreedomStrategy::AsIs),
            &target(),
            &resolver,
            &dialer,
            &FirstAddress,
        ),
        Err(OutboundError::Dial(_))
    ));
    assert_eq!(dialer.calls().len(), 1);
}

#[test]
fn ip_target_never_invokes_dns_even_with_force_strategy() {
    let target = Destination::new(Network::Udp, Host::Ip("198.51.100.9".parse().unwrap()), 53);
    let resolver = FakeResolver::with_results([Err(ResolveError::failed("must not run"))]);
    let dialer = FakeDialer::default();

    let outcome = dispatch(
        OutboundHandler::Freedom(FreedomStrategy::ForceIp),
        &target,
        &resolver,
        &dialer,
        &FirstAddress,
    )
    .unwrap();
    assert!(matches!(outcome, OutboundOutcome::Connected(_)));
    assert_eq!(resolver.call_count(), 0);
    assert_eq!(dialer.calls(), vec![target]);
}

#[test]
fn resolver_family_contract_violation_is_not_silently_filtered() {
    let resolver = FakeResolver::with_results([Ok(vec!["2001:db8::1".parse().unwrap()])]);
    let dialer = FakeDialer::default();

    assert!(matches!(
        dispatch(
            OutboundHandler::Freedom(FreedomStrategy::ForceIpv4),
            &target(),
            &resolver,
            &dialer,
            &FirstAddress,
        ),
        Err(OutboundError::ResolutionExhausted(errors))
            if matches!(errors.as_slice(), [ResolveError::UnexpectedFamily { .. }])
    ));
    assert_eq!(dialer.calls(), Vec::<Destination>::new());
}
