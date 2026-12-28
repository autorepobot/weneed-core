// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn non_zero(value: usize) -> std::num::NonZeroUsize {
    std::num::NonZeroUsize::new(value).expect("test max_entries must be non-zero")
}

fn ipv4_plan(max_entries: usize) -> NativeFakeIpPlan {
    NativeFakeIpPlan {
        tag: "fake-v4-test".into(),
        ipv4_range: Some(
            IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).expect("valid ipv4 prefix"),
        ),
        ipv6_range: None,
        max_entries: non_zero(max_entries),
        ttl_secs: 60,
    }
}

fn ipv6_plan(max_entries: usize) -> NativeFakeIpPlan {
    NativeFakeIpPlan {
        tag: "fake-v6-test".into(),
        ipv4_range: None,
        ipv6_range: Some(
            IpPrefix::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0)),
                64,
            )
            .expect("valid ipv6 prefix"),
        ),
        max_entries: non_zero(max_entries),
        ttl_secs: 60,
    }
}

fn test_domain(name: &str) -> DomainName {
    DomainName::new(name.to_owned()).expect("valid test domain")
}

#[test]
fn reload_cursor_over_taken_prefix_still_allocates_ipv4() {
    let plan = ipv4_plan(65_536);
    let mut prev = FakeIpPoolState::new(plan.clone());
    let t0 = Instant::now();
    let count = 4_100_usize;
    for i in 0..count {
        let domain = test_domain(&format!("old-v4-{i}.example"));
        prev.allocate(&domain, ResolveQuery::IPV4, 60, t0)
            .expect("initial ipv4 allocation succeeds");
    }
    assert_eq!(prev.entries.len(), count);

    let mut reloaded = FakeIpPoolState::new(plan);
    reloaded.inherit_from(&prev, t0);
    assert_eq!(reloaded.entries.len(), count);

    assert_eq!(reloaded.cursor_v4, prev.cursor_v4);
    // Simulate a restored cursor pointing at an occupied prefix.
    reloaded.cursor_v4 = reloaded.v4_bounds.expect("IPv4 range").0;
    let new_domain = test_domain("fresh-after-reload-v4.example");
    let result = reloaded.allocate(&new_domain, ResolveQuery::IPV4, 60, t0);
    assert!(
        result.is_ok(),
        "ipv4 new domain must allocate while pool still has free addresses; got {result:?}"
    );
    let (ips, _) = result.expect("checked is_ok above");
    assert_eq!(ips.len(), 1);
    assert_eq!(
        reloaded.lookup_ip(ips[0], t0),
        FakeIpReverseLookup::Mapped(new_domain)
    );
    assert_eq!(reloaded.entries.len(), count + 1);

    for i in 0..count {
        let domain = test_domain(&format!("old-v4-{i}.example"));
        let entry = reloaded
            .entries
            .get(&format!("old-v4-{i}.example"))
            .expect("inherited entry kept");
        let ip = IpAddr::V4(entry.v4.expect("inherited ipv4 present"));
        assert_eq!(
            reloaded.lookup_ip(ip, t0),
            FakeIpReverseLookup::Mapped(domain)
        );
    }
}

#[test]
fn reload_cursor_over_taken_prefix_still_allocates_ipv6() {
    let plan = ipv6_plan(65_536);
    let mut prev = FakeIpPoolState::new(plan.clone());
    let t0 = Instant::now();
    let count = 4_100_usize;
    for i in 0..count {
        let domain = test_domain(&format!("old-v6-{i}.example"));
        prev.allocate(&domain, ResolveQuery::IPV6, 60, t0)
            .expect("initial ipv6 allocation succeeds");
    }
    assert_eq!(prev.entries.len(), count);

    let mut reloaded = FakeIpPoolState::new(plan);
    reloaded.inherit_from(&prev, t0);

    let new_domain = test_domain("fresh-after-reload-v6.example");
    let result = reloaded.allocate(&new_domain, ResolveQuery::IPV6, 60, t0);
    assert!(
        result.is_ok(),
        "ipv6 new domain must allocate while pool still has free addresses; got {result:?}"
    );
    let (ips, _) = result.expect("checked is_ok above");
    assert_eq!(ips.len(), 1);
    assert_eq!(
        reloaded.lookup_ip(ips[0], t0),
        FakeIpReverseLookup::Mapped(new_domain)
    );
}

#[test]
fn truly_exhausted_tiny_pool_still_returns_servfail() {
    let mut plan = ipv4_plan(16);
    plan.ipv4_range = Some(
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 0)), 29).expect("valid tiny prefix"),
    );
    let mut pool = FakeIpPoolState::new(plan);
    let t0 = Instant::now();
    let mut allocated = Vec::new();
    for i in 0..5_usize {
        let domain = test_domain(&format!("tiny-{i}.example"));
        let (ips, _) = pool
            .allocate(&domain, ResolveQuery::IPV4, 60, t0)
            .expect("five usable tiny-pool addresses allocate");
        allocated.push((domain, ips[0]));
    }
    assert_eq!(pool.entries.len(), 5);

    let extra = test_domain("tiny-overflow.example");
    assert_eq!(
        pool.allocate(&extra, ResolveQuery::IPV4, 60, t0),
        Err(LookupFailure::ResponseCode(2))
    );
    assert_eq!(pool.entries.len(), 5);
    for (domain, ip) in allocated {
        assert_eq!(pool.lookup_ip(ip, t0), FakeIpReverseLookup::Mapped(domain));
    }
}

#[test]
fn smallest_ipv6_range_wraps_and_recycles_only_after_lease_expiry() {
    let mut plan = ipv6_plan(16);
    let network = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0);
    plan.ipv6_range = Some(IpPrefix::new(IpAddr::V6(network), 125).expect("small IPv6 pool"));
    let mut pool = FakeIpPoolState::new(plan);
    let start = Instant::now();
    let mut assigned = Vec::new();
    for host in 2_u16..=7 {
        let domain = test_domain(&format!("host-{host}.example"));
        let ttl = if host == 7 { 10 } else { 60 };
        let (ips, _) = pool.allocate(&domain, ResolveQuery::IPV6, ttl, start).expect("allocate");
        let expected = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host));
        assert_eq!(ips, [expected]);
        assigned.push((domain, expected));
    }
    let replacement = test_domain("replacement.example");
    let expiry = start + Duration::from_secs(10);
    assert_eq!(
        pool.allocate(&replacement, ResolveQuery::IPV6, 60, start + Duration::from_secs(9)),
        Err(LookupFailure::ResponseCode(2))
    );
    let (ips, _) = pool.allocate(&replacement, ResolveQuery::IPV6, 60, expiry)
        .expect("recycle the sole expired assignment");
    let (_, last) = assigned.pop().expect("last address");
    assert_eq!(ips, [last]);
    assert_eq!(pool.lookup_ip(last, expiry), FakeIpReverseLookup::Mapped(replacement));
    for (domain, ip) in assigned {
        assert_eq!(pool.lookup_ip(ip, expiry), FakeIpReverseLookup::Mapped(domain));
    }
    assert_eq!(pool.entries.len(), 6);
}
