// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::Condition;
use crate::native::Truth;

struct NoLookupResolver;
impl Resolver for NoLookupResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::Cancelled)
    }
}

#[test]
fn domain_pattern_matches_trailing_dot_like_domain_condition() {
    let suffix_pat = DomainPattern::suffix("example.com").expect("suffix pattern valid");
    let full_pat = DomainPattern::full("example.com").expect("full pattern valid");

    for name in ["example.com.", "sub.example.com."] {
        let d = DomainName::new(name).expect("trailing-dot domain valid");
        let cond = Condition::Domain(Box::new([suffix_pat.clone()]));
        assert_eq!(cond.evaluate_domain_only(&d), Truth::True);
        assert!(
            suffix_pat.matches(&d),
            "DomainPattern::matches trailing-dot mismatch with Condition::Domain"
        );
    }
    let full_d = DomainName::new("example.com.").expect("full trailing-dot domain valid");
    assert!(
        full_pat.matches(&full_d),
        "DomainPattern::matches trailing-dot mismatch with Condition::Domain"
    );

    let conditions = RouteConditions::new().with_domains([suffix_pat]);
    let rule = RouteRule::new("proxy-out", None::<&str>, conditions).expect("route rule valid");
    let router = Router::new(RoutingStrategy::AsIs, vec![rule], NoLookupResolver);
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("sub.example.com.").expect("route domain valid")),
        443,
    );
    let decision = router.pick_route_without_resolution(&target);
    assert_eq!(
        decision.as_ref().map(RouteDecision::outbound_tag),
        Some("proxy-out"),
        "RouteConditions domain gate must match trailing-dot destination domain"
    );
}

#[test]
fn domain_pattern_root_and_boundary_rules_unchanged() {
    let root_name = DomainName::new(".").expect("root dot domain valid");
    let root_full = DomainPattern::full(".").expect("root full valid");
    let suffix_root = DomainPattern::suffix(".").expect("root suffix valid");
    assert!(root_full.matches(&root_name));
    assert!(suffix_root.matches(&root_name));

    let ordinary = DomainName::new("example.com.").expect("ordinary domain valid");
    assert!(!suffix_root.matches(&ordinary));
    let root_cond = Condition::Domain(Box::new([
        DomainPattern::suffix(".").expect("root suffix valid")
    ]));
    assert_eq!(root_cond.evaluate_domain_only(&ordinary), Truth::False);

    let suffix_pat = DomainPattern::suffix("example.com").expect("suffix pattern valid");
    for name in ["notexample.com", "notexample.com.", "."] {
        let d = DomainName::new(name).expect("non-matching domain valid");
        assert!(!suffix_pat.matches(&d));
    }
    for name in ["example.com", "sub.example.com"] {
        let d = DomainName::new(name).expect("matching domain valid");
        assert!(suffix_pat.matches(&d));
    }
}

#[test]
fn rooted_patterns_normalize_both_sides_without_rewriting_substrings() {
    let full = DomainPattern::full("ExAmPlE.Com.").expect("rooted full");
    let suffix = DomainPattern::suffix("ExAmPlE.Com.").expect("rooted suffix");
    assert_eq!(
        full,
        DomainPattern::full("example.com").expect("unrooted full")
    );
    assert_eq!(
        suffix,
        DomainPattern::suffix("example.com").expect("unrooted suffix")
    );
    for name in ["example.com.", "EXAMPLE.com"] {
        let domain = DomainName::new(name).expect("ordinary domain");
        assert!(full.matches(&domain));
        assert!(suffix.matches(&domain));
    }
    assert!(suffix.matches(&DomainName::new("sub.example.com.").expect("subdomain")));
    assert!(!suffix.matches(&DomainName::new("notexample.com").expect("sibling")));
    let text = DomainPattern::substring("com.").expect("literal substring");
    assert!(text.matches(&DomainName::new("example.com.").expect("trailing dot")));
    assert!(!text.matches(&DomainName::new("example.com").expect("no trailing dot")));
    assert!(text.matches(&DomainName::new("a.com.test").expect("middle dot")));
}
