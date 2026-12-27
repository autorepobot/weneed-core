// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn root_domain_condition_matches_root_and_negation() {
    let root_name = DomainName::new(".").expect("root domain name is valid");
    let other_name = DomainName::new("example.com").expect("ordinary domain name is valid");

    let full_pattern = DomainPattern::full(".").expect("root full pattern is valid");
    assert!(
        full_pattern.matches(&root_name),
        "DomainPattern::matches itself already matches root dot"
    );
    let full_cond = Condition::Domain(Box::new([full_pattern]));
    assert_eq!(
        full_cond.evaluate(&MatchTarget::query(&root_name)),
        Truth::True,
        "root domain condition failed to match root domain in evaluate()"
    );
    assert_eq!(
        full_cond.evaluate_domain_only(&root_name),
        Truth::True,
        "root domain condition failed to match root domain in evaluate_domain_only()"
    );
    assert_eq!(
        full_cond.evaluate(&MatchTarget::query(&other_name)),
        Truth::False
    );
    assert_eq!(full_cond.evaluate_domain_only(&other_name), Truth::False);

    let suffix_root = Condition::Domain(Box::new([
        DomainPattern::suffix(".").expect("root suffix pattern is valid")
    ]));
    assert_eq!(
        suffix_root.evaluate(&MatchTarget::query(&root_name)),
        Truth::True,
        "root domain condition failed to match root domain for suffix pattern"
    );
    assert_eq!(
        suffix_root.evaluate(&MatchTarget::query(&other_name)),
        Truth::False
    );

    let negated = Condition::Not(Box::new(full_cond));
    assert_eq!(
        negated.evaluate(&MatchTarget::query(&root_name)),
        Truth::False
    );
    assert_eq!(
        negated.evaluate(&MatchTarget::query(&other_name)),
        Truth::True
    );
}

#[test]
fn ordinary_domain_patterns_trailing_dot_behavior_unchanged() {
    let full = Condition::Domain(Box::new([
        DomainPattern::full("example.com").expect("full pattern valid")
    ]));
    for name in ["example.com", "example.com."] {
        let d = DomainName::new(name).expect("domain valid");
        assert_eq!(full.evaluate(&MatchTarget::query(&d)), Truth::True);
        assert_eq!(full.evaluate_domain_only(&d), Truth::True);
    }
    for name in ["sub.example.com", "notexample.com", "."] {
        let d = DomainName::new(name).expect("domain valid");
        assert_eq!(full.evaluate(&MatchTarget::query(&d)), Truth::False);
        assert_eq!(full.evaluate_domain_only(&d), Truth::False);
    }

    let suffix = Condition::Domain(Box::new([
        DomainPattern::suffix("example.com").expect("suffix pattern valid")
    ]));
    for name in ["example.com", "example.com.", "sub.example.com."] {
        let d = DomainName::new(name).expect("domain valid");
        assert_eq!(suffix.evaluate(&MatchTarget::query(&d)), Truth::True);
        assert_eq!(suffix.evaluate_domain_only(&d), Truth::True);
    }
    for name in ["notexample.com", "."] {
        let d = DomainName::new(name).expect("domain valid");
        assert_eq!(suffix.evaluate(&MatchTarget::query(&d)), Truth::False);
        assert_eq!(suffix.evaluate_domain_only(&d), Truth::False);
    }
}
