// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AcmeChallengePlan, DomainPatternPlan, JsonObject, parse_acme_challenge, parse_domain_pattern,
};
use serde_json::json;

#[test]
fn rejects_double_root_dot_in_patterns_and_delegation() {
    assert!(
        parse_domain_pattern("*.example.com..", "$.p").is_err(),
        "double root dot DNS name must be rejected instead of silently normalized"
    );
    assert!(
        parse_domain_pattern("example.com..", "$.p").is_err(),
        "double root dot DNS name must be rejected instead of silently normalized"
    );
    let obj_res = JsonObject::from_value(
        json!({
            "type": "dns01",
            "settings": {
                "provider": "cloudflare",
                "apiToken": "tok",
                "overrideDomain": "delegated.example.."
            }
        }),
        "$.challenge".to_owned(),
    );
    assert!(obj_res.is_ok(), "challenge JSON literal must be an object");
    let Ok(challenge) = obj_res else {
        return;
    };
    let mut warnings = Vec::new();
    assert!(
        parse_acme_challenge(challenge, false, false, &mut warnings).is_err(),
        "double root dot DNS name must be rejected instead of silently normalized"
    );
}

#[test]
fn accepts_single_trailing_root_dot_and_exact_wildcards() {
    assert!(
        parse_domain_pattern("example.com", "$.p")
            == Ok(DomainPatternPlan::Exact("example.com".to_owned())),
        "exact domain pattern normalization mismatch"
    );
    assert!(
        parse_domain_pattern("Example.COM.", "$.p")
            == Ok(DomainPatternPlan::Exact("example.com".to_owned())),
        "single trailing root dot must still be normalized for exact domain"
    );
    assert!(
        parse_domain_pattern("*.example.com.", "$.p")
            == Ok(DomainPatternPlan::WildcardSuffix("example.com".to_owned())),
        "single trailing root dot must still be normalized for wildcard suffix"
    );
    assert!(
        parse_domain_pattern("*.com", "$.p").is_err(),
        "top-level wildcard must stay rejected"
    );
    assert!(
        parse_domain_pattern("*.*.example.com", "$.p").is_err(),
        "multi-label wildcard must stay rejected"
    );
    assert!(
        parse_domain_pattern("127.0.0.1", "$.p").is_err(),
        "IP literal domain pattern must stay rejected"
    );
    let obj_res = JsonObject::from_value(
        json!({
            "type": "dns01",
            "settings": {
                "provider": "cloudflare",
                "apiToken": "tok",
                "overrideDomain": "delegated.example."
            }
        }),
        "$.challenge".to_owned(),
    );
    assert!(obj_res.is_ok(), "challenge JSON literal must be an object");
    let Ok(challenge) = obj_res else {
        return;
    };
    let mut warnings = Vec::new();
    let parsed = parse_acme_challenge(challenge, false, false, &mut warnings);
    assert!(
        matches!(parsed, Ok(AcmeChallengePlan::Dns01(ref d01)) if d01.override_domain.as_deref() == Some("delegated.example")),
        "valid single-trailing-dot overrideDomain must keep normalizing correctly"
    );
}
