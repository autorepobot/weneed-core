// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `AdGuard` DNS lists compile into one condition. Exceptions stay local to
//! their list, so combining several rule sets keeps the route's normal OR.

use std::net::IpAddr;

use weneed_routing_core::{Condition, DomainPattern, DomainRegex};

use super::{SkippedDomains, external_hostname, invalid, is_skippable_domain_syntax};
use crate::ConfigError;

pub(super) struct AdguardList {
    pub(super) condition: Condition,
    pub(super) skipped: usize,
    pub(super) skipped_domains: SkippedDomains,
    pub(super) empty: bool,
    pub(super) exceptions_only: bool,
}

enum RuleOutcome {
    Matched(bool, bool, Condition),
    Unsupported,
    MalformedDomain,
}

// Strip comments before looking for cosmetic markers in domain and hosts
// rules. A hash adjacent to the domain is part of the rule itself.
fn strip_inline_comment(line: &str) -> &str {
    let start = line.as_bytes().windows(2)
        .position(|pair| matches!(pair, [b' ' | b'\t', b'#']));
    start.and_then(|i| line.get(..i)).map_or(line, str::trim_end)
}

pub(super) fn parse(text: &str, path: &str) -> Result<AdguardList, ConfigError> {
    let mut normal = Vec::new();
    let mut exclude = Vec::new();
    let mut important = Vec::new();
    let mut important_exclude = Vec::new();
    let mut skipped = 0;
    let mut skipped_domains = SkippedDomains::default();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        let is_regex = line.strip_prefix("@@").unwrap_or(line).starts_with('/');
        let line = if is_regex { line } else { strip_inline_comment(line) };
        let cosmetic = ["##", "#@#", "#?#", "#@?#", "#$#", "#@$#", "#$?#", "#@$?#", "#%#", "#@%#", "$$", "$@$"];
        if line.is_empty()
            || line.starts_with('!')
            || (line.starts_with('#') && !cosmetic.iter().any(|marker| line.starts_with(marker)))
        {
            continue;
        }
        if line.starts_with("[Adblock")
            || (!is_regex && cosmetic.iter().any(|marker| line.contains(marker)))
        {
            skipped += 1;
            continue;
        }
        let rule_path = format!("{path}[{}]", index + 1);
        match rule(line, &rule_path, &mut skipped_domains)? {
            RuleOutcome::Matched(negated, priority, condition) => match (negated, priority) {
                (false, false) => normal.push(condition),
                (true, false) => exclude.push(condition),
                (false, true) => important.push(condition),
                (true, true) => important_exclude.push(condition),
            },
            RuleOutcome::Unsupported => skipped += 1,
            RuleOutcome::MalformedDomain => {}
        }
    }
    let no_matches = normal.is_empty() && important.is_empty();
    let has_exceptions = !exclude.is_empty() || !important_exclude.is_empty();
    let condition = if no_matches {
        any(Vec::new())
    } else {
        Condition::All(Box::new([
            Condition::Not(Box::new(any(important_exclude))),
            Condition::Any(Box::new([
                any(important),
                Condition::All(Box::new([
                    Condition::Not(Box::new(any(exclude))),
                    any(normal),
                ])),
            ])),
        ]))
    };
    Ok(AdguardList {
        condition,
        skipped,
        skipped_domains,
        empty: no_matches && !has_exceptions,
        exceptions_only: no_matches && has_exceptions,
    })
}

fn rule(
    line: &str,
    path: &str,
    skipped_domains: &mut SkippedDomains,
) -> Result<RuleOutcome, ConfigError> {
    let mut words = line.split_ascii_whitespace();
    if words
        .next()
        .is_some_and(|word| word.parse::<IpAddr>().is_ok())
    {
        let mut saw_hostname = false;
        let mut names = Vec::new();
        for name in words.take_while(|name| !name.starts_with('#')) {
            saw_hostname = true;
            if let Some(pattern) = exact_name(name, path, skipped_domains)? {
                names.push(pattern);
            }
        }
        if !saw_hostname {
            return Err(invalid(path, "AdGuard hosts line has no hostname"));
        }
        if names.is_empty() {
            return Ok(RuleOutcome::MalformedDomain);
        }
        return Ok(RuleOutcome::Matched(
            false,
            false,
            Condition::Domain(names.into_boxed_slice()),
        ));
    }

    let negated = line.starts_with("@@");
    let line = line.strip_prefix("@@").unwrap_or(line);
    let (pattern, modifiers, regex) = if line.starts_with('/') {
        let Some(end) = line.rfind('/').filter(|end| *end > 0) else {
            return Ok(RuleOutcome::Unsupported);
        };
        let tail = &line[end + 1..];
        if !tail.is_empty() && !tail.starts_with('$') {
            return Ok(RuleOutcome::Unsupported);
        }
        (&line[1..end], tail.strip_prefix('$'), true)
    } else {
        let (pattern, modifiers) = line
            .split_once('$')
            .map_or((line, None), |(pattern, modifiers)| {
                (pattern, Some(modifiers))
            });
        if pattern.contains('/') {
            return Ok(RuleOutcome::Unsupported);
        }
        (pattern, modifiers, false)
    };
    let mut important = false;
    if let Some(modifiers) = modifiers {
        for modifier in modifiers.split(',') {
            match modifier {
                "important" => important = true,
                rewrite if zero_rewrite(rewrite) => {}
                _ => return Ok(RuleOutcome::Unsupported),
            }
        }
    }
    if pattern.is_empty() {
        return Err(invalid(path, "empty AdGuard hostname pattern"));
    }
    let condition = if regex {
        domain_regex(&format!("(?i:{pattern})"), path)?
    } else {
        let Some(condition) = mask(pattern, path, skipped_domains)? else {
            return Ok(RuleOutcome::MalformedDomain);
        };
        condition
    };
    Ok(RuleOutcome::Matched(negated, important, condition))
}

fn zero_rewrite(modifier: &str) -> bool {
    let Some(value) = modifier.strip_prefix("dnsrewrite=") else {
        return false;
    };
    if let Ok(ip) = value.parse::<IpAddr>() {
        return ip.is_unspecified();
    }
    let mut parts = value.split(';');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("NOERROR"), Some("A"), Some(value), None) => value
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_unspecified()),
        (Some("NOERROR"), Some("AAAA"), Some(value), None) => value
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_unspecified()),
        _ => false,
    }
}

fn mask(
    pattern: &str,
    path: &str,
    skipped_domains: &mut SkippedDomains,
) -> Result<Option<Condition>, ConfigError> {
    let suffix = pattern.starts_with("||");
    let start = pattern.starts_with('|') && !suffix;
    let mask = pattern
        .strip_prefix("||")
        .or_else(|| pattern.strip_prefix('|'))
        .unwrap_or(pattern);
    let end = mask.ends_with(['^', '|']);
    let mask = mask.strip_suffix(['^', '|']).unwrap_or(mask);
    if mask.is_empty() {
        return Err(invalid(path, "empty AdGuard hostname mask"));
    }
    if !mask.contains('*') && ((suffix || start) && end || mask == pattern) {
        let Some(domain) = external_hostname(mask, mask, path, skipped_domains)? else {
            return Ok(None);
        };
        let result = if suffix {
            DomainPattern::suffix(domain)
        } else {
            DomainPattern::full(domain)
        }
        .map_err(|_| invalid(path, "invalid AdGuard hostname"))?;
        return Ok(Some(Condition::Domain(Box::new([result]))));
    }

    for label in mask.split('.') {
        if label.contains('*') {
            if !label.bytes().all(|byte| {
                byte == b'*' || byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
            }) {
                return Err(invalid(
                    path,
                    "invalid wildcard label in AdGuard hostname mask",
                ));
            }
        } else if !is_skippable_domain_syntax(label) {
            return Err(invalid(path, "invalid UTS #46 hostname"));
        }
    }

    let mut expression = String::new();
    if suffix {
        expression.push_str("(?:\\A|\\.)");
    } else if start {
        expression.push_str("\\A");
    }
    for (index, label) in mask.split('.').enumerate() {
        if index != 0 {
            expression.push_str("\\.");
        }
        if label.contains('*') {
            for byte in label.bytes() {
                if byte == b'*' {
                    expression.push_str(".*");
                } else {
                    expression.push(char::from(byte.to_ascii_lowercase()));
                }
            }
        } else {
            let Some(normalized) = external_hostname(label, mask, path, skipped_domains)? else {
                return Ok(None);
            };
            expression.push_str(&normalized);
        }
    }
    if end {
        expression.push_str("\\z");
    }
    domain_regex(&expression, path).map(Some)
}

fn exact_name(
    name: &str,
    path: &str,
    skipped_domains: &mut SkippedDomains,
) -> Result<Option<DomainPattern>, ConfigError> {
    let Some(domain) = external_hostname(name, name, path, skipped_domains)? else {
        return Ok(None);
    };
    DomainPattern::full(domain)
        .map(Some)
        .map_err(|_| invalid(path, "invalid AdGuard hosts entry"))
}

fn domain_regex(expression: &str, path: &str) -> Result<Condition, ConfigError> {
    let compiled = DomainRegex::new(expression)
        .map_err(|_| invalid(path, "invalid or oversized AdGuard DNS regular expression"))?;
    Ok(Condition::DomainRegex(Box::new([compiled])))
}

fn any(rules: Vec<Condition>) -> Condition {
    Condition::Any(rules.into_boxed_slice())
}

#[cfg(test)]
mod adguard_cosmetic_markers_tests {
    use super::*;
    use weneed_routing_core::{DomainName, MatchTarget, Truth};

    #[test]
    fn extended_css_and_js_cosmetic_rules_skip_cleanly() {
        let text = "||good.example^\nexample.com#@?#.ad-banner\nexample.com#%#window.__ad=1\n";
        let parsed = parse(text, "$.cosmetic").expect("adguard_cosmetic_skip_rejected");
        assert_eq!(parsed.skipped, 2, "adguard_cosmetic_skip_rejected");
        let good = DomainName::from_hostname("good.example").expect("valid good domain");
        let cosmetic_domain =
            DomainName::from_hostname("example.com").expect("valid example domain");
        assert_eq!(
            parsed.condition.evaluate(&MatchTarget::query(&good)),
            Truth::True,
            "adguard_cosmetic_skip_rejected",
        );
        assert_eq!(
            parsed
                .condition
                .evaluate(&MatchTarget::query(&cosmetic_domain)),
            Truth::False,
            "adguard_cosmetic_skip_rejected",
        );
    }

    #[test]
    fn basic_cosmetic_and_malformed_mask_controls_hold() {
        let parsed = parse("||keep.example^\nexample.com##.ad\n", "$.control")
            .expect("control basic cosmetic list must parse");
        assert_eq!(parsed.skipped, 1, "control skipped count must be one");
        let keep = DomainName::from_hostname("keep.example").expect("valid keep domain");
        let other = DomainName::from_hostname("other.example").expect("valid other domain");
        assert_eq!(
            parsed.condition.evaluate(&MatchTarget::query(&keep)),
            Truth::True,
            "control keep domain must match",
        );
        assert_eq!(
            parsed.condition.evaluate(&MatchTarget::query(&other)),
            Truth::False,
            "control other domain must not match",
        );
        assert!(
            parse("||^\n", "$.bad-control").is_err(),
            "control empty hostname mask must fail closed",
        );
    }
}

#[cfg(test)]
mod adguard_inline_comment_tests {
    use super::*;
    use weneed_routing_core::{DomainName, MatchTarget, Truth};

    #[test]
    fn adguard_comment_boundaries_precede_cosmetic_detection() {
        let list = concat!(
            "tab.example\t# plain comment\n",
            "plain.example # mentions ## and #@#\n",
            "0.0.0.0 one.example two.example\t## comment\n",
            "cosmetic.example##.banner\n",
            "other.example#@#.banner\n",
            "/^regex[.]example$| ##/\n",
            "@@/^except[.]example$| ##/\n",
        );
        let parsed = parse(list, "$.list").expect("domains, hosts, and regex rules");
        assert_eq!(parsed.skipped, 2);
        for name in ["tab.example", "plain.example", "one.example", "two.example", "regex.example"] {
            let domain = DomainName::from_hostname(name).expect("valid domain");
            assert_eq!(parsed.condition.evaluate(&MatchTarget::query(&domain)), Truth::True, "{name}");
        }
        let cosmetic = DomainName::from_hostname("cosmetic.example").expect("valid domain");
        assert_eq!(parsed.condition.evaluate(&MatchTarget::query(&cosmetic)), Truth::False);
    }

    #[test]
    fn official_domain_only_inline_comment_example_parses() {
        let text =
            "# This is a comment\nexample.com\nexample.org\nexample.net # this is also a comment\n";
        let parsed = parse(text, "$.domains-only").expect("adguard_inline_comment_rejected");
        assert_eq!(parsed.skipped, 0, "adguard_inline_comment_rejected");
        let domain = DomainName::from_hostname("example.net").expect("valid domain");
        let sub = DomainName::from_hostname("www.example.net").expect("valid subdomain");
        let other = DomainName::from_hostname("example.com").expect("valid sibling domain");
        assert_eq!(
            parsed.condition.evaluate(&MatchTarget::query(&domain)),
            Truth::True,
            "adguard_inline_comment_rejected",
        );
        assert_eq!(
            parsed.condition.evaluate(&MatchTarget::query(&other)),
            Truth::True,
            "adguard_inline_comment_rejected",
        );
        assert_eq!(
            parsed.condition.evaluate(&MatchTarget::query(&sub)),
            Truth::False,
            "adguard_inline_comment_rejected",
        );
    }

    #[test]
    fn plain_mask_and_hash_comment_controls_hold() {
        let parsed = parse("||keep.example^\nexample.com##.ad\n", "$.control")
            .expect("control mask list must parse");
        assert_eq!(parsed.skipped, 1, "control skipped count must be one");
        let keep = DomainName::from_hostname("keep.example").expect("valid keep domain");
        assert_eq!(
            parsed.condition.evaluate(&MatchTarget::query(&keep)),
            Truth::True,
            "control keep domain must match",
        );
        assert!(
            parse("||^\n", "$.bad-control").is_err(),
            "control empty hostname mask must fail closed",
        );
    }
}
