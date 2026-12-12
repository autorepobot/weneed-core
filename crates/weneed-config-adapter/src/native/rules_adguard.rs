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

pub(super) fn parse(text: &str, path: &str) -> Result<AdguardList, ConfigError> {
    let mut normal = Vec::new();
    let mut exclude = Vec::new();
    let mut important = Vec::new();
    let mut important_exclude = Vec::new();
    let mut skipped = 0;
    let mut skipped_domains = SkippedDomains::default();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        let cosmetic = ["##", "#@#", "#?#", "#$#"];
        if line.is_empty()
            || line.starts_with('!')
            || (line.starts_with('#') && !cosmetic.iter().any(|marker| line.starts_with(marker)))
        {
            continue;
        }
        if line.starts_with("[Adblock") || cosmetic.iter().any(|marker| line.contains(marker)) {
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
