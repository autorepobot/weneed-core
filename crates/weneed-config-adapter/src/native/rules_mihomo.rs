// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Mihomo text and YAML providers compile as predicates without rule actions.

use std::net::IpAddr;

use serde_json::Value;
use weneed_routing_core::{
    Condition, DomainPattern, DomainRegex, PortRange, RouteNetwork, UidRange,
};

use super::{
    SkippedDomains, external_hostname, invalid, ip_interval, is_skippable_domain_syntax, port_range,
};
use crate::ConfigError;

#[derive(Clone, Copy, Debug)]
pub(in crate::native) enum Behavior {
    Domain,
    IpCidr,
    Classical,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlProvider {
    payload: Option<Vec<Value>>,
    rules: Option<Vec<Value>>,
}

impl Behavior {
    pub(super) fn parse(value: &str, path: &str) -> Result<Self, ConfigError> {
        match value {
            "domain" => Ok(Self::Domain),
            "ipCidr" => Ok(Self::IpCidr),
            "classical" => Ok(Self::Classical),
            _ => Err(invalid(
                path,
                "expected domain, ipCidr or classical behavior",
            )),
        }
    }

    pub(super) fn read(
        self,
        text: &str,
        path: &str,
        skipped: &mut SkippedDomains,
    ) -> Result<Box<[Condition]>, ConfigError> {
        let mut conditions = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if let Some(line) = rule_text(line) {
                let path = format!("{path}[{}]", index + 1);
                if let Some(condition) = self.predicate(line, &path, skipped)? {
                    conditions.push(condition);
                }
            }
        }
        Ok(conditions.into_boxed_slice())
    }

    pub(super) fn read_yaml(
        self,
        text: &str,
        path: &str,
        skipped: &mut SkippedDomains,
    ) -> Result<Box<[Condition]>, ConfigError> {
        let mut options = serde_saphyr::Options::default();
        options.duplicate_keys = serde_saphyr::options::DuplicateKeyPolicy::Error;
        options.merge_keys = serde_saphyr::options::MergeKeyPolicy::Error;
        let mut budget = serde_saphyr::Budget::default();
        budget.max_anchors = 0;
        budget.max_aliases = 0;
        options.budget = Some(budget);
        let provider: YamlProvider = serde_saphyr::from_str_with_options(text, options)
            .map_err(|_| invalid(path, "invalid Mihomo YAML: expected strictly payload or rules with no unknown fields, anchors, aliases, merge keys, or duplicate keys"))?;
        let entries = match (provider.payload, provider.rules) {
            (Some(_), Some(_)) => {
                return Err(invalid(
                    path,
                    "invalid Mihomo YAML: payload and rules are mutually exclusive",
                ));
            }
            (None, None) => {
                return Err(invalid(
                    path,
                    "invalid Mihomo YAML: expected payload or rules array",
                ));
            }
            (Some(items), None) | (None, Some(items)) => items,
        };
        let mut conditions = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            let path = format!("{path}[{index}]");
            let entry = entry.as_str()
                .ok_or_else(|| invalid(&path, "Mihomo YAML entries must be strings"))?;
            if let Some(entry) = rule_text(entry)
                && let Some(condition) = self.predicate(entry, &path, skipped)?
            {
                conditions.push(condition);
            }
        }
        Ok(conditions.into_boxed_slice())
    }

    fn predicate(
        self,
        line: &str,
        path: &str,
        skipped: &mut SkippedDomains,
    ) -> Result<Option<Condition>, ConfigError> {
        match self {
            Self::Domain => domain_line(line, path, skipped),
            Self::IpCidr => ip_line(line, path).map(Some),
            Self::Classical => classical_line(line, path, skipped),
        }
    }
}

fn rule_text(entry: &str) -> Option<&str> {
    let entry = entry.trim();
    (!entry.is_empty() && !entry.starts_with('#') && !entry.starts_with("//")).then_some(entry)
}

fn domain_line(
    line: &str,
    path: &str,
    skipped: &mut SkippedDomains,
) -> Result<Option<Condition>, ConfigError> {
    if let Some(suffix) = line.strip_prefix("+.") {
        return domain(suffix, line, path, skipped, DomainPattern::suffix);
    }
    if let Some(suffix) = line.strip_prefix('.') {
        let Some(suffix) = external_hostname(suffix, line, path, skipped)? else {
            return Ok(None);
        };
        let suffix = suffix.replace('.', "\\.");
        return domain_regex(&format!(r"\A(?:[^.]+\.)+{suffix}\z"), path).map(Some);
    }
    if !line.contains('*') {
        return domain(line, line, path, skipped, DomainPattern::full);
    }
    for label in line.split('.') {
        if label != "*" && (label.contains('*') || !is_skippable_domain_syntax(label)) {
            return Err(invalid(path, "invalid UTS #46 hostname"));
        }
    }
    let mut expression = String::from(r"\A");
    for (index, label) in line.split('.').enumerate() {
        if index != 0 {
            expression.push_str(r"\.");
        }
        if label == "*" {
            expression.push_str("[^.]+");
        } else {
            let Some(normalized) = external_hostname(label, line, path, skipped)? else {
                return Ok(None);
            };
            expression.push_str(&normalized);
        }
    }
    expression.push_str(r"\z");
    domain_regex(&expression, path).map(Some)
}

fn domain(
    value: &str,
    raw_sample: &str,
    path: &str,
    skipped: &mut SkippedDomains,
    parse: impl FnOnce(String) -> Result<DomainPattern, weneed_routing_core::RouteError>,
) -> Result<Option<Condition>, ConfigError> {
    let Some(normalized) = external_hostname(value, raw_sample, path, skipped)? else {
        return Ok(None);
    };
    let pattern = parse(normalized).map_err(|_| invalid(path, "invalid Mihomo domain matcher"))?;
    Ok(Some(Condition::Domain(Box::new([pattern]))))
}

fn domain_regex(value: &str, path: &str) -> Result<Condition, ConfigError> {
    let regex = DomainRegex::new_with_case(value, true)
        .map_err(|_| invalid(path, "invalid or oversized Mihomo domain regex"))?;
    Ok(Condition::DomainRegex(Box::new([regex])))
}

fn ip_line(value: &str, path: &str) -> Result<Condition, ConfigError> {
    if !value.contains('/') && value.parse::<IpAddr>().is_err() {
        return Err(invalid(path, "expected an IP address or CIDR"));
    }
    let interval = ip_interval(value).ok_or_else(|| invalid(path, "invalid Mihomo IP prefix"))?;
    Ok(Condition::TargetIp(Box::new([interval])))
}

fn classical_line(
    line: &str,
    path: &str,
    skipped: &mut SkippedDomains,
) -> Result<Option<Condition>, ConfigError> {
    let (kind, value) = line
        .split_once(',')
        .ok_or_else(|| invalid(path, "expected a Mihomo classical directive and value"))?;
    let value = value.trim();
    if value.is_empty() {
        return Err(invalid(path, "missing Mihomo classical directive value"));
    }
    match kind.trim() {
        "DOMAIN" => domain(value, value, path, skipped, DomainPattern::full),
        "DOMAIN-SUFFIX" => domain(value, value, path, skipped, DomainPattern::suffix),
        "DOMAIN-KEYWORD" => {
            let keyword = DomainPattern::substring(value)
                .map_err(|_| invalid(path, "invalid Mihomo domain keyword"))?;
            Ok(Some(Condition::Domain(Box::new([keyword]))))
        }
        "DOMAIN-REGEX" => domain_regex(value, path).map(Some),
        "IP-CIDR" | "IP-CIDR6" => {
            let cidr = match value.split_once(',') {
                None => value,
                Some((cidr, option)) if option.trim() == "no-resolve" => cidr.trim(),
                Some(_) => return Err(invalid(path, "unsupported Mihomo IP directive option")),
            };
            if !cidr.contains('/') {
                return Err(invalid(path, "Mihomo IP-CIDR requires a prefix"));
            }
            ip_line(cidr, path).map(Some)
        }
        "DST-PORT" => ports(value, path).map(Condition::TargetPort).map(Some),
        "SRC-PORT" => ports(value, path).map(Condition::SourcePort).map(Some),
        "NETWORK" => {
            let network = match value {
                "tcp" => RouteNetwork::Tcp,
                "udp" => RouteNetwork::Udp,
                "icmp" => RouteNetwork::Icmp,
                _ => {
                    return Err(invalid(
                        path,
                        "Mihomo NETWORK expects tcp, udp or icmp",
                    ));
                }
            };
            Ok(Some(Condition::RouteNetwork(Box::new([network]))))
        }
        "PROCESS-NAME" => Ok(Some(Condition::ProcessName(Box::new([Box::from(value)])))),
        "PROCESS-PATH" => Ok(Some(Condition::ProcessPath(Box::new([Box::from(value)])))),
        "PROCESS-NAME-REGEX" => DomainRegex::new_with_case(value, cfg!(windows))
            .map(|r| Some(Condition::ProcessNameRegex(Box::new([r]))))
            .map_err(|_| invalid(path, "invalid or oversized Mihomo PROCESS-NAME-REGEX")),
        "PROCESS-PATH-REGEX" => DomainRegex::new_with_case(value, cfg!(windows))
            .map(|r| Some(Condition::ProcessPathRegex(Box::new([r]))))
            .map_err(|_| invalid(path, "invalid or oversized Mihomo PROCESS-PATH-REGEX")),
        "PROCESS-NAME-WILDCARD" => wildcard_regex(value, path)
            .map(|r| Some(Condition::ProcessNameRegex(Box::new([r])))),
        "PROCESS-PATH-WILDCARD" => wildcard_regex(value, path)
            .map(|r| Some(Condition::ProcessPathRegex(Box::new([r])))),
        "UID" => uids(value, path).map(Condition::OsUid).map(Some),
        _ => Err(invalid(path, "unsupported Mihomo classical directive")),
    }
}

fn wildcard_regex(pattern: &str, path: &str) -> Result<DomainRegex, ConfigError> {
    let mut out = String::from(r"(?s)\A");
    for ch in pattern.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            '\\' | '.' | '+' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push_str(r"\z");
    DomainRegex::new_with_case(&out, cfg!(windows))
        .map_err(|_| invalid(path, "invalid or oversized Mihomo process wildcard"))
}

fn uids(value: &str, path: &str) -> Result<Box<[UidRange]>, ConfigError> {
    value
        .split(['/', ','])
        .map(|entry| {
            let entry = entry.trim();
            let val = if !entry.is_empty() && entry.bytes().all(|b| b.is_ascii_digit()) {
                let uid = entry
                    .parse::<u32>()
                    .map_err(|_| invalid(path, "Mihomo UID must be in 0..=4294967295"))?;
                Value::from(uid)
            } else {
                Value::String(entry.to_owned())
            };
            super::uid_range(val, path)
        })
        .collect()
}

fn ports(value: &str, path: &str) -> Result<Box<[PortRange]>, ConfigError> {
    value
        .split(['/', ','])
        .map(|entry| {
            let entry = entry.trim();
            let value = if entry.bytes().all(|byte| byte.is_ascii_digit()) {
                let port = entry
                    .parse::<u16>()
                    .map_err(|_| invalid(path, "invalid Mihomo port"))?;
                Value::from(port)
            } else {
                Value::String(entry.to_owned())
            };
            port_range(value, path)
        })
        .collect()
}

#[cfg(test)]
mod mihomo_domain_regex_ignore_case_tests {
    use super::*;
    use weneed_routing_core::{DomainName, MatchTarget, Truth};

    #[test]
    fn classical_domain_regex_ignores_case_in_pattern() {
        let conditions = Behavior::Classical
            .read(
                "DOMAIN-REGEX,^Example\\.com$\n",
                "$.classical",
                &mut SkippedDomains::default(),
            )
            .expect("mihomo_domain_regex_case_insensitive_miss");
        assert_eq!(
            conditions.len(),
            1,
            "mihomo_domain_regex_case_insensitive_miss"
        );
        let domain = DomainName::from_hostname("example.com").expect("valid domain");
        assert_eq!(
            conditions[0].evaluate(&MatchTarget::query(&domain)),
            Truth::True,
            "mihomo_domain_regex_case_insensitive_miss",
        );
        let sub = DomainName::from_hostname("www.example.com").expect("valid subdomain");
        assert_eq!(
            conditions[0].evaluate(&MatchTarget::query(&sub)),
            Truth::False,
            "mihomo_domain_regex_anchor_preserved",
        );
    }

    #[test]
    fn classical_domain_regex_lowercase_and_syntax_controls_hold() {
        let lowercase = Behavior::Classical
            .read(
                "DOMAIN-REGEX,^good\\.example$\n",
                "$.classical",
                &mut SkippedDomains::default(),
            )
            .expect("control lowercase domain regex must parse");
        assert_eq!(lowercase.len(), 1, "control condition count");
        let good = DomainName::from_hostname("good.example").expect("valid good domain");
        assert_eq!(
            lowercase[0].evaluate(&MatchTarget::query(&good)),
            Truth::True
        );
        assert!(
            Behavior::Classical
                .read(
                    "DOMAIN-REGEX,[unclosed\n",
                    "$.classical",
                    &mut SkippedDomains::default(),
                )
                .is_err(),
            "control invalid domain regex must fail closed",
        );
    }
}
