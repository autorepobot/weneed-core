// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::Value;
use weneed_routing_core::{
    Condition, DomainPattern, DomainRegex, HostNetworkType, IpInterval, PortRange, RouteNetwork,
    format_mac_address, parse_mac_address,
};

use super::super::{integer, invalid, optional_bool, optional_string, required, strict_json};
use super::{SkippedDomains, external_hostname, ip_interval, nonempty_array, string};
use crate::json::{JsonObject, field_path};
use crate::{ConfigError, ConfigErrorKind};

pub(super) fn parse(
    text: &str,
    path: &str,
    skipped: &mut SkippedDomains,
) -> Result<Box<[Condition]>, ConfigError> {
    let (mut root, duplicate) = strict_json::parse(text)
        .map_err(|_| invalid(path, "invalid sing-box rule set JSON"))?;
    if duplicate.is_some() {
        return Err(invalid(path, "duplicate key in sing-box rule set file"));
    }
    if !matches!(required(&mut root, "version")?.as_u64(), Some(1..=5)) {
        return Err(invalid(format!("{path}.version"), "supported sing-box rule set versions are 1 through 5"));
    }
    let rules = required(&mut root, "rules")?;
    let Value::Array(rules) = rules else {
        return Err(invalid(format!("{path}.rules"), "expected a sing-box rule array"));
    };
    root.finish()?;
    parse_rules(rules, &format!("{path}.rules"), 1, skipped)
}

fn parse_rules(
    rules: Vec<Value>,
    path: &str,
    depth: u8,
    skipped: &mut SkippedDomains,
) -> Result<Box<[Condition]>, ConfigError> {
    rules
        .into_iter()
        .enumerate()
        .map(|(index, value)| parse_rule(value, &format!("{path}[{index}]"), depth, skipped))
        .collect()
}

fn parse_rule(
    value: Value,
    path: &str,
    depth: u8,
    skipped: &mut SkippedDomains,
) -> Result<Condition, ConfigError> {
    if depth > 100 {
        return Err(invalid(path, "sing-box condition tree exceeds 100 levels"));
    }
    let mut rule = JsonObject::from_value(value, path.to_owned())?;
    let invert = optional_bool(&mut rule, "invert")?.unwrap_or(false);
    let condition = match optional_string(&mut rule, "type")?.as_deref() {
        None | Some("default") => parse_default(&mut rule, skipped)?,
        Some("logical") => {
            let mode = required(&mut rule, "mode")?;
            let rules_path = rule.field_path("rules");
            let rules = nonempty_array(required(&mut rule, "rules")?, &rules_path)?;
            let conditions = parse_rules(rules, &rules_path, depth + 1, skipped)?;
            match mode.as_str() {
                Some("and") => Condition::All(conditions),
                Some("or") => Condition::Any(conditions),
                _ => return Err(invalid(rule.field_path("mode"), "expected sing-box logical mode \"and\" or \"or\"")),
            }
        }
        _ => return Err(invalid(rule.field_path("type"), "unknown sing-box rule type")),
    };
    rule.finish()?;
    if matches!(&condition, Condition::All(items) if items.is_empty()) {
        return Err(invalid(path, "sing-box rule requires at least one supported condition"));
    }
    Ok(if invert { Condition::Not(Box::new(condition)) } else { condition })
}

#[allow(
    clippy::too_many_lines,
    reason = "sing-box headless rule parser maps all supported match condition fields in one pass"
)]
fn parse_default(rule: &mut JsonObject, skipped: &mut SkippedDomains) -> Result<Condition, ConfigError> {
    reject_unsupported_headless_fields(rule)?;

    let skipped_before = skipped.count();
    let mut destinations = Vec::new();
    destinations.extend(
        list(rule, "domain", |value, path| {
            let raw = string(value, path)?;
            let Some(domain) = external_hostname(&raw, &raw, path, skipped)? else {
                return Ok(None);
            };
            domain_pattern(DomainPattern::full(domain), path).map(Some)
        })?
        .into_iter()
        .flatten(),
    );
    destinations.extend(
        list(rule, "domain_suffix", |value, path| {
            let raw = string(value, path)?;
            if let Some(subdomains) = raw.strip_prefix('.') {
                let Some(suffix) = external_hostname(subdomains, &raw, path, skipped)? else {
                    return Ok(None);
                };
                let suffix = suffix.replace('.', "\\.");
                let regex = format!(r"\A(?:[^.]+\.)+{suffix}\z");
                domain_regex(&regex, path).map(Some)
            } else {
                let Some(suffix) = external_hostname(&raw, &raw, path, skipped)? else {
                    return Ok(None);
                };
                domain_pattern(DomainPattern::suffix(suffix), path).map(Some)
            }
        })?
        .into_iter()
        .flatten(),
    );
    destinations.extend(list(rule, "domain_keyword", |value, path| {
        domain_pattern(DomainPattern::substring(string(value, path)?), path)
    })?);
    destinations.extend(list(rule, "domain_regex", |value, path| {
        domain_regex(&string(value, path)?, path)
    })?);
    let ips = list(rule, "ip_cidr", parse_ip_prefix)?;
    if !ips.is_empty() {
        destinations.push(Condition::TargetIp(ips.into_boxed_slice()));
    }
    if destinations.is_empty() && skipped.count() > skipped_before {
        destinations.push(Condition::Domain(Box::new([])));
    }

    let mut clauses = Vec::new();
    append_destinations(&mut clauses, destinations);
    let destination_ports = ports(rule, "port", "port_range")?;
    if !destination_ports.is_empty() {
        clauses.push(Condition::TargetPort(destination_ports));
    }
    let source_ports = ports(rule, "source_port", "source_port_range")?;
    if !source_ports.is_empty() {
        clauses.push(Condition::SourcePort(source_ports));
    }
    let networks = list(rule, "network", |value, path| match value.as_str() {
        Some("tcp") => Ok(RouteNetwork::Tcp),
        Some("udp") => Ok(RouteNetwork::Udp),
        Some("icmp") => Ok(RouteNetwork::Icmp),
        _ => Err(invalid(path, "supported sing-box rule networks are tcp, udp, and icmp")),
    })?;
    if !networks.is_empty() {
        clauses.push(Condition::RouteNetwork(networks.into_boxed_slice()));
    }
    let types = list(rule, "query_type", super::super::dns_query_type::parse)?;
    if !types.is_empty() {
        clauses.push(Condition::DnsQueryType(types.into_boxed_slice()));
    }
    let process_names = list(rule, "process_name", |v, p| Ok(string(v, p)?.into_boxed_str()))?;
    if !process_names.is_empty() {
        clauses.push(Condition::ProcessName(process_names.into_boxed_slice()));
    }
    let process_paths = list(rule, "process_path", |v, p| Ok(string(v, p)?.into_boxed_str()))?;
    if !process_paths.is_empty() {
        clauses.push(Condition::ProcessPath(process_paths.into_boxed_slice()));
    }
    let process_path_regex = list(rule, "process_path_regex", |v, p| {
        DomainRegex::new_with_case(&string(v, p)?, cfg!(windows))
            .map_err(|_| invalid(p, "invalid or oversized sing-box process_path_regex"))
    })?;
    if !process_path_regex.is_empty() {
        clauses.push(Condition::ProcessPathRegex(process_path_regex.into_boxed_slice()));
    }
    let package_names = list(rule, "package_name", |v, p| Ok(string(v, p)?.into_boxed_str()))?;
    if !package_names.is_empty() {
        clauses.push(Condition::PackageName(package_names.into_boxed_slice()));
    }
    let package_name_regex = list(rule, "package_name_regex", |v, p| {
        DomainRegex::new(&string(v, p)?)
            .map_err(|_| invalid(p, "invalid or oversized sing-box package_name_regex"))
    })?;
    if !package_name_regex.is_empty() {
        clauses.push(Condition::PackageNameRegex(package_name_regex.into_boxed_slice()));
    }
    let wifi_ssids = list(rule, "wifi_ssid", |v, p| Ok(string(v, p)?.into_boxed_str()))?;
    if !wifi_ssids.is_empty() {
        clauses.push(Condition::WifiSsid(wifi_ssids.into_boxed_slice()));
    }
    let bssid_list = list(rule, "wifi_bssid", |v, p| {
        let raw = string(v, p)?;
        parse_mac_address(&raw)
            .map(|mac| format_mac_address(mac).into_boxed_str())
            .ok_or_else(|| invalid(p, "invalid sing-box wifi_bssid MAC address"))
    })?;
    if !bssid_list.is_empty() {
        clauses.push(Condition::WifiBssid(bssid_list.into_boxed_slice()));
    }
    let network_types = list(rule, "network_type", |v, p| parse_host_network_type(&string(v, p)?, p))?;
    if !network_types.is_empty() {
        clauses.push(Condition::NetworkType(network_types.into_boxed_slice()));
    }
    if optional_bool(rule, "network_is_expensive")? == Some(true) {
        clauses.push(Condition::NetworkIsExpensive(true));
    }
    if optional_bool(rule, "network_is_constrained")? == Some(true) {
        clauses.push(Condition::NetworkIsConstrained(true));
    }
    let default_iface_addrs = list(rule, "default_interface_address", parse_ip_prefix)?;
    if !default_iface_addrs.is_empty() {
        clauses.push(Condition::DefaultInterfaceAddress(default_iface_addrs.into_boxed_slice()));
    }
    if let Some(nia_val) = rule.take_exact("network_interface_address") {
        let nia_path = rule.field_path("network_interface_address");
        let (map_path, fields) = JsonObject::from_value(nia_val, nia_path)?.into_fields();
        if fields.is_empty() {
            return Err(invalid(map_path, "sing-box network_interface_address must not be empty"));
        }
        let mut entries = Vec::with_capacity(fields.len());
        for (raw_type, raw_list) in fields {
            let key_path = field_path(&map_path, &raw_type);
            let net_type = parse_host_network_type(&raw_type, &key_path)?;
            let cidrs = list_from_value(raw_list, &key_path, parse_ip_prefix)?;
            if cidrs.is_empty() {
                return Err(invalid(key_path, "sing-box network_interface_address entry must not be empty"));
            }
            entries.push((net_type, cidrs.into_boxed_slice()));
        }
        clauses.push(Condition::NetworkInterfaceAddress(entries.into_boxed_slice()));
    }
    Ok(Condition::All(clauses.into_boxed_slice()))
}

fn reject_unsupported_headless_fields(rule: &JsonObject) -> Result<(), ConfigError> {
    if rule.get_exact("adguard_domain").is_some() {
        return Err(invalid(
            rule.field_path("adguard_domain"),
            "sing-box adguard_domain is binary-only (.srs) and unsupported in singboxJson",
        ));
    }
    if rule.get_exact("source_ip_cidr").is_some() {
        return Err(invalid(
            rule.field_path("source_ip_cidr"),
            "sing-box source_ip_cidr is unsupported in headless rule sets; import an ip_cidr set and reference it with srcRuleSet",
        ));
    }
    for unsupported in [
        "ip_is_private",
        "source_ip_is_private",
        "rule_set",
        "rule_set_ip_cidr_match_source",
        "rule_set_ip_cidr_accept_empty",
        "inbound",
        "auth_user",
        "protocol",
        "client",
        "clash_mode",
        "ip_version",
        "preferred_by",
        "interface_address",
        "outbound",
        "action",
        "server",
    ] {
        if rule.get_exact(unsupported).is_some() {
            return Err(ConfigError::new(
                rule.field_path(unsupported),
                ConfigErrorKind::UnsupportedField {
                    field: unsupported.to_owned(),
                },
            ));
        }
    }
    Ok(())
}

fn parse_ip_prefix(value: Value, path: &str) -> Result<IpInterval, ConfigError> {
    let value = string(value, path)?;
    if !value.contains('/') && value.parse::<std::net::IpAddr>().is_err() {
        return Err(invalid(path, "expected a sing-box IP address or CIDR"));
    }
    ip_interval(&value).ok_or_else(|| invalid(path, "invalid sing-box IP prefix"))
}

fn parse_host_network_type(raw: &str, path: &str) -> Result<HostNetworkType, ConfigError> {
    HostNetworkType::parse(raw).ok_or_else(|| {
        invalid(
            path,
            "sing-box network_type must be wifi, cellular, ethernet, or other",
        )
    })
}

fn list_from_value<T>(
    raw: Value,
    path: &str,
    mut parse: impl FnMut(Value, &str) -> Result<T, ConfigError>,
) -> Result<Vec<T>, ConfigError> {
    match raw {
        Value::Array(values) => values
            .into_iter()
            .enumerate()
            .map(|(index, value)| parse(value, &format!("{path}[{index}]")))
            .collect(),
        value => Ok(vec![parse(value, path)?]),
    }
}

pub(super) fn append_destinations(clauses: &mut Vec<Condition>, destinations: Vec<Condition>) {
    match destinations.len() {
        0 => {}
        1 => clauses.extend(destinations),
        _ => clauses.push(Condition::Any(destinations.into_boxed_slice())),
    }
}

pub(super) fn domain_pattern(
    result: Result<DomainPattern, weneed_routing_core::RouteError>,
    path: &str,
) -> Result<Condition, ConfigError> {
    let pattern = result.map_err(|_| invalid(path, "invalid sing-box domain matcher"))?;
    Ok(Condition::Domain(Box::new([pattern])))
}

pub(super) fn domain_regex(pattern: &str, path: &str) -> Result<Condition, ConfigError> {
    let regex = DomainRegex::new(pattern)
        .map_err(|_| invalid(path, "invalid or oversized sing-box domain regex"))?;
    Ok(Condition::DomainRegex(Box::new([regex])))
}

fn ports(rule: &mut JsonObject, values: &str, ranges: &str) -> Result<Box<[PortRange]>, ConfigError> {
    let mut values = list(rule, values, |value, path| {
        let port = u16::try_from(integer(path, &value)?)
            .map_err(|_| invalid(path, "sing-box port must be in 0..=65535"))?;
        Ok(PortRange::single(port))
    })?;
    values.extend(list(rule, ranges, |value, path| {
        let range = string(value, path)?;
        port_interval(&range, path)
    })?);
    Ok(values.into_boxed_slice())
}

pub(super) fn port_interval(range: &str, path: &str) -> Result<PortRange, ConfigError> {
    if range == "0" {
        return Ok(PortRange::single(0));
    }
    let (first, last) = range.split_once(':')
        .ok_or_else(|| invalid(path, "expected a sing-box start:end port interval"))?;
    let start = port_bound(first, 0, path)?;
    let end = port_bound(last, u16::MAX, path)?;
    PortRange::new(start, end).map_err(|_| invalid(path, "sing-box port interval is reversed"))
}

fn port_bound(value: &str, omitted: u16, path: &str) -> Result<u16, ConfigError> {
    if value.is_empty() {
        return Ok(omitted);
    }
    if value.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(port) = value.parse::<u16>()
    {
        return Ok(port);
    }
    Err(invalid(path, "sing-box port bounds must be in 0..=65535"))
}

fn list<T>(
    rule: &mut JsonObject,
    key: &str,
    mut parse: impl FnMut(Value, &str) -> Result<T, ConfigError>,
) -> Result<Vec<T>, ConfigError> {
    let path = rule.field_path(key);
    match rule.take_exact(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(values)) => values.into_iter().enumerate().map(|(index, value)| {
            parse(value, &format!("{path}[{index}]"))
        }).collect(),
        Some(value) => Ok(vec![parse(value, &path)?]),
    }
}
