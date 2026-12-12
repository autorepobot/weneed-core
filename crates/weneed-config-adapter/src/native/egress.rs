// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::hash::BuildHasher as _;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use weneed_routing_core::{
    EgressDecision, EgressFilter, EgressRule, IpInterval, LiveIpSet, Nat64Prefix, Network,
    PortRange,
};

use super::rules::{
    RuleSets, SafetyDirection, array_entries, ip_interval, nonempty_array, port_range, string,
};
use super::{
    integer, invalid, missing, optional_bool, optional_string, required_string, take_array,
    wrong_type,
};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

const NET_TCP: u8 = 1 << 0;
const NET_UDP: u8 = 1 << 1;
const NET_ICMP: u8 = 1 << 2;
const NET_ALL: u8 = NET_TCP | NET_UDP | NET_ICMP;

#[derive(Clone, Debug)]
struct ExtendedEgressRule {
    allow: bool,
    private_ip: Option<bool>,
    ips: Box<[IpInterval]>,
    rule_sets: Box<[Arc<LiveIpSet>]>,
    networks_mask: u8,
    ports: Box<[(u16, u16)]>,
    reject_delay_secs: Option<(u64, u64)>,
}

#[derive(Clone, Debug)]
struct ExtendedEgressFilter {
    rules: Box<[ExtendedEgressRule]>,
    nat64_prefixes: Box<[Nat64Prefix]>,
    deny_non_global: bool,
    default_allow: bool,
    reject_delay_secs: (u64, u64),
}

type EgressRegistryMap = HashMap<usize, (Weak<EgressFilter>, Arc<ExtendedEgressFilter>)>;

fn registry() -> &'static Mutex<EgressRegistryMap> {
    static REGISTRY: OnceLock<Mutex<EgressRegistryMap>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_extended(filter: &Arc<EgressFilter>, extended: ExtendedEgressFilter) {
    let mut guard = registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|_, (weak, _)| weak.strong_count() > 0);
    guard.insert(
        Arc::as_ptr(filter) as usize,
        (Arc::downgrade(filter), Arc::new(extended)),
    );
}

fn lookup_extended(filter: &Arc<EgressFilter>) -> Option<Arc<ExtendedEgressFilter>> {
    let key = Arc::as_ptr(filter) as usize;
    let guard = registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .get(&key)
        .and_then(|(weak, ext)| {
            weak.upgrade()
                .is_some_and(|upgraded| Arc::ptr_eq(&upgraded, filter))
                .then(|| Arc::clone(ext))
        })
}

pub(super) fn parse(
    mut object: JsonObject,
    outbound_tag: &str,
    sets: &mut RuleSets,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Arc<EgressFilter>, ConfigError> {
    let default_allow = optional_string(&mut object, "defaultAction")?
        .map(|value| action(&value, &object.field_path("defaultAction")))
        .transpose()?
        .unwrap_or(true);
    let deny_non_global = optional_bool(&mut object, "denyPrivateIp")?.unwrap_or(false);
    let nat64_prefixes = take_nat64_prefixes(&mut object)?;
    let reject_delay_secs = parse_reject_delay_secs(&mut object)?.unwrap_or((0, 0));
    let path = object.field_path("rules");
    let raw_rules = take_array(&mut object, "rules")?;
    let mut core_rules = Vec::with_capacity(raw_rules.len());
    let mut ext_rules = Vec::with_capacity(raw_rules.len());
    for (index, value) in raw_rules.into_iter().enumerate() {
        let (core_rule, ext_rule) = rule(value, format!("{path}[{index}]"), outbound_tag, sets, warnings)?;
        if let Some(core_rule) = core_rule {
            core_rules.push(core_rule);
        }
        ext_rules.push(ext_rule);
    }
    object.finish()?;
    let core_filter = Arc::new(EgressFilter {
        rules: core_rules.into_boxed_slice(),
        nat64_prefixes: nat64_prefixes.clone(),
        deny_non_global,
        default_allow,
    });
    register_extended(
        &core_filter,
        ExtendedEgressFilter {
            rules: ext_rules.into_boxed_slice(),
            nat64_prefixes,
            deny_non_global,
            default_allow,
            reject_delay_secs,
        },
    );
    Ok(core_filter)
}

fn parse_reject_delay_secs(object: &mut JsonObject) -> Result<Option<(u64, u64)>, ConfigError> {
    let Some(value) = object.take_exact("rejectDelaySecs") else {
        return Ok(None);
    };
    let path = object.field_path("rejectDelaySecs");
    match value {
        Value::Object(_) => {
            let mut sub = JsonObject::from_value(value, path.clone())?;
            let min_path = sub.field_path("min");
            let min_val = sub.take_exact("min").ok_or_else(|| missing(&sub, "min"))?;
            let min = integer(&min_path, &min_val)?;
            let max_path = sub.field_path("max");
            let max_val = sub.take_exact("max").ok_or_else(|| missing(&sub, "max"))?;
            let max = integer(&max_path, &max_val)?;
            sub.finish()?;
            if min > max {
                return Err(invalid(&path, "rejectDelaySecs min must be <= max"));
            }
            Ok(Some((min, max)))
        }
        Value::Number(_) => {
            let secs = integer(&path, &value)?;
            Ok(Some((secs, secs)))
        }
        _ => Err(wrong_type(
            &path,
            "non-negative integer or {\"min\", \"max\"} object",
        )),
    }
}

fn take_nat64_prefixes(object: &mut JsonObject) -> Result<Box<[Nat64Prefix]>, ConfigError> {
    let Some(value) = object.take_exact("nat64Prefixes") else {
        return Ok(Box::new([]));
    };
    let path = object.field_path("nat64Prefixes");
    let entries = nonempty_array(value, &path)?;
    let mut prefixes = Vec::with_capacity(entries.len());
    for (index, value) in entries.into_iter().enumerate() {
        let path = format!("{path}[{index}]");
        let text = string(value, &path)?;
        let prefix = text
            .split_once('/')
            .and_then(|(network, length)| {
                network
                    .parse::<Ipv6Addr>()
                    .ok()
                    .zip(length.parse::<u8>().ok())
            })
            .and_then(|(network, length)| Nat64Prefix::new(network, length))
            .ok_or_else(|| invalid(&path, "invalid or reserved NAT64 IPv6 prefix"))?;
        if prefixes.iter().any(|other| prefix.overlaps(*other)) {
            return Err(invalid(&path, "NAT64 prefixes must not overlap"));
        }
        prefixes.push(prefix);
    }
    Ok(prefixes.into_boxed_slice())
}

fn rule(
    value: Value,
    path: String,
    outbound_tag: &str,
    sets: &mut RuleSets,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(Option<EgressRule>, ExtendedEgressRule), ConfigError> {
    let mut object = JsonObject::from_value(value, path)?;
    let allow = action(
        &required_string(&mut object, "action")?,
        &object.field_path("action"),
    )?;
    let direction = if allow {
        SafetyDirection::Allow
    } else {
        SafetyDirection::Deny
    };
    let private_ip = optional_bool(&mut object, "privateIp")?;
    let ips = entries(&mut object, "ips", |value, path| {
        ip_interval(&string(value, path)?).ok_or_else(|| invalid(path, "invalid egress IP range"))
    })?;
    let rule_sets = entries(&mut object, "ruleSets", |value, path| {
        parse_egress_rule_set(value, path, outbound_tag, direction, sets, warnings)
    })?;

    let mut networks_mask = NET_ALL;
    let mut has_explicit_networks = false;
    let mut core_networks = Vec::new();
    if let Some(net_val) = object.take_exact("networks") {
        has_explicit_networks = true;
        networks_mask = 0;
        let net_path = object.field_path("networks");
        for (idx, item) in nonempty_array(net_val, &net_path)?.into_iter().enumerate() {
            let item_path = format!("{net_path}[{idx}]");
            let name = string(item, &item_path)?;
            let bit = match name.as_str() {
                "tcp" => {
                    core_networks.push(Network::Tcp);
                    NET_TCP
                }
                "udp" => {
                    core_networks.push(Network::Udp);
                    NET_UDP
                }
                "icmp" => NET_ICMP,
                _ => return Err(invalid(&item_path, "expected \"tcp\", \"udp\", or \"icmp\"")),
            };
            if (networks_mask & bit) != 0 {
                return Err(invalid(&net_path, "duplicate egress network"));
            }
            networks_mask |= bit;
        }
    }

    let raw_ports = entries(&mut object, "ports", egress_port_entry)?;
    let core_ports: Box<[PortRange]> = raw_ports.iter().map(|(pr, _)| *pr).collect();
    let ext_ports: Box<[(u16, u16)]> = raw_ports.iter().map(|(_, span)| *span).collect();
    let reject_delay_path = object.field_path("rejectDelaySecs");
    let reject_delay_secs = parse_reject_delay_secs(&mut object)?;
    if allow && reject_delay_secs.is_some() {
        return Err(invalid(
            &reject_delay_path,
            "rejectDelaySecs is only allowed when action is \"deny\"",
        ));
    }
    object.finish()?;

    let core_rule = if !has_explicit_networks || !core_networks.is_empty() {
        Some(EgressRule {
            allow,
            private_ip,
            ips: ips.clone(),
            rule_sets: rule_sets.clone(),
            networks: core_networks.into_boxed_slice(),
            ports: core_ports,
        })
    } else {
        None
    };

    Ok((
        core_rule,
        ExtendedEgressRule {
            allow,
            private_ip,
            ips,
            rule_sets,
            networks_mask,
            ports: ext_ports,
            reject_delay_secs,
        },
    ))
}

fn egress_port_entry(value: Value, path: &str) -> Result<(PortRange, (u16, u16)), ConfigError> {
    let span = match &value {
        Value::String(range) => {
            if let Some((start, end)) = range.split_once('-')
                && let (Ok(s), Ok(e)) = (start.parse::<u16>(), end.parse::<u16>())
            {
                (s, e)
            } else {
                (0, 0)
            }
        }
        _ => super::integer(path, &value)
            .ok()
            .and_then(|p| u16::try_from(p).ok())
            .map_or((0, 0), |p| (p, p)),
    };
    let core = port_range(value, path)?;
    Ok((core, span))
}

fn sample_delay_secs(range: (u64, u64)) -> Duration {
    let (min, max) = range;
    if max <= min {
        return Duration::from_secs(min);
    }
    let span = max - min;
    let entropy =
        std::collections::hash_map::RandomState::new().hash_one(Instant::now());
    let offset = if span == u64::MAX {
        entropy
    } else {
        entropy % (span + 1)
    };
    Duration::from_secs(min.saturating_add(offset))
}

fn classify_ip_private(
    nat64_prefixes: &[Nat64Prefix],
    canonical_ip: IpAddr,
) -> Result<bool, EgressDecision> {
    let probe = EgressFilter {
        rules: Box::new([]),
        nat64_prefixes: nat64_prefixes.to_vec().into_boxed_slice(),
        deny_non_global: true,
        default_allow: true,
    };
    match probe.check(Network::Tcp, SocketAddr::new(canonical_ip, 0)) {
        EgressDecision::InvalidNat64Format => Err(EgressDecision::InvalidNat64Format),
        EgressDecision::Denied => Ok(true),
        EgressDecision::Allow => Ok(false),
    }
}

fn evaluate_with_mask(
    filter: &Arc<EgressFilter>,
    ip: IpAddr,
    net_bit: u8,
    port: Option<u16>,
) -> (EgressDecision, Duration) {
    let canonical = ip.to_canonical();
    let Some(ext) = lookup_extended(filter) else {
        return match (net_bit, port) {
            (NET_TCP, Some(p)) => (
                filter.check(Network::Tcp, SocketAddr::new(canonical, p)),
                Duration::ZERO,
            ),
            (NET_UDP, Some(p)) => (
                filter.check(Network::Udp, SocketAddr::new(canonical, p)),
                Duration::ZERO,
            ),
            _ => {
                let private = match classify_ip_private(&filter.nat64_prefixes, canonical) {
                    Ok(v) => v,
                    Err(dec) => return (dec, Duration::ZERO),
                };
                for r in &filter.rules {
                    if r.private_ip.is_some_and(|e| e != private)
                        || (!r.ips.is_empty() && !r.ips.iter().any(|range| range.contains(canonical)))
                        || (!r.rule_sets.is_empty()
                            && !r.rule_sets.iter().any(|set| set.contains(canonical)))
                        || !r.networks.is_empty()
                        || !r.ports.is_empty()
                    {
                        continue;
                    }
                    let dec = if r.allow {
                        EgressDecision::Allow
                    } else {
                        EgressDecision::Denied
                    };
                    return (dec, Duration::ZERO);
                }
                let dec = if filter.default_allow && !(private && filter.deny_non_global) {
                    EgressDecision::Allow
                } else {
                    EgressDecision::Denied
                };
                (dec, Duration::ZERO)
            }
        };
    };

    let private = match classify_ip_private(&ext.nat64_prefixes, canonical) {
        Ok(v) => v,
        Err(dec) => return (dec, Duration::ZERO),
    };
    for rule in &ext.rules {
        if rule.private_ip.is_some_and(|expected| expected != private)
            || (!rule.ips.is_empty() && !rule.ips.iter().any(|range| range.contains(canonical)))
            || (!rule.rule_sets.is_empty()
                && !rule.rule_sets.iter().any(|set| set.contains(canonical)))
            || (rule.networks_mask & net_bit) == 0
            || (!rule.ports.is_empty()
                && port.is_none_or(|p| {
                    !rule
                        .ports
                        .iter()
                        .any(|&(from, to)| from <= p && p <= to)
                }))
        {
            continue;
        }
        return if rule.allow {
            (EgressDecision::Allow, Duration::ZERO)
        } else {
            (
                EgressDecision::Denied,
                sample_delay_secs(rule.reject_delay_secs.unwrap_or(ext.reject_delay_secs)),
            )
        };
    }
    if ext.default_allow && !(private && ext.deny_non_global) {
        (EgressDecision::Allow, Duration::ZERO)
    } else {
        (
            EgressDecision::Denied,
            sample_delay_secs(ext.reject_delay_secs),
        )
    }
}

pub(super) fn evaluate_tcp(
    filter: &Arc<EgressFilter>,
    ip: IpAddr,
    port: u16,
) -> (EgressDecision, Duration) {
    evaluate_with_mask(filter, ip, NET_TCP, Some(port))
}

pub(super) fn evaluate_udp(
    filter: &Arc<EgressFilter>,
    ip: IpAddr,
    port: u16,
) -> (EgressDecision, Duration) {
    evaluate_with_mask(filter, ip, NET_UDP, Some(port))
}

pub(super) fn evaluate_icmp(filter: &Arc<EgressFilter>, ip: IpAddr) -> (EgressDecision, Duration) {
    evaluate_with_mask(filter, ip, NET_ICMP, None)
}

fn parse_egress_rule_set(
    value: Value,
    path: &str,
    outbound_tag: &str,
    direction: SafetyDirection,
    sets: &mut RuleSets,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Arc<LiveIpSet>, ConfigError> {
    let (reference, tag, rule_set_path) = if value.is_object() {
        let mut reference = JsonObject::from_value(value, path.to_owned())?;
        let tag = required_string(&mut reference, "ruleSet")?;
        let ref_path = reference.field_path("ruleSet");
        (reference, tag, ref_path)
    } else {
        let tag = string(value, path)?;
        let empty = JsonObject::from_value(Value::Object(Map::new()), path.to_owned())?;
        (empty, tag, path.to_owned())
    };
    sets.register_safety_consumer(
        reference,
        super::rules::SafetyConsumerSpec {
            tag,
            rule_set_path: &rule_set_path,
            direction,
            ref_identity: path.to_owned(),
            outbound_tag: Some(outbound_tag.to_owned()),
        },
        warnings,
    )
}

fn entries<T>(
    object: &mut JsonObject,
    field: &str,
    parse: impl FnMut(Value, &str) -> Result<T, ConfigError>,
) -> Result<Box<[T]>, ConfigError> {
    let path = object.field_path(field);
    object
        .take_exact(field)
        .map(|value| array_entries(value, &path, parse))
        .transpose()
        .map(Option::unwrap_or_default)
}

fn action(value: &str, path: &str) -> Result<bool, ConfigError> {
    match value {
        "allow" => Ok(true),
        "deny" => Ok(false),
        _ => Err(invalid(path, "expected allow or deny")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_native_config_json;
    use serde_json::json;
    use std::net::Ipv4Addr;

    #[test]
    fn egress_reject_delay_and_icmp_networks_contract() {
        let cfg = parse_native_config_json(
            &json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "s-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 1080},
                    "settings": {"udpRelay": false}
                }],
                "outbound": [{
                    "tag": "direct",
                    "protocol": "direct",
                    "settings": {
                        "egressFilter": {
                            "defaultAction": "deny",
                            "rejectDelaySecs": {"min": 1, "max": 2},
                            "nat64Prefixes": ["64:ff9b:1::/48"],
                            "rules": [
                                {"action": "deny", "ports": [80], "rejectDelaySecs": 5},
                                {"action": "deny", "networks": ["icmp"], "ips": ["8.8.8.8/32"], "rejectDelaySecs": 3},
                                {"action": "allow", "ips": ["1.1.1.1/32"]}
                            ]
                        }
                    }
                }],
                "route": {"final": "direct"}
            })
            .to_string(),
        )
        .unwrap();

        let filter = cfg.outbounds()[0].egress_filter().unwrap();

        // Rule 0 (port 80) denies TCP 80 with 5s, but ports never matches ICMP!
        assert_eq!(
            evaluate_tcp(filter, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80),
            (EgressDecision::Denied, Duration::from_secs(5))
        );
        assert_eq!(
            evaluate_icmp(filter, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            (EgressDecision::Allow, Duration::ZERO)
        );

        // Rule 1 matches ICMP 8.8.8.8 only (not UDP 8.8.8.8:443 -> defaultAction deny 1..=2s).
        assert_eq!(
            evaluate_icmp(filter, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            (EgressDecision::Denied, Duration::from_secs(3))
        );
        let (udp_dec, udp_delay) = evaluate_udp(filter, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443);
        assert_eq!(udp_dec, EgressDecision::Denied);
        assert!(udp_delay >= Duration::from_secs(1) && udp_delay <= Duration::from_secs(2));

        // Invalid NAT64 format returns zero delay regardless of rejectDelaySecs.
        assert_eq!(
            evaluate_tcp(filter, "64:ff9b:1:808:808::1".parse().unwrap(), 443),
            (EgressDecision::InvalidNat64Format, Duration::ZERO)
        );

        // Invalid configs: allow rule with rejectDelaySecs & min > max & empty networks.
        for bad in [
            json!({"defaultAction": "allow", "rules": [{"action": "allow", "rejectDelaySecs": 1}]}),
            json!({"rejectDelaySecs": {"min": 3, "max": 1}}),
            json!({"rules": [{"action": "deny", "networks": []}]}),
        ] {
            let res = parse_native_config_json(
                &json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{"tag": "s-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
                    "outbound": [{"tag": "d", "protocol": "direct", "settings": {"egressFilter": bad}}],
                    "route": {"final": "d"}
                })
                .to_string(),
            );
            assert!(res.is_err());
        }
    }
}
