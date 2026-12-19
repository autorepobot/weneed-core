// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Rule condition AST parsers (`when`), matchers, IP/port/UID ranges, and dial/transport transforms.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use serde_json::Value;
use weneed_routing_core::{
    Condition, DnsRecordSection, DomainName, DomainPattern, DomainRegex, DscpRange, Host,
    HostNetworkType, HttpAttrRule, InboundProtocol, InboundUserRule, InclusiveRangeU64,
    InclusiveRangeU8, InterfaceAddressRule, IpInterval, Network, NetworkInterfaceAddressRule,
    NetworkSelectionPlan, NetworkSelectionStrategy, PortRange, RouteModeMatcher, RouteModeState,
    RouteNetwork, SniffProtocol, StaticRouteEnvGates, TcpFragmentMode, TcpFragmentPlan,
    TimeWindowRule, TlsSpoofMethod, TlsSpoofPlan, UdpNoiseApplyTo, UdpNoisePacketPlan,
    UdpNoisePayloadKind, UdpNoisePlan, UidRange, format_mac_address, parse_mac_address,
};

use super::RuleSets;
use super::super::tun::TunHostPlatform;
use super::super::{
    integer, invalid, missing, optional_bool, optional_string, required, required_string,
    wrong_type,
};
use crate::handler::DirectDialSources;
use crate::json::{JsonObject, field_path};
use crate::{ConfigError, ConfigErrorKind, ConfigWarning};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::native) enum Context {
    Route,
    Dns,
    Set,
}

#[derive(Clone, Copy)]
pub(in crate::native) struct InboundRuleContext<'a> {
    pub(in crate::native) tags: &'a [&'a str],
    pub(in crate::native) disabled_inbound_tags: &'a [&'a str],
    pub(in crate::native) non_terminal_inbound_tags: &'a [&'a str],
    pub(in crate::native) route_id_enabled: bool,
    pub(in crate::native) route_modes: Option<&'a Arc<RouteModeState>>,
    pub(in crate::native) preferred_by_resolvers: &'a [(&'a str, bool)],
}

impl InboundRuleContext<'_> {
    pub(in crate::native) const fn empty() -> Self {
        Self {
            tags: &[],
            disabled_inbound_tags: &[],
            non_terminal_inbound_tags: &[],
            route_id_enabled: false,
            route_modes: None,
            preferred_by_resolvers: &[],
        }
    }
}

pub(in crate::native) fn warn_unreachable_inbounds(
    condition: &Condition,
    inbounds: InboundRuleContext<'_>,
    path: &str,
    warnings: &mut Vec<ConfigWarning>,
) {
    if inbounds.disabled_inbound_tags.is_empty() && inbounds.non_terminal_inbound_tags.is_empty() {
        return;
    }
    match condition {
        Condition::Inbound(tags) => {
            for tag in tags {
                if inbounds.disabled_inbound_tags.contains(&tag.as_ref()) {
                    warnings.push(ConfigWarning {
                        path: path.to_owned(),
                        message: format!(
                            "rule references endpoint {tag:?} which has acceptInbound: false and never matches inbound rules"
                        )
                        .into(),
                    });
                } else if inbounds.non_terminal_inbound_tags.contains(&tag.as_ref()) {
                    warnings.push(ConfigWarning {
                        path: path.to_owned(),
                        message: format!(
                            "rule references inbound {tag:?} which delegates via detour or sniRouter and never reaches route/dns directly"
                        )
                        .into(),
                    });
                }
            }
        }
        Condition::Not(inner) => warn_unreachable_inbounds(inner, inbounds, path, warnings),
        Condition::All(children) | Condition::Any(children) => {
            for child in children {
                warn_unreachable_inbounds(child, inbounds, path, warnings);
            }
        }
        Condition::RuleSets(children) => {
            for child in children {
                warn_unreachable_inbounds(child, inbounds, path, warnings);
            }
        }
        _ => {}
    }
}

pub(in crate::native) fn parse_when(
    object: &mut JsonObject,
    sets: &mut RuleSets,
    context: Context,
    inbounds: InboundRuleContext<'_>,
) -> Result<Option<Condition>, ConfigError> {
    let path = object.field_path("when");
    object
        .take_exact("when")
        .map(|value| parse_condition(value, &path, 1, Some(sets), context, inbounds))
        .transpose()
}

enum Logic {
    All,
    Any,
    Not,
}

enum ConditionTask {
    Parse {
        value: Value,
        path: String,
        depth: u8,
    },
    Join(Logic, usize),
}

pub(super) fn parse_condition(
    value: Value,
    path: &str,
    depth: u8,
    mut sets: Option<&mut RuleSets>,
    context: Context,
    inbounds: InboundRuleContext<'_>,
) -> Result<Condition, ConfigError> {
    let mut tasks = vec![ConditionTask::Parse {
        value,
        path: path.to_owned(),
        depth,
    }];
    let mut conditions = Vec::new();
    while let Some(task) = tasks.pop() {
        match task {
            ConditionTask::Join(Logic::Not, _) => {
                let child = conditions
                    .pop()
                    .ok_or_else(|| invalid(path, "missing compiled child for not condition"))?;
                conditions.push(Condition::Not(Box::new(child)));
            }
            ConditionTask::Join(logic, count) => {
                let children = conditions
                    .split_off(conditions.len().saturating_sub(count))
                    .into_boxed_slice();
                conditions.push(match logic {
                    Logic::All => Condition::All(children),
                    Logic::Any => Condition::Any(children),
                    Logic::Not => unreachable!("not uses a single child"),
                });
            }
            ConditionTask::Parse { value, path, depth } => {
                if depth > 100 {
                    return Err(invalid(&path, "condition tree exceeds 100 levels"));
                }
                let (key, value) =
                    JsonObject::from_value(value, path.clone())?.into_single_field()?;
                let path = field_path(&path, &key);
                match key.as_str() {
                    "all" | "any" => {
                        let children = nonempty_array(value, &path)?;
                        let logic = if key == "all" { Logic::All } else { Logic::Any };
                        tasks.push(ConditionTask::Join(logic, children.len()));
                        for (index, value) in children.into_iter().enumerate().rev() {
                            tasks.push(ConditionTask::Parse {
                                value,
                                path: format!("{path}[{index}]"),
                                depth: depth + 1,
                            });
                        }
                    }
                    "not" => {
                        tasks.push(ConditionTask::Join(Logic::Not, 1));
                        tasks.push(ConditionTask::Parse {
                            value,
                            path,
                            depth: depth + 1,
                        });
                    }
                    _ => conditions.push(parse_condition_leaf(
                        key,
                        value,
                        path,
                        sets.as_deref_mut(),
                        context,
                        inbounds,
                    )?),
                }
            }
        }
    }
    conditions
        .pop()
        .ok_or_else(|| invalid(path, "missing compiled condition tree"))
}

#[allow(
    clippy::too_many_lines,
    reason = "parses all leaf predicate keys across Route, Dns, and Set condition contexts"
)]
fn parse_condition_leaf(
    key: String,
    value: Value,
    path: String,
    sets: Option<&mut RuleSets>,
    context: Context,
    inbounds: InboundRuleContext<'_>,
) -> Result<Condition, ConfigError> {
    let condition = match (key.as_str(), context) {
        ("domain" | "domainSuffix" | "domainKeyword", _) => {
            Condition::Domain(array_entries(value, &path, |value, path| {
                let value = string(value, path)?;
                let result = match key.as_str() {
                    "domain" => DomainPattern::full(matcher_domain(&value, path, context)?),
                    "domainSuffix" => {
                        DomainPattern::suffix(matcher_domain(&value, path, context)?)
                    }
                    _ => DomainPattern::substring(value),
                };
                result.map_err(|_| invalid(path, "invalid domain matcher"))
            })?)
        }
        ("domainRegex", _) => {
            Condition::DomainRegex(array_entries(value, &path, |value, path| {
                DomainRegex::new(&string(value, path)?)
                    .map_err(|_| invalid(path, "invalid or oversized domain regex"))
            })?)
        }
        ("dstIp", Context::Route) | ("ip", Context::Set) => {
            Condition::TargetIp(array_entries(value, &path, |value, path| {
                ip_interval(&string(value, path)?)
                    .ok_or_else(|| invalid(path, "invalid IP interval"))
            })?)
        }
        ("srcIp", Context::Route | Context::Dns) => {
            Condition::SourceIp(array_entries(value, &path, |value, path| {
                ip_interval(&string(value, path)?)
                    .ok_or_else(|| invalid(path, "invalid source IP interval"))
            })?)
        }
        ("dstIpIsPrivate", Context::Route) => Condition::TargetIpIsPrivate(
            value
                .as_bool()
                .ok_or_else(|| wrong_type(&path, "boolean"))?,
        ),
        ("srcIpIsPrivate", Context::Route | Context::Dns) => Condition::SourceIpIsPrivate(
            value.as_bool().ok_or_else(|| wrong_type(&path, "boolean"))?,
        ),
        ("dstPort", Context::Route | Context::Dns | Context::Set) => {
            Condition::TargetPort(array_entries(value, &path, port_range)?)
        }
        ("srcPort", Context::Route | Context::Dns | Context::Set) => {
            Condition::SourcePort(array_entries(value, &path, port_range)?)
        }
        ("inbound", Context::Route | Context::Dns) => {
            Condition::Inbound(array_entries(value, &path, |value, path| {
                let tag = string(value, path)?;
                if !inbounds.tags.contains(&tag.as_str()) {
                    return Err(invalid(path, "inbound tag does not exist"));
                }
                Ok(tag.into_boxed_str())
            })?)
        }
        ("mode", Context::Route | Context::Dns) => {
            let Some(mode_state) = inbounds.route_modes else {
                return Err(invalid(&path, "when.mode requires route.modes to be configured"));
            };
            let mut indices = Vec::new();
            for (idx, item) in nonempty_array(value, &path)?.into_iter().enumerate() {
                let item_path = format!("{path}[{idx}]");
                let name = string(item, &item_path)?;
                let Some(mode_idx) = mode_state.find_index(&name) else {
                    return Err(invalid(&item_path, "unknown route mode name"));
                };
                if indices.contains(&mode_idx) {
                    return Err(invalid(&item_path, "duplicate route mode in when.mode"));
                }
                indices.push(mode_idx);
            }
            Condition::Mode(RouteModeMatcher::new(
                Arc::clone(mode_state),
                indices.into_boxed_slice(),
            ))
        }
        ("localOs", Context::Route | Context::Dns | Context::Set) => {
            const CURRENT_OS: &str = if cfg!(target_os = "android") {
                "android"
            } else if cfg!(target_os = "ios") {
                "ios"
            } else if cfg!(target_os = "linux") {
                "linux"
            } else if cfg!(target_os = "windows") {
                "windows"
            } else if cfg!(target_os = "macos") {
                "macos"
            } else if cfg!(target_os = "freebsd") {
                "freebsd"
            } else {
                "unknown"
            };
            let mut seen = Vec::new();
            for (idx, item) in nonempty_array(value, &path)?.into_iter().enumerate() {
                let item_path = format!("{path}[{idx}]");
                let os_name = string(item, &item_path)?;
                if !matches!(
                    os_name.as_str(),
                    "linux" | "windows" | "macos" | "android" | "ios" | "freebsd"
                ) {
                    return Err(invalid(
                        &item_path,
                        "localOs entries must be linux, windows, macos, android, ios or freebsd",
                    ));
                }
                if seen.iter().any(|existing: &String| existing == &os_name) {
                    return Err(invalid(&item_path, "duplicate OS in when.localOs"));
                }
                seen.push(os_name);
            }
            Condition::Constant(seen.iter().any(|os| os == CURRENT_OS))
        }
        ("inboundProtocol", Context::Route | Context::Dns) => {
            Condition::InboundProtocol(array_entries(value, &path, |value, path| {
                match value.as_str() {
                    Some("http") => Ok(InboundProtocol::Http),
                    Some("socks") => Ok(InboundProtocol::Socks),
                    Some("mixed") => Ok(InboundProtocol::Mixed),
                    Some("vless") => Ok(InboundProtocol::Vless),
                    Some("vmess") => Ok(InboundProtocol::Vmess),
                    Some("anytls") => Ok(InboundProtocol::AnyTls),
                    Some("hysteria2") => Ok(InboundProtocol::Hysteria2),
                    Some("tuic") => Ok(InboundProtocol::Tuic),
                    Some("nowhere") => Ok(InboundProtocol::Nowhere),
                    Some("nowhereEgress") => Ok(InboundProtocol::NowhereEgress),
                    Some("trojan") => Ok(InboundProtocol::Trojan),
                    Some("shadowsocks") => Ok(InboundProtocol::Shadowsocks),
                    Some("vlessReverse") => Ok(InboundProtocol::VlessReverse),
                    Some("direct") => Ok(InboundProtocol::Direct),
                    Some("dns") if matches!(context, Context::Dns) => Ok(InboundProtocol::Dns),
                    Some("redirect") => Ok(InboundProtocol::Redirect),
                    Some("tproxy") => Ok(InboundProtocol::Tproxy),
                    Some("tun") => Ok(InboundProtocol::Tun),
                    Some("wireguard") => Ok(InboundProtocol::Wireguard),
                    _ => Err(invalid(path, "unknown inbound protocol")),
                }
            })?)
        }
        ("inboundUser", Context::Route | Context::Dns) => {
            Condition::InboundUser(array_entries(value, &path, |value, entry_path| {
                let name = string(value, entry_path)?;
                let uuid = (name.len() == 36)
                    .then(|| super::super::vless::decode_uuid(&name))
                    .flatten();
                Ok(InboundUserRule::new(name, uuid))
            })?)
        }
        ("inboundRouteId", Context::Route | Context::Dns) => {
            Condition::InboundRouteId(array_entries(value, &path, route_id_range)?)
        }
        ("network", Context::Dns) => {
            Condition::Network(array_entries(value, &path, |value, path| {
                match value.as_str() {
                    Some("tcp") => Ok(Network::Tcp),
                    Some("udp") => Ok(Network::Udp),
                    _ => Err(invalid(path, "expected network tcp or udp")),
                }
            })?)
        }
        ("network", Context::Route | Context::Set) => {
            Condition::RouteNetwork(array_entries(value, &path, |value, path| {
                match value.as_str() {
                    Some("tcp") => Ok(RouteNetwork::Tcp),
                    Some("udp") => Ok(RouteNetwork::Udp),
                    Some("icmp") => Ok(RouteNetwork::Icmp),
                    _ => Err(invalid(path, "expected network tcp, udp, or icmp")),
                }
            })?)
        }
        ("processName", Context::Route | Context::Dns | Context::Set) => Condition::ProcessName(
            array_entries(value, &path, |v, p| Ok(string(v, p)?.into_boxed_str()))?,
        ),
        ("processNameRegex", Context::Route | Context::Dns | Context::Set) => {
            Condition::ProcessNameRegex(array_entries(value, &path, |v, p| {
                DomainRegex::new_with_case(&string(v, p)?, cfg!(windows))
                    .map_err(|_| invalid(p, "invalid or oversized processNameRegex"))
            })?)
        }
        ("processPath", Context::Route | Context::Dns | Context::Set) => Condition::ProcessPath(
            array_entries(value, &path, |v, p| Ok(string(v, p)?.into_boxed_str()))?,
        ),
        ("processPathRegex", Context::Route | Context::Dns | Context::Set) => {
            Condition::ProcessPathRegex(array_entries(value, &path, |v, p| {
                DomainRegex::new_with_case(&string(v, p)?, cfg!(windows))
                    .map_err(|_| invalid(p, "invalid or oversized processPathRegex"))
            })?)
        }
        ("packageName", Context::Route | Context::Dns | Context::Set) => Condition::PackageName(
            array_entries(value, &path, |v, p| Ok(string(v, p)?.into_boxed_str()))?,
        ),
        ("packageNameRegex", Context::Route | Context::Dns | Context::Set) => {
            Condition::PackageNameRegex(array_entries(value, &path, |v, p| {
                DomainRegex::new(&string(v, p)?)
                    .map_err(|_| invalid(p, "invalid or oversized packageNameRegex"))
            })?)
        }
        ("osUser", Context::Route | Context::Dns | Context::Set) => Condition::OsUser(
            array_entries(value, &path, |v, p| Ok(string(v, p)?.into_boxed_str()))?,
        ),
        ("osUid", Context::Route | Context::Dns | Context::Set) => {
            Condition::OsUid(array_entries(value, &path, uid_range)?)
        }
        ("queryType", Context::Dns | Context::Set) => {
            Condition::DnsQueryType(array_entries(value, &path, super::super::dns_query_type::parse)?)
        }
        ("protocol", Context::Route | Context::Dns | Context::Set) => {
            Condition::Protocol(parse_sniff_protocols(value, &path)?)
        }
        ("client", Context::Route | Context::Set) => {
            Condition::Client(parse_lowercase_unique_strings(value, &path)?)
        }
        ("dscp", Context::Route | Context::Set) => {
            Condition::Dscp(array_entries(value, &path, parse_dscp_range)?)
        }
        ("httpAttrs", Context::Route) => {
            let rules = parse_http_attrs(value, &path)?;
            if let Some(sets) = sets {
                sets.shared_route_env.set_static_gates(StaticRouteEnvGates {
                    http_attrs: true,
                    ..StaticRouteEnvGates::default()
                });
            }
            Condition::HttpAttrs(rules)
        }
        ("localIp", Context::Route) => {
            Condition::LocalIp(array_entries(value, &path, |v, p| {
                ip_interval(&string(v, p)?).ok_or_else(|| invalid(p, "invalid local IP interval"))
            })?)
        }
        ("localPort", Context::Route) => {
            Condition::LocalPort(array_entries(value, &path, port_range)?)
        }
        ("sourceMacAddress", Context::Route | Context::Dns | Context::Set) => {
            if let Some(sets) = sets {
                sets.shared_route_env.set_static_gates(StaticRouteEnvGates {
                    route_neighbor: matches!(context, Context::Route),
                    dns_neighbor: matches!(context, Context::Dns),
                    ..StaticRouteEnvGates::default()
                });
            }
            Condition::SourceMacAddress(array_entries(value, &path, parse_strict_mac)?)
        }
        ("sourceHostname", Context::Route | Context::Dns | Context::Set) => {
            if let Some(sets) = sets {
                sets.shared_route_env.set_static_gates(StaticRouteEnvGates {
                    route_neighbor: matches!(context, Context::Route),
                    dns_neighbor: matches!(context, Context::Dns),
                    ..StaticRouteEnvGates::default()
                });
            }
            Condition::SourceHostname(parse_hostnames(value, &path)?)
        }
        ("timeWindow", Context::Route) => {
            let sets = sets.ok_or_else(|| invalid(&path, "missing route compilation context"))?;
            let windows = array_entries(value, &path, |value, path| {
                parse_time_window_rule(value, path, &mut sets.time_zones)
            })?;
            if windows.iter().any(|window| {
                matches!(window.timezone, weneed_routing_core::TimeZoneSpec::Local)
            }) {
                sets.shared_route_env.require_local_time();
            }
            Condition::TimeWindow(windows)
        }
        ("networkType", Context::Route | Context::Dns | Context::Set) => {
            Condition::NetworkType(parse_host_network_types(value, &path)?)
        }
        ("wifiSsid", Context::Route | Context::Dns | Context::Set) => Condition::WifiSsid(
            array_entries(value, &path, |v, p| Ok(string(v, p)?.into_boxed_str()))?,
        ),
        ("wifiBssid", Context::Route | Context::Dns | Context::Set) => Condition::WifiBssid(
            array_entries(value, &path, |v, p| {
                Ok(format_mac_address(parse_strict_mac(v, p)?).into_boxed_str())
            })?,
        ),
        ("networkIsExpensive", Context::Route | Context::Dns | Context::Set) => {
            Condition::NetworkIsExpensive(
                value
                    .as_bool()
                    .ok_or_else(|| wrong_type(&path, "boolean"))?,
            )
        }
        ("networkIsConstrained", Context::Route | Context::Dns | Context::Set) => {
            Condition::NetworkIsConstrained(
                value
                    .as_bool()
                    .ok_or_else(|| wrong_type(&path, "boolean"))?,
            )
        }
        ("defaultInterfaceAddress", Context::Route | Context::Dns | Context::Set) => {
            Condition::DefaultInterfaceAddress(array_entries(value, &path, |v, p| {
                ip_interval(&string(v, p)?)
                    .ok_or_else(|| invalid(p, "invalid interface IP interval"))
            })?)
        }
        ("networkInterfaceAddress", Context::Route | Context::Dns | Context::Set) => {
            Condition::NetworkInterfaceAddress(parse_network_interface_address(value, &path)?)
        }
        ("interfaceAddress", Context::Route | Context::Dns | Context::Set) => {
            Condition::InterfaceAddress(parse_interface_address(value, &path)?)
        }
        ("queryClientSubnet", Context::Dns) => {
            Condition::DnsQueryClientSubnet(array_entries(value, &path, |value, path| {
                super::super::dns::subnet(&string(value, path)?, path)
            })?)
        }
        ("queryDnssec", Context::Dns) => Condition::DnsQueryDnssec(
            value.as_bool().ok_or_else(|| wrong_type(&path, "boolean"))?,
        ),
        ("preferredBy", Context::Dns) => {
            let mut indices = Vec::new();
            for (idx, item) in nonempty_array(value, &path)?.into_iter().enumerate() {
                let item_path = format!("{path}[{idx}]");
                let tag = string(item, &item_path)?;
                let Some((resolver_idx, supported)) = inbounds
                    .preferred_by_resolvers
                    .iter()
                    .enumerate()
                    .find_map(|(i, &(cand, ok))| (cand == tag).then_some((i, ok)))
                else {
                    return Err(invalid(&item_path, "preferredBy resolver tag does not exist"));
                };
                if !supported {
                    return Err(invalid(
                        &item_path,
                        "preferredBy only supports hosts, system, mdns, and resolved resolvers",
                    ));
                }
                if indices.contains(&resolver_idx) {
                    return Err(invalid(&item_path, "duplicate resolver tag in preferredBy"));
                }
                indices.push(resolver_idx);
            }
            Condition::DnsPreferredBy(indices.into_boxed_slice())
        }
        ("responseIp", Context::Dns) => {
            Condition::DnsResponseIp(array_entries(value, &path, |value, path| {
                ip_interval(&string(value, path)?)
                    .ok_or_else(|| invalid(path, "invalid response IP interval"))
            })?)
        }
        ("responseIpIsPrivate", Context::Dns) => Condition::DnsResponseIpIsPrivate(
            value.as_bool().ok_or_else(|| wrong_type(&path, "boolean"))?,
        ),
        ("responseRcode", Context::Dns) => Condition::DnsResponseRcode(array_entries(
            value,
            &path,
            super::super::dns_predefined::rcode,
        )?),
        ("responseHasAnswer", Context::Dns) => Condition::DnsResponseHasAnswer(
            value.as_bool().ok_or_else(|| wrong_type(&path, "boolean"))?,
        ),
        ("responseAnswer" | "responseNs" | "responseExtra", Context::Dns) => {
            let section = match key.as_str() {
                "responseAnswer" => DnsRecordSection::Answer,
                "responseNs" => DnsRecordSection::Authority,
                _ => DnsRecordSection::Additional,
            };
            Condition::DnsResponseRecords {
                section,
                records: array_entries(value, &path, super::super::dns_predefined::parse_record)?,
            }
        }
        ("ipVersion", Context::Route | Context::Dns) => {
            let mut ipv4 = false;
            let mut ipv6 = false;
            for value in nonempty_array(value, &path)? {
                match value.as_u64() {
                    Some(4) if !ipv4 => ipv4 = true,
                    Some(6) if !ipv6 => ipv6 = true,
                    _ => return Err(invalid(&path, "expected distinct IP versions 4 or 6")),
                }
            }
            if matches!(context, Context::Dns) {
                Condition::DnsQueryIpVersion { ipv4, ipv6 }
            } else {
                Condition::TargetIpVersion { ipv4, ipv6 }
            }
        }
        ("hasDomain", Context::Route) => Condition::HasDomain(
            value
                .as_bool()
                .ok_or_else(|| wrong_type(&path, "boolean"))?,
        ),
        ("inboundTargetType", Context::Route) => {
            let mut domain = false;
            let mut ip = false;
            for value in nonempty_array(value, &path)? {
                match value.as_str() {
                    Some("domain") if !domain => domain = true,
                    Some("ip") if !ip => ip = true,
                    _ => {
                        return Err(invalid(
                            &path,
                            "expected distinct inbound target types domain or ip",
                        ));
                    }
                }
            }
            Condition::InboundTargetType { domain, ip }
        }
        ("ruleSet" | "srcRuleSet", Context::Route | Context::Dns)
        | ("responseRuleSet", Context::Dns) => {
            let source = key == "srcRuleSet";
            let is_dns_rule_set = context == Context::Dns && key == "ruleSet";
            let sets = sets
                .ok_or_else(|| invalid(&path, "rule references require the shared rule sets"))?;
            let mut pure_ip_warn_paths = Vec::new();
            let referenced = array_entries(value, &path, |value, path| {
                let tag = string(value, path)?;
                let entry = sets
                    .sets
                    .get(&tag)
                    .ok_or_else(|| invalid(path, "rule set tag does not exist"))?;
                sets.used.insert(tag);
                if let Condition::Live(live) = entry.condition.as_ref() {
                    sets.shared_route_env.watch_live_rule_set(live);
                }
                if source && (!entry.condition.has_ip_predicate() || entry.domain_only) {
                    sets.source_without_ip.push(path.to_owned());
                }
                if is_dns_rule_set && entry.condition.has_only_ip_predicates_and_non_empty() {
                    pure_ip_warn_paths.push(path.to_owned());
                }
                Ok(Arc::clone(&entry.condition))
            })?;
            sets.dns_pure_ip_refs.extend(pure_ip_warn_paths);
            match key.as_str() {
                "srcRuleSet" => Condition::SourceRuleSets(referenced),
                "responseRuleSet" => Condition::DnsResponseRuleSets(referenced),
                _ => Condition::RuleSets(referenced),
            }
        }
        _ => {
            return Err(ConfigError::new(
                path,
                ConfigErrorKind::UnsupportedField { field: key },
            ));
        }
    };
    Ok(condition)
}

fn matcher_domain(value: &str, path: &str, context: Context) -> Result<String, ConfigError> {
    if matches!(context, Context::Dns | Context::Set) {
        if value == "." {
            return Ok(value.to_owned());
        }
        if value.contains('_') {
            let name = value.strip_suffix('.').unwrap_or(value);
            if name.len() <= 253
                && name.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                })
            {
                return Ok(name.to_ascii_lowercase());
            }
            return Err(invalid(path, "invalid DNS query name"));
        }
    }
    super::super::security::hostname(value, path)
}

fn parse_sniff_protocols(value: Value, path: &str) -> Result<Box<[SniffProtocol]>, ConfigError> {
    let mut out = Vec::new();
    for (idx, item) in nonempty_array(value, path)?.into_iter().enumerate() {
        let item_path = format!("{path}[{idx}]");
        let raw = string(item, &item_path)?;
        let Some(proto) = SniffProtocol::parse(&raw) else {
            return Err(invalid(&item_path, "unknown protocol in when.protocol"));
        };
        if out.contains(&proto) {
            return Err(invalid(&item_path, "duplicate protocol in when.protocol"));
        }
        out.push(proto);
    }
    Ok(out.into_boxed_slice())
}

fn parse_lowercase_unique_strings(value: Value, path: &str) -> Result<Box<[Box<str>]>, ConfigError> {
    let mut out: Vec<Box<str>> = Vec::new();
    for (idx, item) in nonempty_array(value, path)?.into_iter().enumerate() {
        let item_path = format!("{path}[{idx}]");
        let raw = string(item, &item_path)?;
        let norm = raw.to_ascii_lowercase();
        if out.iter().any(|existing| existing.as_ref() == norm) {
            return Err(invalid(&item_path, "duplicate entry in condition array"));
        }
        out.push(norm.into_boxed_str());
    }
    Ok(out.into_boxed_slice())
}

fn parse_dscp_range(value: Value, path: &str) -> Result<DscpRange, ConfigError> {
    if let Value::String(range) = value {
        let (start, end) = range
            .split_once('-')
            .ok_or_else(|| invalid(path, "expected closed DSCP interval start-end"))?;
        let parse_val = |s: &str| -> Option<u8> {
            (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse::<u8>().ok())
                .flatten()
        };
        return parse_val(start)
            .zip(parse_val(end))
            .and_then(|(s, e)| DscpRange::new(s, e))
            .ok_or_else(|| invalid(path, "DSCP range must satisfy 0 <= start <= end <= 63"));
    }
    let val = u8::try_from(integer(path, &value)?)
        .ok()
        .and_then(DscpRange::single)
        .ok_or_else(|| invalid(path, "DSCP value must be an integer in 0..=63"))?;
    Ok(val)
}

fn is_valid_http_attr_key(lower: &str) -> bool {
    if matches!(lower, ":method" | ":path") {
        return true;
    }
    !lower.is_empty()
        && !lower.starts_with(':')
        && lower.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn parse_http_attrs(value: Value, path: &str) -> Result<Box<[HttpAttrRule]>, ConfigError> {
    let (map_path, fields) = JsonObject::from_value(value, path.to_owned())?.into_fields();
    if fields.is_empty() {
        return Err(invalid(&map_path, "when.httpAttrs must not be empty"));
    }
    let mut seen_lower = HashSet::new();
    let mut rules = Vec::with_capacity(fields.len());
    for (raw_key, val) in fields {
        let key_path = field_path(&map_path, &raw_key);
        let lower = raw_key.to_ascii_lowercase();
        if !is_valid_http_attr_key(&lower) {
            return Err(invalid(&key_path, "invalid HTTP header key in when.httpAttrs"));
        }
        if !seen_lower.insert(lower.clone()) {
            return Err(invalid(
                &key_path,
                "duplicate HTTP header key in when.httpAttrs (keys are ASCII case-insensitive)",
            ));
        }
        let Value::String(pattern) = val else {
            return Err(wrong_type(&key_path, "regex string"));
        };
        let regex = DomainRegex::new(&pattern)
            .map_err(|_| invalid(&key_path, "invalid or oversized regex in when.httpAttrs"))?;
        rules.push((lower.into_boxed_str(), regex));
    }
    Ok(rules.into_boxed_slice())
}

fn parse_strict_mac(value: Value, path: &str) -> Result<[u8; 6], ConfigError> {
    let raw = string(value, path)?;
    if raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(invalid(path, "MAC address must not contain whitespace"));
    }
    parse_mac_address(&raw).ok_or_else(|| invalid(path, "invalid MAC/BSSID address"))
}

fn parse_hostnames(value: Value, path: &str) -> Result<Box<[Box<str>]>, ConfigError> {
    array_entries(value, path, |v, p| {
        let raw = string(v, p)?;
        if raw.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(invalid(p, "sourceHostname must not contain whitespace"));
        }
        let trimmed = raw.trim_end_matches('.');
        if trimmed.is_empty() {
            return Err(invalid(p, "sourceHostname must not be empty"));
        }
        Ok(trimmed.to_ascii_lowercase().into_boxed_str())
    })
}

fn parse_time_window_rule(
    value: Value,
    path: &str,
    database: &mut weneed_routing_core::TimeZoneDatabase,
) -> Result<TimeWindowRule, ConfigError> {
    let mut obj = JsonObject::from_value(value, path.to_owned())?;
    let days = if let Some(days_val) = obj.take_exact("days") {
        let days_path = obj.field_path("days");
        let parsed = nonempty_array(days_val, &days_path)?
            .into_iter()
            .enumerate()
            .map(|(i, item)| string(item, &format!("{days_path}[{i}]")))
            .collect::<Result<Vec<_>, _>>()?;
        Some(parsed)
    } else {
        None
    };
    let start = required_string(&mut obj, "start")?;
    let end = required_string(&mut obj, "end")?;
    let timezone = optional_string(&mut obj, "timezone")?;
    obj.finish()?;
    TimeWindowRule::parse_in(database, days.as_deref(), &start, &end, timezone.as_deref())
        .map_err(|_| {
            invalid(
                path,
                "invalid timeWindow (check days, distinct HH:MM bounds and timezone without right/ or posix/ prefixes)",
            )
        })
}

fn parse_host_network_types(
    value: Value,
    path: &str,
) -> Result<Box<[HostNetworkType]>, ConfigError> {
    let mut out = Vec::new();
    for (idx, item) in nonempty_array(value, path)?.into_iter().enumerate() {
        let item_path = format!("{path}[{idx}]");
        let raw = string(item, &item_path)?;
        let Some(net_type) = HostNetworkType::parse(&raw) else {
            return Err(invalid(
                &item_path,
                "networkType entries must be wifi, cellular, ethernet, or other",
            ));
        };
        if out.contains(&net_type) {
            return Err(invalid(&item_path, "duplicate entry in networkType"));
        }
        out.push(net_type);
    }
    Ok(out.into_boxed_slice())
}

fn parse_network_interface_address(
    value: Value,
    path: &str,
) -> Result<Box<[NetworkInterfaceAddressRule]>, ConfigError> {
    let (map_path, fields) = JsonObject::from_value(value, path.to_owned())?.into_fields();
    if fields.is_empty() {
        return Err(invalid(&map_path, "when.networkInterfaceAddress must not be empty"));
    }
    let mut out: Vec<NetworkInterfaceAddressRule> = Vec::with_capacity(fields.len());
    for (raw_type, raw_cidrs) in fields {
        let key_path = field_path(&map_path, &raw_type);
        let Some(net_type) = HostNetworkType::parse(&raw_type) else {
            return Err(invalid(
                &key_path,
                "networkInterfaceAddress keys must be wifi, cellular, ethernet, or other",
            ));
        };
        if out.iter().any(|(existing, _)| *existing == net_type) {
            return Err(invalid(&key_path, "duplicate networkType in networkInterfaceAddress"));
        }
        let cidrs = array_entries(raw_cidrs, &key_path, |v, p| {
            ip_interval(&string(v, p)?).ok_or_else(|| invalid(p, "invalid interface IP interval"))
        })?;
        out.push((net_type, cidrs));
    }
    Ok(out.into_boxed_slice())
}

fn parse_interface_address(
    value: Value,
    path: &str,
) -> Result<Box<[InterfaceAddressRule]>, ConfigError> {
    let (map_path, fields) = JsonObject::from_value(value, path.to_owned())?.into_fields();
    if fields.is_empty() {
        return Err(invalid(&map_path, "when.interfaceAddress must not be empty"));
    }
    let mut out: Vec<InterfaceAddressRule> = Vec::with_capacity(fields.len());
    for (iface_name, raw_cidrs) in fields {
        let key_path = field_path(&map_path, &iface_name);
        if iface_name.is_empty() {
            return Err(invalid(&key_path, "interfaceAddress key must not be empty"));
        }
        let cidrs = array_entries(raw_cidrs, &key_path, |v, p| {
            ip_interval(&string(v, p)?).ok_or_else(|| invalid(p, "invalid interface IP interval"))
        })?;
        out.push((iface_name.into_boxed_str(), cidrs));
    }
    Ok(out.into_boxed_slice())
}

pub(in crate::native) fn nonempty_array(value: Value, path: &str) -> Result<Vec<Value>, ConfigError> {
    let Value::Array(values) = value else {
        return Err(wrong_type(path, "non-empty array"));
    };
    if values.is_empty() {
        return Err(invalid(path, "array must not be empty"));
    }
    Ok(values)
}

pub(in crate::native) fn array_entries<T>(
    value: Value,
    path: &str,
    mut parse: impl FnMut(Value, &str) -> Result<T, ConfigError>,
) -> Result<Box<[T]>, ConfigError> {
    nonempty_array(value, path)?
        .into_iter()
        .enumerate()
        .map(|(i, value)| parse(value, &format!("{path}[{i}]")))
        .collect()
}

pub(in crate::native) fn string(value: Value, path: &str) -> Result<String, ConfigError> {
    match value {
        Value::String(value) if !value.is_empty() => Ok(value),
        _ => Err(wrong_type(path, "non-empty string")),
    }
}

pub(in crate::native) fn host(value: &str, path: &str) -> Result<Host, ConfigError> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(Host::Ip(ip.to_canonical()));
    }
    DomainName::from_hostname(value)
        .map(Host::Domain)
        .map_err(|_| invalid(path, "invalid hostname"))
}

pub(in crate::native) fn port(value: &Value, path: &str) -> Result<u16, ConfigError> {
    u16::try_from(integer(path, value)?)
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| invalid(path, "port must be in 1..=65535"))
}

pub(in crate::native) fn port_range(value: Value, path: &str) -> Result<PortRange, ConfigError> {
    if let Value::String(range) = value {
        let (start, end) = range
            .split_once('-')
            .ok_or_else(|| invalid(path, "expected closed port interval"))?;
        let decimal = |value: &str| {
            if value.bytes().all(|byte| byte.is_ascii_digit()) {
                value.parse::<u16>().ok().filter(|port| *port != 0)
            } else {
                None
            }
        };
        return decimal(start)
            .zip(decimal(end))
            .and_then(|(start, end)| PortRange::new(start, end).ok())
            .ok_or_else(|| invalid(path, "invalid closed port interval"));
    }
    Ok(PortRange::single(port(&value, path)?))
}

pub(in crate::native) fn uid_range(value: Value, path: &str) -> Result<UidRange, ConfigError> {
    if let Value::String(range) = value {
        let (start, end) = range
            .split_once('-')
            .ok_or_else(|| invalid(path, "expected closed OS UID interval"))?;
        let decimal = |s: &str| {
            (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse::<u32>().ok())
                .flatten()
        };
        return decimal(start)
            .zip(decimal(end))
            .and_then(|(start, end)| UidRange::new(start, end))
            .ok_or_else(|| invalid(path, "invalid closed OS UID interval (must satisfy 0 <= start <= end <= 4294967295)"));
    }
    let uid = u32::try_from(integer(path, &value)?)
        .map_err(|_| invalid(path, "OS UID must be in 0..=4294967295"))?;
    Ok(UidRange::single(uid))
}

fn route_id_range(value: Value, path: &str) -> Result<std::ops::RangeInclusive<u16>, ConfigError> {
    if let Value::String(range) = value {
        let decimal = |value: &str| {
            value
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| value.parse::<u16>().ok())
                .flatten()
        };
        return range
            .split_once('-')
            .and_then(|(start, end)| decimal(start).zip(decimal(end)))
            .filter(|(start, end)| start <= end)
            .map(|(start, end)| start..=end)
            .ok_or_else(|| {
                invalid(
                    path,
                    "inbound route ID range must be ascending within 0..=65535",
                )
            });
    }
    let id = u16::try_from(integer(path, &value)?)
        .map_err(|_| invalid(path, "inbound route ID must be in 0..=65535"))?;
    Ok(id..=id)
}

pub(in crate::native) fn ip_interval(text: &str) -> Option<IpInterval> {
    if let Some((from, to)) = text.split_once('-') {
        return IpInterval::new(from.trim().parse().ok()?, to.trim().parse().ok()?);
    }
    if let Some((ip, bits)) = text.split_once('/') {
        return prefix_interval(ip.parse().ok()?, bits.parse().ok()?);
    }
    if let Some(octets) = text.strip_suffix(".*") {
        let mut address = [0; 4];
        let mut width = 0;
        for (index, octet) in octets.split('.').enumerate() {
            if index >= 3 {
                return None;
            }
            let slot = address.get_mut(index)?;
            *slot = octet.parse().ok()?;
            width += 8;
        }
        return prefix_interval(Ipv4Addr::from(address).into(), width);
    }
    let ip = text.parse().ok()?;
    IpInterval::new(ip, ip)
}

pub(in crate::native) fn take_dial_sources(dial: &mut JsonObject) -> Result<DirectDialSources, ConfigError> {
    let ipv4 = optional_string(dial, "bindAddress4")?
        .map(|address| {
            address.parse::<Ipv4Addr>().map_err(|_| {
                invalid(
                    dial.field_path("bindAddress4"),
                    "expected a literal IPv4 source address",
                )
            })
        })
        .transpose()?;
    let ipv6 = optional_string(dial, "bindAddress6")?
        .map(|address| {
            address
                .parse::<Ipv6Addr>()
                .ok()
                .filter(|address| address.to_ipv4_mapped().is_none())
                .ok_or_else(|| {
                    invalid(
                        dial.field_path("bindAddress6"),
                        "expected a literal IPv6 source address",
                    )
                })
        })
        .transpose()?;
    Ok(DirectDialSources { ipv4, ipv6 })
}

pub(in crate::native) fn parse_inclusive_range_u64(
    value: Value,
    path: &str,
    min_allowed: u64,
) -> Result<InclusiveRangeU64, ConfigError> {
    if let Value::Object(_) = value {
        let mut obj = JsonObject::from_value(value, path.to_owned())?;
        let min_path = obj.field_path("min");
        let min_val = required(&mut obj, "min")?;
        let min = integer(&min_path, &min_val)?;
        let max_path = obj.field_path("max");
        let max_val = required(&mut obj, "max")?;
        let max = integer(&max_path, &max_val)?;
        obj.finish()?;
        if min < min_allowed {
            return Err(invalid(
                min_path,
                if min_allowed >= 1 {
                    "range min must be a positive integer"
                } else {
                    "range min is below minimum allowed"
                },
            ));
        }
        return InclusiveRangeU64::new(min, max).map_err(|reason| invalid(path, reason));
    }
    let val = integer(path, &value)?;
    if val < min_allowed {
        return Err(invalid(
            path,
            if min_allowed >= 1 {
                "value must be a positive integer"
            } else {
                "value is below minimum allowed"
            },
        ));
    }
    Ok(InclusiveRangeU64::fixed(val))
}

fn parse_inclusive_range_sequence_u64(
    value: Value,
    path: &str,
    min_allowed: u64,
) -> Result<Box<[InclusiveRangeU64]>, ConfigError> {
    array_entries(value, path, |entry, entry_path| {
        parse_inclusive_range_u64(entry, entry_path, min_allowed)
    })
}

pub(in crate::native) fn parse_network_selection(
    mut obj: JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NetworkSelectionPlan, ConfigError> {
    let strategy = match optional_string(&mut obj, "strategy")? {
        None => NetworkSelectionStrategy::Default,
        Some(raw) => NetworkSelectionStrategy::parse(&raw).ok_or_else(|| {
            invalid(
                obj.field_path("strategy"),
                "networkSelection.strategy must be default, hybrid, or fallback",
            )
        })?,
    };
    let parse_types = |obj: &mut JsonObject, field: &str| -> Result<Option<Box<[HostNetworkType]>>, ConfigError> {
        let Some(raw) = obj.take_exact(field) else {
            return Ok(None);
        };
        let fp = obj.field_path(field);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (idx, item) in nonempty_array(raw, &fp)?.into_iter().enumerate() {
            let item_path = format!("{fp}[{idx}]");
            let text = string(item, &item_path)?;
            let kind = HostNetworkType::parse(&text).ok_or_else(|| {
                invalid(
                    &item_path,
                    "network type must be wifi, cellular, ethernet, or other",
                )
            })?;
            if !seen.insert(kind) {
                return Err(invalid(item_path, "duplicate network type entry"));
            }
            out.push(kind);
        }
        Ok(Some(out.into_boxed_slice()))
    };
    let types = parse_types(&mut obj, "types")?;
    let fallback_path = obj.field_path("fallbackTypes");
    let fallback_types = parse_types(&mut obj, "fallbackTypes")?;
    if fallback_types.is_some() && strategy != NetworkSelectionStrategy::Fallback {
        return Err(invalid(
            fallback_path,
            "networkSelection.fallbackTypes is only allowed when strategy is fallback",
        ));
    }
    if let (Some(primary), Some(fallback)) = (&types, &fallback_types)
        && fallback.iter().any(|kind| primary.contains(kind))
    {
        warnings.push(ConfigWarning {
            path: fallback_path,
            message: "networkSelection.fallbackTypes overlaps with types".into(),
        });
    }
    let delay_path = obj.field_path("fallbackDelayMs");
    let raw_delay = obj
        .take_exact("fallbackDelayMs")
        .map(|val| {
            let ms = integer(&delay_path, &val)?;
            if ms == 0 {
                return Err(invalid(
                    &delay_path,
                    "networkSelection.fallbackDelayMs must be a positive integer",
                ));
            }
            Ok(ms)
        })
        .transpose()?;
    let fallback_delay_ms = match raw_delay {
        Some(_ms) if strategy != NetworkSelectionStrategy::Fallback => {
            warnings.push(ConfigWarning {
                path: delay_path,
                message: "networkSelection.fallbackDelayMs is ignored unless strategy is fallback"
                    .into(),
            });
            300
        }
        Some(ms) => ms,
        None => 300,
    };
    obj.finish()?;
    Ok(NetworkSelectionPlan {
        strategy,
        types,
        fallback_types,
        fallback_delay_ms,
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "parses tlsSni, tlsHello, and tcpSegment modes and validates mutually exclusive fragment fields"
)]
pub(in crate::native) fn parse_tcp_fragment(
    mut obj: JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<TcpFragmentPlan, ConfigError> {
    let base_path = obj.path().to_owned();
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);
    let has_mode = obj.get_exact("mode").is_some();
    let mode_raw = optional_string(&mut obj, "mode")?;
    let mode_name = mode_raw.as_deref().unwrap_or("tlsSni");
    let has_extra = has_mode
        || obj.get_exact("splitPacket").is_some()
        || obj.get_exact("splitRecord").is_some()
        || obj.get_exact("ackFallbackMs").is_some()
        || obj.get_exact("packets").is_some()
        || obj.get_exact("lengthBytes").is_some()
        || obj.get_exact("lengthSequenceBytes").is_some()
        || obj.get_exact("intervalMs").is_some()
        || obj.get_exact("intervalSequenceMs").is_some()
        || obj.get_exact("maxSplits").is_some();

    let mode = match mode_name {
        "tlsSni" => {
            for forbidden in [
                "packets",
                "lengthBytes",
                "lengthSequenceBytes",
                "intervalMs",
                "intervalSequenceMs",
                "maxSplits",
            ] {
                if obj.take_exact(forbidden).is_some() {
                    return Err(invalid(
                        obj.field_path(forbidden),
                        "tcpFragment tlsSni mode does not accept tlsHello/tcpSegment fields",
                    ));
                }
            }
            let split_packet = optional_bool(&mut obj, "splitPacket")?.unwrap_or(true);
            let split_record = optional_bool(&mut obj, "splitRecord")?.unwrap_or(false);
            if !split_packet && !split_record {
                return Err(invalid(
                    &base_path,
                    "tcpFragment tlsSni requires at least one of splitPacket or splitRecord",
                ));
            }
            let ack_path = obj.field_path("ackFallbackMs");
            let ack_fallback_ms = match obj.take_exact("ackFallbackMs") {
                Some(val) => {
                    let ms = integer(&ack_path, &val)?;
                    if ms == 0 {
                        return Err(invalid(
                            &ack_path,
                            "tcpFragment.ackFallbackMs must be a positive integer",
                        ));
                    }
                    if !split_packet && enabled {
                        warnings.push(ConfigWarning {
                            path: ack_path,
                            message: "tcpFragment.ackFallbackMs is ignored when splitPacket is false"
                                .into(),
                        });
                    }
                    ms
                }
                None => 500,
            };
            TcpFragmentMode::TlsSni {
                split_packet,
                split_record,
                ack_fallback_ms,
            }
        }
        "tlsHello" | "tcpSegment" => {
            for forbidden in ["splitPacket", "splitRecord", "ackFallbackMs"] {
                if obj.take_exact(forbidden).is_some() {
                    return Err(invalid(
                        obj.field_path(forbidden),
                        "tcpFragment tlsSni field is not allowed for this mode",
                    ));
                }
            }
            let packets = if mode_name == "tlsHello" {
                if obj.take_exact("packets").is_some() {
                    return Err(invalid(
                        obj.field_path("packets"),
                        "tcpFragment.packets is only allowed for mode \"tcpSegment\"",
                    ));
                }
                None
            } else if let Some(val) = obj.take_exact("packets") {
                let fp = obj.field_path("packets");
                let range = if let Value::Object(_) = val {
                    parse_inclusive_range_u64(val, &fp, 1)?
                } else {
                    let n = integer(&fp, &val)?;
                    if n == 0 {
                        return Err(invalid(
                            &fp,
                            "tcpFragment.packets must be a positive integer or [min, max] >= 1",
                        ));
                    }
                    InclusiveRangeU64::new(1, n).map_err(|reason| invalid(&fp, reason))?
                };
                Some(range)
            } else {
                Some(InclusiveRangeU64::fixed(1))
            };
            let length_bytes = obj.take_exact("lengthBytes");
            let length_seq = obj.take_exact("lengthSequenceBytes");
            if length_bytes.is_some() && length_seq.is_some() {
                return Err(invalid(
                    obj.field_path("lengthSequenceBytes"),
                    "tcpFragment.lengthBytes and lengthSequenceBytes are mutually exclusive",
                ));
            }
            let length_sequence_bytes = if let Some(val) = length_seq {
                parse_inclusive_range_sequence_u64(val, &obj.field_path("lengthSequenceBytes"), 1)?
            } else if let Some(val) = length_bytes {
                Box::new([parse_inclusive_range_u64(
                    val,
                    &obj.field_path("lengthBytes"),
                    1,
                )?])
            } else {
                Box::new([
                    InclusiveRangeU64::new(10, 50).map_err(|reason| invalid(&base_path, reason))?
                ])
            };
            let interval_ms = obj.take_exact("intervalMs");
            let interval_seq = obj.take_exact("intervalSequenceMs");
            if interval_ms.is_some() && interval_seq.is_some() {
                return Err(invalid(
                    obj.field_path("intervalSequenceMs"),
                    "tcpFragment.intervalMs and intervalSequenceMs are mutually exclusive",
                ));
            }
            let interval_sequence_ms = if let Some(val) = interval_seq {
                parse_inclusive_range_sequence_u64(val, &obj.field_path("intervalSequenceMs"), 0)?
            } else if let Some(val) = interval_ms {
                Box::new([parse_inclusive_range_u64(
                    val,
                    &obj.field_path("intervalMs"),
                    0,
                )?])
            } else {
                Box::new([
                    InclusiveRangeU64::new(10, 20).map_err(|reason| invalid(&base_path, reason))?
                ])
            };
            let max_splits = match obj.take_exact("maxSplits") {
                Some(val) => parse_inclusive_range_u64(val, &obj.field_path("maxSplits"), 0)?,
                None => InclusiveRangeU64::fixed(0),
            };
            if mode_name == "tlsHello" {
                TcpFragmentMode::TlsHello {
                    length_sequence_bytes,
                    interval_sequence_ms,
                    max_splits,
                }
            } else {
                TcpFragmentMode::TcpSegment {
                    packets: packets.unwrap_or_else(|| InclusiveRangeU64::fixed(1)),
                    length_sequence_bytes,
                    interval_sequence_ms,
                    max_splits,
                }
            }
        }
        _ => {
            return Err(invalid(
                obj.field_path("mode"),
                "tcpFragment.mode must be tlsSni, tlsHello, or tcpSegment",
            ));
        }
    };
    obj.finish()?;
    if !enabled && has_extra {
        warnings.push(ConfigWarning {
            path: base_path,
            message: "tcpFragment subfields are ignored while enabled is false".into(),
        });
    }
    Ok(TcpFragmentPlan { enabled, mode })
}

#[allow(
    clippy::too_many_lines,
    reason = "parses all udpNoise packet generators and validates payload constraints"
)]
pub(in crate::native) fn parse_udp_noise(
    mut obj: JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<UdpNoisePlan, ConfigError> {
    let base_path = obj.path().to_owned();
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);
    let has_reset = obj.get_exact("resetSecs").is_some();
    let reset_secs = match obj.take_exact("resetSecs") {
        Some(val) => parse_inclusive_range_u64(val, &obj.field_path("resetSecs"), 0)?,
        None => InclusiveRangeU64::fixed(0),
    };
    let packets_path = obj.field_path("packets");
    let raw_packets = obj.take_exact("packets");
    let has_packets = raw_packets.is_some();
    let packets = match raw_packets {
        None => {
            if enabled {
                return Err(missing(&obj, "packets"));
            }
            Box::new([])
        }
        Some(raw) => {
            let items = nonempty_array(raw, &packets_path)?;
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                let item_path = format!("{packets_path}[{idx}]");
                let mut pkt = JsonObject::from_value(item, item_path)?;
                let kind_str = required_string(&mut pkt, "type")?;
                let payload_path = pkt.field_path("payload");
                let payload_val = required(&mut pkt, "payload")?;
                let kind = match kind_str.as_str() {
                    "random" => {
                        let length = parse_inclusive_range_u64(payload_val, &payload_path, 1)?;
                        let byte_range = if let Some(br_val) = pkt.take_exact("byteRange") {
                            let br_path = pkt.field_path("byteRange");
                            let mut br_obj = JsonObject::from_value(br_val, br_path.clone())?;
                            let min_p = br_obj.field_path("min");
                            let min_raw = integer(&min_p, &required(&mut br_obj, "min")?)?;
                            let max_p = br_obj.field_path("max");
                            let max_raw = integer(&max_p, &required(&mut br_obj, "max")?)?;
                            br_obj.finish()?;
                            let min = u8::try_from(min_raw)
                                .map_err(|_| invalid(min_p, "byteRange.min must be in 0..=255"))?;
                            let max = u8::try_from(max_raw)
                                .map_err(|_| invalid(max_p, "byteRange.max must be in 0..=255"))?;
                            InclusiveRangeU8::new(min, max)
                                .map_err(|reason| invalid(br_path, reason))?
                        } else {
                            InclusiveRangeU8::FULL
                        };
                        UdpNoisePayloadKind::Random { length, byte_range }
                    }
                    "string" => {
                        if pkt.take_exact("byteRange").is_some() {
                            return Err(invalid(
                                pkt.field_path("byteRange"),
                                "udpNoise byteRange is only valid when type is random",
                            ));
                        }
                        let text = string(payload_val, &payload_path)?;
                        UdpNoisePayloadKind::Bytes(text.into_bytes().into_boxed_slice())
                    }
                    "base64" => {
                        if pkt.take_exact("byteRange").is_some() {
                            return Err(invalid(
                                pkt.field_path("byteRange"),
                                "udpNoise byteRange is only valid when type is random",
                            ));
                        }
                        let text = string(payload_val, &payload_path)?;
                        let decoded = super::super::certificates::decode_base64_any(&text)
                            .filter(|bytes| !bytes.is_empty())
                            .ok_or_else(|| {
                                invalid(
                                    &payload_path,
                                    "udpNoise base64 payload must decode to non-empty bytes",
                                )
                            })?;
                        UdpNoisePayloadKind::Bytes(decoded.into_boxed_slice())
                    }
                    "hex" => {
                        if pkt.take_exact("byteRange").is_some() {
                            return Err(invalid(
                                pkt.field_path("byteRange"),
                                "udpNoise byteRange is only valid when type is random",
                            ));
                        }
                        let text = string(payload_val, &payload_path)?;
                        let decoded = decode_even_hex(&text).ok_or_else(|| {
                            invalid(
                                &payload_path,
                                "udpNoise hex payload must be non-empty even-length hexadecimal bytes",
                            )
                        })?;
                        UdpNoisePayloadKind::Bytes(decoded.into_boxed_slice())
                    }
                    _ => {
                        return Err(invalid(
                            pkt.field_path("type"),
                            "udpNoise packet type must be random, string, base64, or hex",
                        ));
                    }
                };
                let delay_ms = match pkt.take_exact("delayMs") {
                    Some(val) => parse_inclusive_range_u64(val, &pkt.field_path("delayMs"), 0)?,
                    None => InclusiveRangeU64::fixed(0),
                };
                let apply_to = match optional_string(&mut pkt, "applyTo")? {
                    None => UdpNoiseApplyTo::Both,
                    Some(raw) => UdpNoiseApplyTo::parse(&raw).ok_or_else(|| {
                        invalid(
                            pkt.field_path("applyTo"),
                            "udpNoise.applyTo must be both, ipv4, or ipv6",
                        )
                    })?,
                };
                pkt.finish()?;
                out.push(UdpNoisePacketPlan {
                    kind,
                    delay_ms,
                    apply_to,
                });
            }
            out.into_boxed_slice()
        }
    };
    obj.finish()?;
    if !enabled && (has_reset || has_packets) {
        warnings.push(ConfigWarning {
            path: base_path,
            message: "udpNoise subfields are ignored while enabled is false".into(),
        });
    }
    Ok(UdpNoisePlan {
        enabled,
        reset_secs,
        packets,
    })
}

fn decode_even_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

pub(in crate::native) fn parse_tls_spoof(
    mut obj: JsonObject,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<TlsSpoofPlan, ConfigError> {
    let base_path = obj.path().to_owned();
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);
    let sn_path = obj.field_path("serverName");
    let raw_sn = optional_string(&mut obj, "serverName")?;
    let has_sn = raw_sn.is_some();
    let server_name = if let Some(s) = raw_sn {
        if s.is_empty() || s.parse::<IpAddr>().is_ok() {
            return Err(invalid(
                &sn_path,
                "tlsSpoof.serverName must be a valid non-empty DNS domain",
            ));
        }
        let domain = DomainName::from_hostname(&s)
            .map_err(|_| invalid(&sn_path, "tlsSpoof.serverName must be a valid DNS domain"))?;
        Some(domain.as_str().to_owned().into_boxed_str())
    } else {
        if enabled {
            return Err(missing(&obj, "serverName"));
        }
        None
    };
    let method_path = obj.field_path("method");
    let raw_method = optional_string(&mut obj, "method")?;
    let has_method = raw_method.is_some();
    let method = match raw_method {
        None => TlsSpoofMethod::WrongSequence,
        Some(raw) => TlsSpoofMethod::parse(&raw).ok_or_else(|| {
            invalid(
                &method_path,
                "tlsSpoof.method must be wrongSequence, wrongChecksum, wrongAck, wrongMd5, or wrongTimestamp",
            )
        })?,
    };
    if method == TlsSpoofMethod::WrongTimestamp
        && matches!(
            tun_platform,
            TunHostPlatform::MacOs | TunHostPlatform::Ios | TunHostPlatform::FreeBsd
        )
    {
        return Err(invalid(
            &method_path,
            "tlsSpoof.method \"wrongTimestamp\" is not supported on macOS, iOS, or FreeBSD",
        ));
    }
    if enabled {
        match tun_platform {
            TunHostPlatform::Linux | TunHostPlatform::Android => {}
            TunHostPlatform::Windows => {
                return Err(invalid(
                    &base_path,
                    "tlsSpoof raw-socket decoy injection is not supported on Windows without a privileged kernel driver",
                ));
            }
            TunHostPlatform::MacOs
            | TunHostPlatform::FreeBsd
            | TunHostPlatform::Ios
            | TunHostPlatform::Other => {
                return Err(invalid(
                    &base_path,
                    "tlsSpoof raw-socket decoy injection is currently supported only on Linux and Android",
                ));
            }
        }
    }
    obj.finish()?;
    if !enabled && (has_sn || has_method) {
        warnings.push(ConfigWarning {
            path: base_path,
            message: "tlsSpoof subfields are ignored while enabled is false".into(),
        });
    }
    Ok(TlsSpoofPlan {
        enabled,
        server_name,
        method,
    })
}

pub(super) fn prefix_interval(ip: IpAddr, bits: u32) -> Option<IpInterval> {
    match ip {
        IpAddr::V4(ip) if bits <= 32 => {
            let flags = u32::MAX.checked_shr(bits).unwrap_or(0);
            let start = u32::from(ip) & !flags;
            IpInterval::new(
                Ipv4Addr::from(start).into(),
                Ipv4Addr::from(start | flags).into(),
            )
        }
        IpAddr::V6(ip) if bits <= 128 => {
            let flags = u128::MAX.checked_shr(bits).unwrap_or(0);
            let start = u128::from(ip) & !flags;
            IpInterval::new(
                Ipv6Addr::from(start).into(),
                Ipv6Addr::from(start | flags).into(),
            )
        }
        _ => None,
    }
}

