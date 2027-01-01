// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;
use weneed_routing_core::{
    Condition, FindNeighborMode, InboundProtocol, NativeRouteAction, NativeRouteRule, Network,
    RejectMethod, RouteModeState, RouteNetwork, RouteOptions, RouteRuleExt, SniffProtocol,
    SniffProtocolMask, SniffRulePlan, StaticRouteEnvGates, Truth,
};

use super::dns::DnsReferences;
use super::rules::{
    Context, InboundRuleContext, RuleSets, host, nonempty_array, parse_network_selection,
    parse_tcp_fragment, parse_tls_spoof, parse_udp_noise, parse_when, port, string,
};
use super::{
    TunHostPlatform, invalid, missing, optional_bool, optional_string, required_string,
    take_array, take_object, wrong_type,
};
use crate::OutboundProtocolPlan;
use crate::json::{JsonObject, field_path};
use crate::routing::{FindProcessMode, route_rules_use_process_predicate};
use crate::{
    ConfigError, ConfigErrorKind, ConfigWarning, NativeTunPlan, OutboundHandlerPlan, RoutingPlan,
};

const MAX_TABLE_DEPTH: usize = 16;

pub(super) fn parse_route_modes(
    route: &mut Option<JsonObject>,
) -> Result<Option<Arc<RouteModeState>>, ConfigError> {
    let Some(obj) = route.as_mut() else {
        return Ok(None);
    };
    let modes_path = obj.field_path("modes");
    let modes_raw = obj.take_exact("modes");
    let default_path = obj.field_path("defaultMode");
    let default_raw = optional_string(obj, "defaultMode")?;
    let Some(modes_val) = modes_raw else {
        if default_raw.is_some() {
            return Err(invalid(&default_path, "route.defaultMode requires route.modes"));
        }
        return Ok(None);
    };
    let mut modes = Vec::<Box<str>>::new();
    for (idx, item) in nonempty_array(modes_val, &modes_path)?.into_iter().enumerate() {
        let item_path = format!("{modes_path}[{idx}]");
        let name = string(item, &item_path)?;
        if modes.iter().any(|existing| existing.eq_ignore_ascii_case(&name)) {
            return Err(invalid(&item_path, "duplicate route mode (case-insensitive)"));
        }
        modes.push(name.into_boxed_str());
    }
    let default_index = match default_raw {
        Some(def) => modes
            .iter()
            .position(|existing| existing.eq_ignore_ascii_case(&def))
            .ok_or_else(|| invalid(&default_path, "route.defaultMode is not listed in route.modes"))?,
        None => 0,
    };
    Ok(Some(Arc::new(RouteModeState::new(
        modes.into_boxed_slice(),
        default_index,
    ))))
}

pub(super) struct RouteParseInputs<'a> {
    pub(super) outbounds: &'a [OutboundHandlerPlan],
    pub(super) tuns: &'a [NativeTunPlan],
    pub(super) inbounds: InboundRuleContext<'a>,
    pub(super) business_routes: bool,
    pub(super) dns_uses_process: bool,
}

#[allow(
    clippy::too_many_lines,
    reason = "route compiler links inbounds, outbounds, sets, dns, tuns, sub-rules, and modes in one pass"
)]
pub(super) fn parse(
    mut route: JsonObject,
    inputs: &RouteParseInputs<'_>,
    sets: &mut RuleSets,
    dns: &mut DnsReferences,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<RoutingPlan, ConfigError> {
    let RouteParseInputs {
        outbounds,
        tuns,
        inbounds,
        business_routes,
        dns_uses_process,
    } = *inputs;
    let sub_path = route.field_path("subRules");
    let sub_rules_raw = route.take_exact("subRules");
    let final_path = route.field_path("final");
    let final_tag = optional_string(&mut route, "final")?;
    let find_process_path = route.field_path("findProcess");
    let find_process = match optional_string(&mut route, "findProcess")?.as_deref() {
        None | Some("auto") => FindProcessMode::Auto,
        Some("always") => FindProcessMode::Always,
        Some("off") => FindProcessMode::Off,
        Some(_) => {
            return Err(invalid(
                &find_process_path,
                "supported process collection policies are auto, always and off",
            ));
        }
    };
    let find_neighbor_path = route.field_path("findNeighbor");
    let find_neighbor = match optional_string(&mut route, "findNeighbor")?.as_deref() {
        None | Some("auto") => FindNeighborMode::Auto,
        Some("always") => FindNeighborMode::Always,
        Some("off") => FindNeighborMode::Off,
        Some(_) => {
            return Err(invalid(
                &find_neighbor_path,
                "supported neighbor collection policies are auto, always and off",
            ));
        }
    };
    let dhcp_path = route.field_path("dhcpLeaseFiles");
    let config_dir = sets.config_dir().map(PathBuf::from);
    let explicit_dhcp_leases: Option<Vec<PathBuf>> = route
        .take_exact("dhcpLeaseFiles")
        .map(|val| {
            let Value::Array(items) = val else {
                return Err(wrong_type(&dhcp_path, "array"));
            };
            if items.is_empty() {
                return Err(invalid(
                    &dhcp_path,
                    "route.dhcpLeaseFiles must be a non-empty array when specified",
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                let item_path = format!("{dhcp_path}[{idx}]");
                let raw = string(item, &item_path)?;
                let p = PathBuf::from(&raw);
                let resolved = if p.is_relative() {
                    match config_dir.as_deref() {
                        Some(dir) => dir.join(p),
                        None => p,
                    }
                } else {
                    p
                };
                out.push(resolved);
            }
            Ok(out)
        })
        .transpose()?;

    let rules_path = route.field_path("rules");
    let raw_rules = take_array(&mut route, "rules")?;
    route.finish()?;

    let shared_route_env = sets.shared_route_env();
    let tun_platform = dns.tun_platform;
    let has_auto_redirect = tuns.iter().any(|t| t.auto_redirect().enabled);
    let mut compiler = Compiler::new(
        &CompilerEnv {
            outbounds,
            inbounds,
            tun_platform,
            has_auto_redirect,
        },
        sub_rules_raw,
        &sub_path,
        sets,
        dns,
        warnings,
    )?;
    let declared = compiler.sources.keys().cloned().collect::<Vec<_>>();
    if let Some(tag) = &final_tag {
        compiler.validate_outbound(tag, &final_path)?;
    }
    let (mut rules, _, top_calls) = compiler.rules(raw_rules, &rules_path)?;
    compiler.validate_sub_rule_reject_reply(&top_calls, &declared)?;

    for (idx, r) in rules.iter().enumerate() {
        if let Some(when) = &r.when {
            super::rules::warn_unreachable_inbounds(
                when,
                inbounds,
                &format!("{rules_path}[{idx}].when"),
                compiler.warnings,
            );
        }
    }
    for tag in &declared {
        let table = compiler.table(tag, &field_path(&sub_path, tag))?;
        let tpath = field_path(&sub_path, tag);
        for (idx, r) in table.rules.iter().enumerate() {
            if let Some(when) = &r.when {
                super::rules::warn_unreachable_inbounds(
                    when,
                    inbounds,
                    &format!("{tpath}[{idx}].when"),
                    compiler.warnings,
                );
            }
        }
    }
    if find_process == FindProcessMode::Off
        && (route_rules_use_process_predicate(&rules)
            || compiler
                .linked
                .values()
                .any(|table| route_rules_use_process_predicate(&table.rules))
            || dns_uses_process)
    {
        compiler.warnings.push(ConfigWarning {
            path: find_process_path,
            message: "route.findProcess is off; process, package, osUser, and osUid predicates will evaluate to UNKNOWN".into(),
        });
    }

    let route_neighbor = rules.iter().any(|r| r.when.as_ref().is_some_and(Condition::uses_neighbor_predicate))
        || compiler
            .linked
            .values()
            .any(|t| t.rules.iter().any(|r| r.when.as_ref().is_some_and(Condition::uses_neighbor_predicate)));
    let http_attrs = rules.iter().any(|r| r.when.as_ref().is_some_and(Condition::uses_http_attrs_predicate))
        || compiler
            .linked
            .values()
            .any(|t| t.rules.iter().any(|r| r.when.as_ref().is_some_and(Condition::uses_http_attrs_predicate)));
    let mut watched_live_sets = Vec::new();
    for rule in &rules {
        if let Some(when) = &rule.when {
            crate::routing::collect_condition_live_rule_sets(when, &mut watched_live_sets);
        }
    }
    for table in compiler.linked.values() {
        for rule in table.rules.iter() {
            if let Some(when) = &rule.when {
                crate::routing::collect_condition_live_rule_sets(when, &mut watched_live_sets);
            }
        }
    }
    let uses_inbound_route_id = compiler.uses_inbound_route_id;
    let dead_rule_idx = rules
        .iter()
        .enumerate()
        .take(rules.len().saturating_sub(1))
        .find_map(|(idx, r)| r.unconditionally_terminates().then_some(idx));
    let mut sub_dead_rules: Vec<(String, usize)> = Vec::new();
    for tag in &declared {
        if let Some(table) = compiler.linked.get(tag)
            && let Some(dead_idx) = table
                .rules
                .iter()
                .enumerate()
                .take(table.rules.len().saturating_sub(1))
                .find_map(|(idx, r)| r.unconditionally_terminates().then_some(idx))
        {
            sub_dead_rules.push((tag.clone(), dead_idx));
        }
    }
    let used_tables = std::mem::take(&mut compiler.used);
    let out_warnings = compiler.warnings;

    shared_route_env.set_find_neighbor_mode(find_neighbor);
    if let Some(lease_paths) = explicit_dhcp_leases {
        shared_route_env.set_dhcp_lease_files(lease_paths.clone());
        shared_route_env.neighbor_resolver().set_lease_files(lease_paths);
        for missing_path in shared_route_env.neighbor_resolver().missing_explicit_lease_files() {
            out_warnings.push(ConfigWarning {
                path: dhcp_path.clone(),
                message: format!(
                    "DHCP lease file '{}' does not currently exist; will load if created at runtime",
                    missing_path.display()
                )
                .into(),
            });
        }
    }
    for live in &watched_live_sets {
        shared_route_env.watch_live_rule_set(live);
    }
    shared_route_env.set_static_gates(StaticRouteEnvGates {
        route_neighbor,
        dns_neighbor: false,
        neighbor_domain: false,
        http_attrs,
    });
    if find_neighbor == FindNeighborMode::Off && shared_route_env.has_any_neighbor_usage() {
        out_warnings.push(ConfigWarning {
            path: find_neighbor_path,
            message: "route.findNeighbor is off; sourceMacAddress, sourceHostname, and neighborDomain predicates will evaluate to UNKNOWN".into(),
        });
    }

    if !inbounds.route_id_enabled && uses_inbound_route_id {
        out_warnings.push(ConfigWarning {
            path: rules_path.clone(),
            message: "no inbound has route ID extraction enabled".into(),
        });
    }
    if let Some(dead_idx) = dead_rule_idx {
        out_warnings.push(ConfigWarning {
            path: format!("{rules_path}[{dead_idx}]"),
            message: "rule unconditionally terminates; subsequent rules are unreachable".into(),
        });
    }
    for (tag, dead_idx) in sub_dead_rules {
        out_warnings.push(ConfigWarning {
            path: format!("{}[{dead_idx}]", field_path(&sub_path, &tag)),
            message: "sub-rule unconditionally terminates; subsequent rules in sub-rule table are unreachable".into(),
        });
    }
    for tag in declared {
        if !used_tables.contains(&tag) {
            out_warnings.push(ConfigWarning {
                path: field_path(&sub_path, &tag),
                message: "sub-rule table is declared but never referenced".into(),
            });
        }
    }
    if business_routes
        && final_tag.is_none()
        && !rules
            .last()
            .is_some_and(NativeRouteRule::unconditionally_terminates)
    {
        return Err(ConfigError::new(
            final_path,
            ConfigErrorKind::MissingField {
                field: "final".to_owned(),
            },
        ));
    }
    let hijacks_dns = validate_dns_actions(&rules, &rules_path, tuns)?;
    shared_route_env.register_route_host_inputs(&rules);
    rules.insert(
        0,
        NativeRouteRule {
            when: None,
            audit_tag: None,
            action: NativeRouteAction::SetOptions(RouteOptions::default()),
            ext: RouteRuleExt::EnvCarrier(shared_route_env),
        },
    );
    Ok(
        RoutingPlan::native(final_tag, rules, hijacks_dns)
            .with_route_modes(inbounds.route_modes.cloned())
            .with_find_process(find_process),
    )
}

fn validate_dns_actions(
    rules: &[NativeRouteRule],
    path: &str,
    tuns: &[NativeTunPlan],
) -> Result<bool, ConfigError> {
    let mut referenced = false;
    for network in [Network::Tcp, Network::Udp] {
        if first_dns_action(rules, network).0.is_some() {
            referenced = true;
            break;
        }
    }
    for tun in tuns {
        for (network, enabled, reason) in [
            (
                Network::Tcp,
                tun.tcp_enabled(),
                "hijackDns can select TCP while TUN tcpEnabled is false",
            ),
            (
                Network::Udp,
                tun.udp_enabled(),
                "hijackDns can select UDP while TUN udpEnabled is false",
            ),
        ] {
            let Some(index) = first_tun_dns_action(rules, tun.tag(), network).0 else {
                continue;
            };
            if tun.dns_mode() == super::tun::NativeTunDnsMode::Disabled && !enabled {
                return Err(invalid(format!("{path}[{index}].action"), reason));
            }
            referenced = true;
        }
    }
    Ok(referenced)
}

fn eval_condition_for_tun(condition: &Condition, tun_tag: &str, network: Network) -> Truth {
    match condition {
        Condition::All(children) => {
            let mut acc = Truth::True;
            for child in children {
                match eval_condition_for_tun(child, tun_tag, network) {
                    Truth::False => return Truth::False,
                    Truth::Unknown => acc = Truth::Unknown,
                    Truth::True => {}
                }
            }
            acc
        }
        Condition::Any(children) => {
            let mut acc = Truth::False;
            for child in children {
                match eval_condition_for_tun(child, tun_tag, network) {
                    Truth::True => return Truth::True,
                    Truth::Unknown => acc = Truth::Unknown,
                    Truth::False => {}
                }
            }
            acc
        }
        Condition::Not(inner) => match eval_condition_for_tun(inner, tun_tag, network) {
            Truth::True => Truth::False,
            Truth::False => Truth::True,
            Truth::Unknown => Truth::Unknown,
        },
        Condition::Inbound(tags) => Truth::from(tags.iter().any(|tag| tag.as_ref() == tun_tag)),
        Condition::InboundProtocol(protocols) => {
            Truth::from(protocols.contains(&InboundProtocol::Tun))
        }
        Condition::Network(networks) => Truth::from(networks.contains(&network)),
        Condition::RouteNetwork(networks) => {
            Truth::from(networks.contains(&weneed_routing_core::RouteNetwork::from(network)))
        }
        Condition::Constant(value) => Truth::from(*value),
        Condition::RuleSets(sets) => {
            let mut acc = Truth::False;
            for set in sets {
                match eval_condition_for_tun(set, tun_tag, network) {
                    Truth::True => return Truth::True,
                    Truth::Unknown => acc = Truth::Unknown,
                    Truth::False => {}
                }
            }
            acc
        }
        Condition::Live(live) => live
            .snapshot_condition()
            .map_or(Truth::Unknown, |inner| eval_condition_for_tun(&inner, tun_tag, network)),
        _ => Truth::Unknown,
    }
}

fn first_tun_dns_action(
    rules: &[NativeRouteRule],
    tun_tag: &str,
    network: Network,
) -> (Option<usize>, bool) {
    for (index, rule) in rules.iter().enumerate() {
        let matched = rule
            .when
            .as_ref()
            .map_or(Truth::True, |when| eval_condition_for_tun(when, tun_tag, network));
        if matched == Truth::False {
            continue;
        }
        let always_stops = if matches!(
            rule.ext,
            RouteRuleExt::BypassOnly | RouteRuleExt::Sniff(_) | RouteRuleExt::EnvCarrier(_)
        ) {
            false
        } else {
            match &rule.action {
                NativeRouteAction::HijackDns => return (Some(index), matched == Truth::True),
                NativeRouteAction::Outbound { .. } | NativeRouteAction::Reject => true,
                NativeRouteAction::SetOptions(_) | NativeRouteAction::Resolve { .. } => false,
                NativeRouteAction::SubRule { rules, .. } => {
                    let (found, net_stops) = first_tun_dns_action(rules, tun_tag, network);
                    if found.is_some() {
                        return (Some(index), matched == Truth::True && net_stops);
                    }
                    net_stops
                }
            }
        };
        if matched == Truth::True && always_stops {
            return (None, true);
        }
    }
    (None, false)
}

fn first_dns_action(rules: &[NativeRouteRule], network: Network) -> (Option<usize>, bool) {
    for (index, rule) in rules.iter().enumerate() {
        let matched = rule
            .when
            .as_ref()
            .map_or(Truth::True, |when| when.network_truth(network));
        if matched == Truth::False {
            continue;
        }
        let always_stops = if matches!(
            rule.ext,
            RouteRuleExt::BypassOnly | RouteRuleExt::Sniff(_) | RouteRuleExt::EnvCarrier(_)
        ) {
            false
        } else {
            match &rule.action {
                NativeRouteAction::HijackDns => return (Some(index), matched == Truth::True),
                NativeRouteAction::Outbound { .. } | NativeRouteAction::Reject => true,
                NativeRouteAction::SetOptions(_) | NativeRouteAction::Resolve { .. } => false,
                NativeRouteAction::SubRule { rules, .. } => {
                    let (found, always_stops) = first_dns_action(rules, network);
                    if found.is_some() {
                        return (Some(index), matched == Truth::True && always_stops);
                    }
                    always_stops
                }
            }
        };
        if matched == Truth::True && always_stops {
            return (None, true);
        }
    }
    (None, false)
}

#[derive(Clone)]
struct Table {
    rules: Arc<[NativeRouteRule]>,
    height: usize,
    always_terminates: bool,
    calls: Vec<(bool, String)>,
}

struct Compiler<'a> {
    outbounds: HashMap<&'a str, &'a OutboundHandlerPlan>,
    inbounds: InboundRuleContext<'a>,
    rule_sets: &'a mut RuleSets,
    dns: &'a mut DnsReferences,
    warnings: &'a mut Vec<ConfigWarning>,
    tun_platform: TunHostPlatform,
    has_auto_redirect: bool,
    sources: BTreeMap<String, (String, Vec<Value>)>,
    active: Vec<String>,
    linked: HashMap<String, Table>,
    used: HashSet<String>,
    uses_inbound_route_id: bool,
    sub_reply_rules: HashMap<String, Vec<(String, bool)>>,
}

type CompiledRouteRules = (Vec<NativeRouteRule>, usize, Vec<(bool, String)>);

struct CompilerEnv<'a> {
    outbounds: &'a [OutboundHandlerPlan],
    inbounds: InboundRuleContext<'a>,
    tun_platform: TunHostPlatform,
    has_auto_redirect: bool,
}

impl<'a> Compiler<'a> {
    fn new(
        env: &CompilerEnv<'a>,
        sub_rules: Option<Value>,
        path: &str,
        rule_sets: &'a mut RuleSets,
        dns: &'a mut DnsReferences,
        warnings: &'a mut Vec<ConfigWarning>,
    ) -> Result<Self, ConfigError> {
        let CompilerEnv {
            outbounds,
            inbounds,
            tun_platform,
            has_auto_redirect,
        } = *env;
        let mut sources = BTreeMap::new();
        if let Some(sub_rules) = sub_rules {
            let Value::Object(fields) = sub_rules else {
                return Err(wrong_type(path, "object"));
            };
            for (tag, table) in fields {
                let path = field_path(path, &tag);
                if tag.is_empty() {
                    return Err(invalid(path, "sub-rule table tag must be non-empty"));
                }
                let Value::Array(rules) = table else {
                    return Err(wrong_type(path, "array"));
                };
                sources.insert(tag, (path, rules));
            }
        }
        Ok(Self {
            outbounds: outbounds.iter().map(|o| (o.tag(), o)).collect(),
            inbounds,
            rule_sets,
            dns,
            warnings,
            tun_platform,
            has_auto_redirect,
            sources,
            active: Vec::new(),
            linked: HashMap::new(),
            used: HashSet::new(),
            uses_inbound_route_id: false,
            sub_reply_rules: HashMap::new(),
        })
    }

    fn validate_outbound(&self, tag: &str, path: &str) -> Result<(), ConfigError> {
        if !self.outbounds.contains_key(tag) {
            return Err(invalid(path, "outbound tag does not exist"));
        }
        Ok(())
    }

    fn warn_and_clear_non_direct_dial_overrides(
        &mut self,
        tag: &str,
        options: &mut RouteOptions,
        action_path: &str,
    ) {
        let has_direct_only = options.tcp_fragment.is_some()
            || options.tls_spoof.is_some()
            || options.udp_noise.is_some()
            || options.network_selection.is_some();
        if !has_direct_only {
            return;
        }
        let allows_direct = self.outbounds.get(tag).is_some_and(|ob| {
            matches!(
                ob.protocol(),
                OutboundProtocolPlan::Freedom(_) | OutboundProtocolPlan::Group(_)
            )
        });
        if !allows_direct {
            self.warnings.push(ConfigWarning {
                path: action_path.to_owned(),
                message: format!(
                    "tcpFragment/tlsSpoof/udpNoise/networkSelection on route action targeting non-direct outbound '{tag}' will be ignored"
                )
                .into(),
            });
            options.tcp_fragment = None;
            options.tls_spoof = None;
            options.udp_noise = None;
            options.network_selection = None;
        }
    }

    fn rules(
        &mut self,
        values: Vec<Value>,
        path: &str,
    ) -> Result<CompiledRouteRules, ConfigError> {
        let mut height = 0;
        let mut calls = Vec::new();
        let rules = values
            .into_iter()
            .enumerate()
            .map(|(index, value)| {
                let (rule, child_height, sub_target) =
                    self.rule(value, &format!("{path}[{index}]"))?;
                height = height.max(child_height);
                if let Some(target_tag) = sub_target {
                    let edge_allows_icmp = rule
                        .when
                        .as_ref()
                        .is_none_or(|w| w.route_network_truth(RouteNetwork::Icmp) != Truth::False);
                    calls.push((edge_allows_icmp, target_tag));
                }
                Ok(rule)
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;
        Ok((rules, height, calls))
    }

    fn table(&mut self, tag: &str, reference: &str) -> Result<Table, ConfigError> {
        if let Some(table) = self.linked.get(tag) {
            if self.active.len() + table.height > MAX_TABLE_DEPTH {
                return Err(invalid(reference, "sub-rule calls exceed 16 levels"));
            }
            return Ok(table.clone());
        }
        if self.active.iter().any(|active| active == tag) {
            return Err(invalid(reference, "sub-rule call cycle"));
        }
        if self.active.len() >= MAX_TABLE_DEPTH {
            return Err(invalid(reference, "sub-rule calls exceed 16 levels"));
        }
        let (path, values) = self
            .sources
            .remove(tag)
            .ok_or_else(|| invalid(reference, "sub-rule table does not exist"))?;
        self.active.push(tag.to_owned());
        let (rules, height, calls) = self.rules(values, &path)?;
        self.active.pop();
        let always_terminates = rules
            .iter()
            .any(NativeRouteRule::unconditionally_terminates);
        let table = Table {
            rules: Arc::from(rules),
            height: height + 1,
            always_terminates,
            calls,
        };
        self.linked.insert(tag.to_owned(), table.clone());
        Ok(table)
    }

    fn validate_sub_rule_reject_reply(
        &self,
        top_calls: &[(bool, String)],
        declared: &[String],
    ) -> Result<(), ConfigError> {
        let mut reachable_with_icmp: HashMap<&str, bool> = HashMap::new();
        let mut queue: Vec<(&str, bool)> = Vec::new();
        for (edge_allows, callee) in top_calls {
            if let Some(tag_ref) = declared.iter().find(|t| t.as_str() == callee.as_str()) {
                queue.push((tag_ref.as_str(), *edge_allows));
            }
        }
        while let Some((table_tag, allows_icmp)) = queue.pop() {
            let prev = reachable_with_icmp.get(table_tag).copied();
            if prev.is_some_and(|was| was || !allows_icmp) {
                continue;
            }
            reachable_with_icmp.insert(table_tag, allows_icmp);
            if let Some(table) = self.linked.get(table_tag) {
                for (edge_allows, callee) in &table.calls {
                    if let Some(callee_ref) = declared.iter().find(|t| t.as_str() == callee.as_str())
                    {
                        queue.push((callee_ref.as_str(), allows_icmp && *edge_allows));
                    }
                }
            }
        }
        for (table_tag, replies) in &self.sub_reply_rules {
            let chain_allows_icmp = reachable_with_icmp
                .get(table_tag.as_str())
                .copied()
                .unwrap_or(true);
            for (rule_path, own_allows_icmp) in replies {
                if !chain_allows_icmp || !*own_allows_icmp {
                    return Err(invalid(
                        format!("{rule_path}.action.method"),
                        "reject method \"reply\" cannot reach any ICMP flow because all callers or rule condition exclude ICMP",
                    ));
                }
            }
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "route rule compiler validates conditions, audit tags, and all native route action types in one pass"
    )]
    fn rule(
        &mut self,
        value: Value,
        path: &str,
    ) -> Result<(NativeRouteRule, usize, Option<String>), ConfigError> {
        let mut rule = JsonObject::from_value(value, path.to_owned())?;
        optional_string(&mut rule, "name")?;
        let audit_path = rule.field_path("auditTag");
        let audit_tag = optional_string(&mut rule, "auditTag")?
            .map(|tag| {
                if tag.is_empty() {
                    Err(invalid(audit_path, "auditTag must not be empty"))
                } else {
                    Ok(tag.into_boxed_str())
                }
            })
            .transpose()?;
        let when = parse_when(&mut rule, self.rule_sets, Context::Route, self.inbounds)?;
        self.uses_inbound_route_id |= when
            .as_ref()
            .is_some_and(weneed_routing_core::Condition::uses_inbound_route_id);
        let mut action =
            take_object(&mut rule, "action")?.ok_or_else(|| missing(&rule, "action"))?;
        rule.finish()?;
        let mut sub_target = None;
        let mut height = 0;
        let mut ext = RouteRuleExt::Normal;
        let action_path = action.path().to_owned();
        let parsed = match required_string(&mut action, "type")?.as_str() {
            "route" => {
                let tag = required_string(&mut action, "outbound")?;
                self.validate_outbound(&tag, &action.field_path("outbound"))?;
                let mut opts = options(&mut action, self.tun_platform, self.warnings)?;
                self.warn_and_clear_non_direct_dial_overrides(&tag, &mut opts, &action_path);
                NativeRouteAction::Outbound {
                    tag,
                    options: opts,
                }
            }
            "bypass" => {
                let tag = optional_string(&mut action, "outbound")?;
                if let Some(tag) = tag {
                    self.validate_outbound(&tag, &action.field_path("outbound"))?;
                    let mut opts = options(&mut action, self.tun_platform, self.warnings)?;
                    self.warn_and_clear_non_direct_dial_overrides(&tag, &mut opts, &action_path);
                    ext = RouteRuleExt::BypassWithOutbound;
                    NativeRouteAction::Outbound { tag, options: opts }
                } else {
                    let opts = options(&mut action, self.tun_platform, self.warnings)?;
                    if opts != RouteOptions::default() {
                        return Err(invalid(
                            &action_path,
                            "bypass without outbound cannot specify route or dial override options",
                        ));
                    }
                    if !self.has_auto_redirect {
                        self.warnings.push(ConfigWarning {
                            path: action_path.clone(),
                            message: "bypass without outbound has no effect unless tun.settings.autoRedirect is enabled".into(),
                        });
                    }
                    ext = RouteRuleExt::BypassOnly;
                    NativeRouteAction::SetOptions(RouteOptions::default())
                }
            }
            "reject" => {
                let method_path = action.field_path("method");
                let method = match optional_string(&mut action, "method")?.as_deref() {
                    None | Some("default") => RejectMethod::Default,
                    Some("drop") => RejectMethod::Drop,
                    Some("reply") => RejectMethod::Reply,
                    Some(_) => {
                        return Err(invalid(
                            method_path,
                            "supported reject methods are default, drop, and reply",
                        ));
                    }
                };
                if method == RejectMethod::Reply {
                    let own_allows_icmp = when
                        .as_ref()
                        .is_none_or(|w| w.route_network_truth(RouteNetwork::Icmp) != Truth::False);
                    if let Some(current_table) = self.active.last() {
                        self.sub_reply_rules
                            .entry(current_table.clone())
                            .or_default()
                            .push((path.to_owned(), own_allows_icmp));
                    } else if !own_allows_icmp {
                        return Err(invalid(
                            action.field_path("method"),
                            "reject method \"reply\" cannot match when route rule statically excludes network \"icmp\"",
                        ));
                    }
                }
                ext = RouteRuleExt::Reject(method);
                NativeRouteAction::Reject
            }
            "hijackDns" => NativeRouteAction::HijackDns,
            "setOptions" => {
                let opts = options(&mut action, self.tun_platform, self.warnings)?;
                if opts == RouteOptions::default() {
                    return Err(invalid(
                        action.path(),
                        "setOptions requires at least one option",
                    ));
                }
                NativeRouteAction::SetOptions(opts)
            }
            "resolve" => {
                let override_destination = optional_bool(&mut action, "overrideDest")?.unwrap_or(false);
                let opts = super::dns::parse_options(&mut action)?.unwrap_or_default();
                self.dns.note_query_options(opts);
                let resolver = optional_string(&mut action, "resolver")?
                    .map(|tag| self.dns.link(&tag, &action.field_path("resolver")))
                    .transpose()?;
                NativeRouteAction::Resolve {
                    options: opts,
                    resolver,
                    override_destination,
                }
            }
            "sniff" => {
                let override_dest = optional_bool(&mut action, "overrideDest")?.unwrap_or(false);
                let timeout_path = action.field_path("timeoutMs");
                let timeout_ms = if let Some(val) = action.take_exact("timeoutMs") {
                    let Some(ms) = val.as_u64() else {
                        return Err(invalid(timeout_path, "sniff timeoutMs must be a positive integer"));
                    };
                    if ms == 0 {
                        return Err(invalid(timeout_path, "sniff timeoutMs must be greater than 0"));
                    }
                    ms
                } else {
                    300
                };
                let protocols_path = action.field_path("protocols");
                let protocols = if let Some(val) = action.take_exact("protocols") {
                    let mut list = Vec::new();
                    let mut seen = HashSet::new();
                    for (idx, item) in nonempty_array(val, &protocols_path)?.into_iter().enumerate() {
                        let ipath = format!("{protocols_path}[{idx}]");
                        let raw = string(item, &ipath)?;
                        let proto = SniffProtocol::parse(&raw).ok_or_else(|| {
                            invalid(&ipath, "unknown sniff protocol")
                        })?;
                        if !seen.insert(proto) {
                            return Err(invalid(&ipath, "duplicate protocol in sniff.protocols"));
                        }
                        list.push(proto);
                    }
                    SniffProtocolMask::from_slice(&list)
                } else {
                    SniffProtocolMask::ALL
                };
                let exclude_path = action.field_path("excludeRuleSets");
                let exclude_rule_sets = if let Some(val) = action.take_exact("excludeRuleSets") {
                    let Value::Array(items) = val else {
                        return Err(wrong_type(&exclude_path, "array"));
                    };
                    let mut tags = Vec::with_capacity(items.len());
                    for (idx, item) in items.into_iter().enumerate() {
                        tags.push(string(item, &format!("{exclude_path}[{idx}]"))?);
                    }
                    self.rule_sets
                        .sniff_exclude_conditions(&tags, &exclude_path, self.warnings)?
                } else {
                    Box::new([])
                };
                ext = RouteRuleExt::Sniff(Arc::new(SniffRulePlan {
                    override_dest,
                    protocols,
                    timeout_ms,
                    exclude_rule_sets,
                }));
                NativeRouteAction::SetOptions(RouteOptions::default())
            }
            "subRule" => {
                let tag = required_string(&mut action, "target")?;
                let table = self.table(&tag, &action.field_path("target"))?;
                self.used.insert(tag.clone());
                sub_target = Some(tag);
                height = table.height;
                NativeRouteAction::SubRule {
                    rules: table.rules,
                    always_terminates: table.always_terminates,
                }
            }
            _ => {
                return Err(invalid(
                    action.field_path("type"),
                    "unsupported route action",
                ));
            }
        };
        action.finish()?;
        Ok((
            NativeRouteRule {
                when,
                audit_tag,
                action: parsed,
                ext,
            },
            height,
            sub_target,
        ))
    }
}

fn options(
    action: &mut JsonObject,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<RouteOptions, ConfigError> {
    let address = optional_string(action, "overrideAddress")?
        .map(|value| host(&value, &action.field_path("overrideAddress")))
        .transpose()?;
    let port = action
        .take_exact("overridePort")
        .map(|value| port(&value, &action.field_path("overridePort")))
        .transpose()?;
    let udp_timeout_path = action.field_path("udpTimeoutSecs");
    let udp_timeout_secs = action
        .take_exact("udpTimeoutSecs")
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| invalid(&udp_timeout_path, "udpTimeoutSecs must be a non-negative integer"))
        })
        .transpose()?;
    let udp_nat = super::tun::parse_route_udp_nat(action)?;
    let udp_disable_domain_unmapping = optional_bool(action, "udpDisableDomainUnmapping")?;
    let udp_connect = optional_bool(action, "udpConnect")?;
    let tcp_fragment = if let Some(obj) = take_object(action, "tcpFragment")? {
        Some(Arc::new(parse_tcp_fragment(obj, warnings)?))
    } else {
        None
    };
    let tls_spoof = if let Some(obj) = take_object(action, "tlsSpoof")? {
        Some(Arc::new(parse_tls_spoof(obj, tun_platform, warnings)?))
    } else {
        None
    };
    let udp_noise = if let Some(obj) = take_object(action, "udpNoise")? {
        Some(Arc::new(parse_udp_noise(obj, warnings)?))
    } else {
        None
    };
    let network_selection = if let Some(obj) = take_object(action, "networkSelection")? {
        Some(Arc::new(parse_network_selection(obj, warnings)?))
    } else {
        None
    };
    Ok(RouteOptions {
        address,
        port,
        udp_timeout_secs,
        udp_nat,
        udp_disable_domain_unmapping,
        udp_connect,
        tcp_fragment,
        tls_spoof,
        udp_noise,
        network_selection,
    })
}

#[cfg(test)]
#[path = "../unit_tests/native_route_extended_tests.rs"]
mod route_extended_config_tests;

#[cfg(test)]
mod route_validation_tests {
    use serde_json::json;

    use crate::parse_native_config_json;

    #[test]
    fn route_rejects_empty_dhcp_lease_files_and_warns_sub_rule_dead_rules() {
        let base_in = json!([{
            "tag": "s",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 18943},
            "settings": {"versions": ["5"], "udpRelay": false}
        }]);

        // Negative: empty route.dhcpLeaseFiles must be rejected.
        let empty_dhcp = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": base_in,
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "dhcpLeaseFiles": [],
                "final": "direct"
            }
        });
        let err = parse_native_config_json(&empty_dhcp.to_string())
            .expect_err("empty route.dhcpLeaseFiles must fail");
        assert!(err.to_string().contains("dhcpLeaseFiles"), "{err}");

        // Positive: dead rule inside route.subRules emits unreachable warning.
        let sub_dead = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": base_in,
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "subRules": {
                    "sub": [
                        {"action": {"type": "route", "outbound": "direct"}},
                        {"when": {"domain": ["dead.example"]}, "action": {"type": "reject"}}
                    ]
                },
                "rules": [
                    {"when": {"domain": ["go.example"]}, "action": {"type": "subRule", "target": "sub"}}
                ],
                "final": "direct"
            }
        });
        let plan = parse_native_config_json(&sub_dead.to_string()).unwrap();
        assert!(
            plan.warnings().iter().any(|w| {
                w.path == "$.route.subRules.sub[0]"
                    && w.message.contains("subsequent rules in sub-rule table are unreachable")
            }),
            "expected sub-rule dead-rule warning, got {:?}",
            plan.warnings()
        );
    }
}

#[cfg(test)]
#[path = "../unit_tests/subrule_tun_hijack_reachability_tests.rs"]
mod subrule_tun_hijack_reachability_tests;
