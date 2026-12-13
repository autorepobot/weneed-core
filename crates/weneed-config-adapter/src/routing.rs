// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;

use weneed_routing_core::{Resolver, RouteRule, Router, RoutingStrategy};

/// Public routing-DNS policy after JSON configuration conversion.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RoutingDomainStrategy {
    #[default]
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

impl RoutingDomainStrategy {
    const fn runtime(self) -> RoutingStrategy {
        match self {
            Self::AsIs => RoutingStrategy::AsIs,
            Self::IpIfNonMatch => RoutingStrategy::IpIfNonMatch,
            Self::IpOnDemand => RoutingStrategy::IpOnDemand,
        }
    }
}

/// Implemented destination network condition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoutingNetwork {
    Tcp,
    Udp,
}

/// Implemented official domain rule kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoutingDomainKind {
    Full,
    Suffix,
    Substring,
}

/// One validated domain condition, preserving its official source value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutingDomainPlan {
    kind: RoutingDomainKind,
    value: String,
}

impl RoutingDomainPlan {
    #[must_use]
    pub const fn kind(&self) -> RoutingDomainKind {
        self.kind
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// One validated literal IP or CIDR condition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoutingIpPlan {
    address: IpAddr,
    prefix: u8,
}

impl RoutingIpPlan {
    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.address
    }

    #[must_use]
    pub const fn prefix(self) -> u8 {
        self.prefix
    }
}

/// One inclusive destination-port condition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoutingPortPlan {
    from: u16,
    to: u16,
}

impl RoutingPortPlan {
    #[must_use]
    pub const fn from(self) -> u16 {
        self.from
    }

    #[must_use]
    pub const fn to(self) -> u16 {
        self.to
    }
}

/// One ordered, validated official routing rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutingRulePlan {
    outbound_tag: String,
    rule_tag: Option<String>,
    networks: Vec<RoutingNetwork>,
    ports: Vec<RoutingPortPlan>,
    domains: Vec<RoutingDomainPlan>,
    ips: Vec<RoutingIpPlan>,
    runtime_rule: RouteRule,
}

impl RoutingRulePlan {
    #[must_use]
    pub fn outbound_tag(&self) -> &str {
        &self.outbound_tag
    }

    #[must_use]
    pub fn rule_tag(&self) -> Option<&str> {
        self.rule_tag.as_deref()
    }

    #[must_use]
    pub fn networks(&self) -> &[RoutingNetwork] {
        &self.networks
    }

    #[must_use]
    pub fn ports(&self) -> &[RoutingPortPlan] {
        &self.ports
    }

    #[must_use]
    pub fn domains(&self) -> &[RoutingDomainPlan] {
        &self.domains
    }

    #[must_use]
    pub fn ips(&self) -> &[RoutingIpPlan] {
        &self.ips
    }
}

/// Local process, Android package, and OS user/UID collection policy (`route.findProcess`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FindProcessMode {
    #[default]
    Auto,
    Always,
    Off,
}

/// Validated routing plan with an explicit conversion into the routing core.
#[derive(Clone, Debug, Default)]
pub struct RoutingPlan {
    strategy: RoutingDomainStrategy,
    rules: Vec<RoutingRulePlan>,
    final_outbound: Option<String>,
    native_rules: Option<Vec<weneed_routing_core::NativeRouteRule>>,
    hijacks_dns: bool,
    find_process: FindProcessMode,
    process_static: bool,
    process_live_sets: Vec<std::sync::Arc<weneed_routing_core::LiveRuleSet>>,
    route_modes: Option<std::sync::Arc<weneed_routing_core::RouteModeState>>,
}

impl PartialEq for RoutingPlan {
    fn eq(&self, other: &Self) -> bool {
        self.strategy == other.strategy
            && self.rules == other.rules
            && self.final_outbound == other.final_outbound
            && self.native_rules == other.native_rules
            && self.hijacks_dns == other.hijacks_dns
            && self.find_process == other.find_process
            && self.process_static == other.process_static
            && self.process_live_sets == other.process_live_sets
            && self
                .route_modes
                .as_ref()
                .map(|m| (m.modes(), m.default_index()))
                == other
                    .route_modes
                    .as_ref()
                    .map(|m| (m.modes(), m.default_index()))
    }
}

impl Eq for RoutingPlan {}

impl RoutingPlan {
    pub(crate) fn native(
        final_outbound: Option<String>,
        native_rules: Vec<weneed_routing_core::NativeRouteRule>,
        hijacks_dns: bool,
    ) -> Self {
        let mut plan = Self {
            final_outbound,
            native_rules: Some(native_rules),
            hijacks_dns,
            ..Self::default()
        };
        let static_uses = plan.uses_static_process_predicate();
        let live_sets = plan.live_rule_sets();
        plan.set_process_gate(FindProcessMode::Auto, static_uses, live_sets);
        plan
    }

    pub(crate) fn with_route_modes(
        mut self,
        route_modes: Option<std::sync::Arc<weneed_routing_core::RouteModeState>>,
    ) -> Self {
        self.route_modes = route_modes;
        self
    }

    pub(crate) fn with_find_process(mut self, find_process: FindProcessMode) -> Self {
        self.find_process = find_process;
        self
    }

    pub(crate) fn set_process_gate(
        &mut self,
        find_process: FindProcessMode,
        static_uses: bool,
        live_sets: Vec<std::sync::Arc<weneed_routing_core::LiveRuleSet>>,
    ) {
        self.find_process = find_process;
        self.process_static = static_uses;
        self.process_live_sets = live_sets;
    }

    /// Configured `route.findProcess` policy (`auto` when omitted).
    #[must_use]
    pub const fn find_process(&self) -> FindProcessMode {
        self.find_process
    }

    /// Reports whether any static route rule (excluding dynamic `LiveRuleSet`s) uses a process predicate.
    #[must_use]
    pub fn uses_static_process_predicate(&self) -> bool {
        self.native_rules
            .as_deref()
            .is_some_and(route_rules_use_static_process_predicate)
    }

    /// Reports whether any reachable native route rule (or referenced live rule set)
    /// currently evaluates a process, Android package, or OS user/UID predicate.
    #[must_use]
    pub fn uses_process_predicate(&self) -> bool {
        self.native_rules
            .as_deref()
            .is_some_and(route_rules_use_process_predicate)
    }

    /// Reports whether runtime process/owner lookup should execute under `route.findProcess`
    /// across both static predicates and live rule sets.
    #[must_use]
    pub fn should_collect_process(&self) -> bool {
        match self.find_process {
            FindProcessMode::Off => false,
            FindProcessMode::Always => true,
            FindProcessMode::Auto => {
                self.process_static
                    || self
                        .process_live_sets
                        .iter()
                        .any(|live| live.uses_process_predicate())
            }
        }
    }

    /// Returns all live rule sets referenced by reachable native route rules or sub-rules.
    #[must_use]
    pub fn live_rule_sets(&self) -> Vec<std::sync::Arc<weneed_routing_core::LiveRuleSet>> {
        let mut out = Vec::new();
        if let Some(rules) = self.native_rules.as_deref() {
            collect_route_live_rule_sets(rules, &mut out);
        }
        out
    }

    /// Runtime `route.modes` selector state, when configured.
    #[must_use]
    pub const fn route_modes(
        &self,
    ) -> Option<&std::sync::Arc<weneed_routing_core::RouteModeState>> {
        self.route_modes.as_ref()
    }

    /// Outbound selected when no rule matches a native configuration.
    #[must_use]
    pub fn final_outbound(&self) -> Option<&str> {
        self.final_outbound.as_deref()
    }

    /// Whether a reachable native rule transfers traffic to the DNS frontend.
    #[must_use]
    pub const fn hijacks_dns(&self) -> bool {
        self.hijacks_dns
    }

    #[must_use]
    pub const fn strategy(&self) -> RoutingDomainStrategy {
        self.strategy
    }

    #[must_use]
    pub fn rules(&self) -> &[RoutingRulePlan] {
        &self.rules
    }

    /// Native typed routing rules when parsed from a native JSON document.
    #[must_use]
    pub fn native_rules(&self) -> Option<&[weneed_routing_core::NativeRouteRule]> {
        self.native_rules.as_deref()
    }

    /// Builds a router from the compiled plan without reinterpreting public JSON.
    #[must_use]
    pub fn build_router<R: Resolver>(&self, resolver: R) -> Router<R> {
        let router = Router::new(
            self.strategy.runtime(),
            self.rules
                .iter()
                .map(|rule| rule.runtime_rule.clone())
                .collect(),
            resolver,
        );
        let router = if let Some(rules) = &self.native_rules {
            router.with_native_rules(rules.clone())
        } else {
            router
        };
        match self.final_outbound() {
            Some(tag) => router.with_final_outbound(tag),
            None => router,
        }
    }
}

pub(crate) fn condition_uses_static_process_predicate(
    condition: &weneed_routing_core::Condition,
) -> bool {
    match condition {
        weneed_routing_core::Condition::ProcessName(_)
        | weneed_routing_core::Condition::ProcessNameRegex(_)
        | weneed_routing_core::Condition::ProcessPath(_)
        | weneed_routing_core::Condition::ProcessPathRegex(_)
        | weneed_routing_core::Condition::PackageName(_)
        | weneed_routing_core::Condition::PackageNameRegex(_)
        | weneed_routing_core::Condition::OsUser(_)
        | weneed_routing_core::Condition::OsUid(_) => true,
        weneed_routing_core::Condition::All(children)
        | weneed_routing_core::Condition::Any(children) => {
            children.iter().any(condition_uses_static_process_predicate)
        }
        weneed_routing_core::Condition::Not(inner) => condition_uses_static_process_predicate(inner),
        weneed_routing_core::Condition::RuleSets(sets) => sets
            .iter()
            .any(|set| condition_uses_static_process_predicate(set)),
        _ => false,
    }
}

pub(crate) fn route_rules_use_static_process_predicate(
    rules: &[weneed_routing_core::NativeRouteRule],
) -> bool {
    rules.iter().any(|rule| {
        rule.when
            .as_ref()
            .is_some_and(condition_uses_static_process_predicate)
            || match &rule.action {
                weneed_routing_core::NativeRouteAction::SubRule { rules, .. } => {
                    route_rules_use_static_process_predicate(rules)
                }
                _ => false,
            }
    })
}

pub(crate) fn route_rules_use_process_predicate(rules: &[weneed_routing_core::NativeRouteRule]) -> bool {
    rules.iter().any(|rule| {
        rule.when
            .as_ref()
            .is_some_and(weneed_routing_core::Condition::uses_process_predicate)
            || match &rule.action {
                weneed_routing_core::NativeRouteAction::SubRule { rules, .. } => {
                    route_rules_use_process_predicate(rules)
                }
                _ => false,
            }
    })
}

pub(crate) fn collect_condition_live_rule_sets(
    condition: &weneed_routing_core::Condition,
    out: &mut Vec<std::sync::Arc<weneed_routing_core::LiveRuleSet>>,
) {
    match condition {
        weneed_routing_core::Condition::Live(live) => {
            if !out.iter().any(|existing| std::sync::Arc::ptr_eq(existing, live)) {
                out.push(std::sync::Arc::clone(live));
            }
        }
        weneed_routing_core::Condition::All(items)
        | weneed_routing_core::Condition::Any(items) => {
            for item in items {
                collect_condition_live_rule_sets(item, out);
            }
        }
        weneed_routing_core::Condition::Not(inner) => {
            collect_condition_live_rule_sets(inner, out);
        }
        weneed_routing_core::Condition::RuleSets(sets)
        | weneed_routing_core::Condition::SourceRuleSets(sets)
        | weneed_routing_core::Condition::DnsResponseRuleSets(sets) => {
            for set in sets {
                collect_condition_live_rule_sets(set, out);
            }
        }
        _ => {}
    }
}

fn collect_route_live_rule_sets(
    rules: &[weneed_routing_core::NativeRouteRule],
    out: &mut Vec<std::sync::Arc<weneed_routing_core::LiveRuleSet>>,
) {
    for rule in rules {
        if let Some(when) = &rule.when {
            collect_condition_live_rule_sets(when, out);
        }
        if let weneed_routing_core::NativeRouteAction::SubRule { rules, .. } = &rule.action {
            collect_route_live_rule_sets(rules, out);
        }
    }
}
