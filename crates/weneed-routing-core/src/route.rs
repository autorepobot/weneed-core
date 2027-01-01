// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use crate::dns::normalize_answers;
use crate::inbound::InboundIdentity;
use crate::native::{
    IngressContext, MatchTarget, NativeRouteAction, NativeRouteRule, RejectMethod,
    RouteOptions, RouteRuleExt,
};
use crate::neighbor::canonicalize_ip;
use crate::sniff::SniffRulePlan;
use crate::{
    Destination, DnsQueryOptions, DnsResolverId, DomainName, Host, Network, ResolveError,
    ResolveQuery, Resolver,
};

/// Controls when target domains may be resolved during route matching.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RoutingStrategy {
    /// Match only the original domain or IP.
    #[default]
    AsIs,
    /// Resolve only after a complete first pass has no match.
    IpIfNonMatch,
    /// Resolve lazily when an IP condition is first evaluated.
    IpOnDemand,
}

/// Inclusive destination port interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortRange {
    from: u16,
    to: u16,
}

impl PortRange {
    /// Creates an inclusive range.
    ///
    /// # Errors
    ///
    /// Rejects a reversed range.
    pub const fn new(from: u16, to: u16) -> Result<Self, RouteError> {
        if from > to {
            return Err(RouteError::InvalidPortRange { from, to });
        }
        Ok(Self { from, to })
    }

    /// Creates a one-port range.
    #[must_use]
    pub const fn single(port: u16) -> Self {
        Self {
            from: port,
            to: port,
        }
    }

    pub(crate) const fn contains(self, port: u16) -> bool {
        self.from <= port && port <= self.to
    }
}

/// Case-insensitive domain condition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainPattern {
    /// Exact domain.
    Full(Box<str>),
    /// Domain itself or one of its subdomains.
    Suffix(Box<str>),
    /// Arbitrary substring.
    Substring(Box<str>),
}

impl DomainPattern {
    /// Creates an exact-domain condition.
    ///
    /// # Errors
    ///
    /// Rejects an invalid domain-shaped value.
    pub fn full(value: impl Into<String>) -> Result<Self, RouteError> {
        Ok(Self::Full(domain_pattern_value(value)?))
    }

    /// Creates a suffix-domain condition.
    ///
    /// # Errors
    ///
    /// Rejects an invalid domain-shaped value.
    pub fn suffix(value: impl Into<String>) -> Result<Self, RouteError> {
        Ok(Self::Suffix(domain_pattern_value(value)?))
    }

    /// Creates a substring condition.
    ///
    /// # Errors
    ///
    /// Rejects an empty or invalid domain-shaped value.
    pub fn substring(value: impl Into<String>) -> Result<Self, RouteError> {
        Ok(Self::Substring(pattern_value(value)?))
    }

    pub(crate) fn matches(&self, domain: &DomainName) -> bool {
        let text = domain.canonical();
        let domain = domain_match_key(text);
        match self {
            Self::Full(expected) => domain == expected.as_ref(),
            Self::Suffix(expected) => {
                domain == expected.as_ref()
                    || domain
                        .strip_suffix(expected.as_ref())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            Self::Substring(expected) => text.contains(expected.as_ref()),
        }
    }
}

fn domain_match_key(name: &str) -> &str {
    match name {
        "." => ".",
        _ => name.strip_suffix('.').unwrap_or(name),
    }
}

fn domain_pattern_value(value: impl Into<String>) -> Result<Box<str>, RouteError> {
    DomainName::new(value)
        .map(|domain| domain_match_key(domain.canonical()).into())
        .map_err(RouteError::InvalidDomainPattern)
}

fn pattern_value(value: impl Into<String>) -> Result<Box<str>, RouteError> {
    DomainName::new(value)
        .map(|domain| domain.canonical().to_owned().into_boxed_str())
        .map_err(RouteError::InvalidDomainPattern)
}

/// Canonical IPv4 or IPv6 CIDR prefix.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct IpPrefix {
    network: IpAddr,
    prefix: u8,
}

impl IpPrefix {
    /// Creates a canonical prefix by masking host bits.
    ///
    /// # Errors
    ///
    /// Rejects a prefix wider than its address family.
    pub fn new(address: IpAddr, prefix: u8) -> Result<Self, RouteError> {
        let network = match address {
            IpAddr::V4(address) => {
                if prefix > 32 {
                    return Err(RouteError::InvalidIpPrefix {
                        address: IpAddr::V4(address),
                        prefix,
                    });
                }
                let mask = mask_v4(prefix);
                IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
            }
            IpAddr::V6(address) => {
                if prefix > 128 {
                    return Err(RouteError::InvalidIpPrefix {
                        address: IpAddr::V6(address),
                        prefix,
                    });
                }
                let mask = mask_v6(prefix);
                IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
            }
        };
        Ok(Self { network, prefix })
    }

    /// Returns the masked network address in its configured address family.
    #[must_use]
    pub const fn network(self) -> IpAddr {
        self.network
    }

    /// Returns the number of leading network bits.
    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        self.prefix
    }

    /// Tests whether this prefix covers an entire subnet in the same family.
    #[must_use]
    pub fn contains_prefix(self, subnet: Self) -> bool {
        self.prefix <= subnet.prefix && self.contains(subnet.network)
    }

    /// Returns whether an address belongs to this prefix.
    #[must_use]
    pub fn contains(self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                u32::from(network) == (u32::from(address) & mask_v4(self.prefix))
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                u128::from(network) == (u128::from(address) & mask_v6(self.prefix))
            }
            _ => false,
        }
    }
}

const fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Conjunctive route condition categories.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RouteConditions {
    networks: Vec<Network>,
    ports: Vec<PortRange>,
    domains: Vec<DomainPattern>,
    ips: Vec<IpPrefix>,
}

impl RouteConditions {
    /// Creates an empty condition set for builder-style construction.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            networks: Vec::new(),
            ports: Vec::new(),
            domains: Vec::new(),
            ips: Vec::new(),
        }
    }

    /// Adds alternative network values.
    #[must_use]
    pub fn with_networks(mut self, networks: impl IntoIterator<Item = Network>) -> Self {
        self.networks.extend(networks);
        self.networks.sort_unstable_by_key(|network| match network {
            Network::Tcp => 0,
            Network::Udp => 1,
        });
        self.networks.dedup();
        self
    }

    /// Adds alternative destination port ranges.
    #[must_use]
    pub fn with_ports(mut self, ports: impl IntoIterator<Item = PortRange>) -> Self {
        self.ports.extend(ports);
        self
    }

    /// Adds alternative domain patterns.
    #[must_use]
    pub fn with_domains(mut self, domains: impl IntoIterator<Item = DomainPattern>) -> Self {
        self.domains.extend(domains);
        self
    }

    /// Adds alternative target IP prefixes.
    #[must_use]
    pub fn with_ips(mut self, ips: impl IntoIterator<Item = IpPrefix>) -> Self {
        self.ips.extend(ips);
        self
    }

    fn is_empty(&self) -> bool {
        self.networks.is_empty()
            && self.ports.is_empty()
            && self.domains.is_empty()
            && self.ips.is_empty()
    }

    fn matches_without_ips(&self, target: &Destination) -> bool {
        if !self.networks.is_empty() && !self.networks.contains(&target.network()) {
            return false;
        }
        if !self.ports.is_empty() && !self.ports.iter().any(|range| range.contains(target.port())) {
            return false;
        }
        if !self.domains.is_empty() {
            let Host::Domain(domain) = target.host() else {
                return false;
            };
            if !self.domains.iter().any(|pattern| pattern.matches(domain)) {
                return false;
            }
        }
        true
    }
}

/// One validated ordered routing rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteRule {
    outbound_tag: Box<str>,
    rule_tag: Option<Box<str>>,
    conditions: RouteConditions,
}

impl RouteRule {
    /// Creates a rule. An empty rule is rejected rather than matching all
    /// traffic accidentally.
    ///
    /// # Errors
    ///
    /// Rejects an empty outbound tag, empty rule tag, or empty conditions.
    pub fn new(
        outbound_tag: impl Into<Box<str>>,
        rule_tag: Option<impl Into<Box<str>>>,
        conditions: RouteConditions,
    ) -> Result<Self, RouteError> {
        let outbound_tag = outbound_tag.into();
        if outbound_tag.is_empty() {
            return Err(RouteError::EmptyOutboundTag);
        }
        let rule_tag = rule_tag.map(Into::into);
        if rule_tag.as_deref().is_some_and(str::is_empty) {
            return Err(RouteError::EmptyRuleTag);
        }
        if conditions.is_empty() {
            return Err(RouteError::EmptyConditions);
        }
        Ok(Self {
            outbound_tag,
            rule_tag,
            conditions,
        })
    }
}

/// DNS observation attached to a route decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteResolution {
    /// No route condition requested DNS.
    NotUsed,
    /// A domain was resolved exactly once for this decision.
    Resolved(Vec<IpAddr>),
    /// DNS failed, but a later condition selected a route without those IPs.
    Failed(ResolveError),
}

/// Immutable first-match route result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteDecision {
    outbound_tag: Box<str>,
    rule_tag: Option<Box<str>>,
    target: Destination,
    dial_target: Option<Destination>,
    dial_addresses: Vec<IpAddr>,
    options: RouteOptions,
    resolution: RouteResolution,
    matched_asn: Option<Box<str>>,
    audit_tags: Box<[Box<str>]>,
}

impl RouteDecision {
    /// Selected outbound tag.
    #[must_use]
    pub fn outbound_tag(&self) -> &str {
        &self.outbound_tag
    }

    /// Optional configured rule identity.
    #[must_use]
    pub fn rule_tag(&self) -> Option<&str> {
        self.rule_tag.as_deref()
    }

    /// Original target, never rewritten by routing DNS.
    #[must_use]
    pub const fn target(&self) -> &Destination {
        &self.target
    }

    /// Target after applying the selected terminal action's explicit overrides.
    #[must_use]
    pub fn dial_target(&self) -> &Destination {
        self.dial_target.as_ref().unwrap_or(&self.target)
    }

    /// Ordered addresses supplied by a successful destination-replacing DNS rule.
    #[must_use]
    pub fn dial_addresses(&self) -> &[IpAddr] {
        &self.dial_addresses
    }

    /// Accumulated route overrides (`udpTimeoutSecs`, `tcpFragment`, `tlsSpoof`, `udpNoise`, `networkSelection`, etc.).
    #[must_use]
    pub const fn options(&self) -> &RouteOptions {
        &self.options
    }

    /// Routing-DNS observation for diagnostics and tests.
    #[must_use]
    pub const fn resolution(&self) -> &RouteResolution {
        &self.resolution
    }

    /// Diagnostic `"AS<num> <org>"` label if an ASN MMDB rule set matched a selected rule.
    #[must_use]
    pub fn matched_asn(&self) -> Option<&str> {
        self.matched_asn.as_deref()
    }

    /// Hit-ordered deduplicated `auditTag` annotations collected during rule evaluation.
    #[must_use]
    pub fn audit_tags(&self) -> &[Box<str>] {
        &self.audit_tags
    }
}

/// Ordered route matcher with an injected resolver.
#[derive(Debug)]
pub struct Router<R> {
    strategy: RoutingStrategy,
    rules: Vec<RouteRule>,
    final_outbound: Option<Box<str>>,
    native_rules: Option<Vec<NativeRouteRule>>,
    resolver: R,
}

impl<R: Resolver> Router<R> {
    /// Creates a router. Empty rule sets are valid and produce no route.
    #[must_use]
    pub fn new(strategy: RoutingStrategy, rules: Vec<RouteRule>, resolver: R) -> Self {
        Self {
            strategy,
            rules,
            final_outbound: None,
            native_rules: None,
            resolver,
        }
    }

    /// Assigns the explicitly configured outbound for a rule miss.
    #[must_use]
    pub fn with_final_outbound(mut self, tag: &str) -> Self {
        self.final_outbound = Some(tag.into());
        self
    }

    /// Installs the native condition tree rules in declaration order.
    #[must_use]
    pub fn with_native_rules(mut self, rules: Vec<NativeRouteRule>) -> Self {
        if let Some(env) = NativeRouteRule::find_shared_route_env(&rules) {
            env.retain_installed_host_inputs(&rules);
        }
        self.native_rules = Some(rules);
        self
    }

    /// Returns the shared runtime environment coordinator attached to native rules, if present.
    #[must_use]
    pub fn shared_route_env(&self) -> Option<&std::sync::Arc<crate::neighbor::SharedRouteEnv>> {
        self.native_rules
            .as_deref()
            .and_then(NativeRouteRule::find_shared_route_env)
    }

    /// Selects the first matching rule without mutating the target.
    ///
    /// # Errors
    ///
    /// Returns a DNS error only when DNS was required and no independent rule
    /// matched. There is no implicit direct-route fallback.
    pub fn pick_route(&self, target: &Destination) -> Result<Option<RouteDecision>, RouteError> {
        self.pick_route_with_resolver(target, &self.resolver)
    }

    /// Selects a route using this request's resolver and the original rules.
    ///
    /// A runtime can attach its current deadline and cancellation to the
    /// supplied resolver without rebuilding the router or mutating the target.
    ///
    /// # Errors
    ///
    /// Returns the same required-resolution failures as [`Self::pick_route`].
    pub fn pick_route_with_resolver<Q: Resolver>(
        &self,
        target: &Destination,
        resolver: &Q,
    ) -> Result<Option<RouteDecision>, RouteError> {
        self.pick_route_with_source(target, resolver, None)
    }

    /// Selects a route with the ingress peer supplied by the request owner.
    ///
    /// # Errors
    /// Returns a route rejection or the same resolution failures as [`Self::pick_route`].
    pub fn pick_route_with_source<Q: Resolver>(
        &self,
        target: &Destination,
        resolver: &Q,
        source: Option<SocketAddr>,
    ) -> Result<Option<RouteDecision>, RouteError> {
        self.pick_route_with_inbound(target, resolver, source, None)
    }

    /// Selects a route using the admitting inbound and any available peer address.
    ///
    /// # Errors
    /// Returns a route rejection or the same resolution failures as [`Self::pick_route`].
    pub fn pick_route_with_inbound<Q: Resolver>(
        &self,
        target: &Destination,
        resolver: &Q,
        source: Option<SocketAddr>,
        inbound: Option<&InboundIdentity>,
    ) -> Result<Option<RouteDecision>, RouteError> {
        self.pick_route_with_ingress(target, resolver, IngressContext { source, inbound, ..IngressContext::default() })
    }

    /// Returns native typed routing rules when this router was constructed from a native config.
    #[must_use]
    pub fn native_rules(&self) -> Option<&[NativeRouteRule]> {
        self.native_rules.as_deref()
    }

    /// Returns the configured final fallback outbound tag, if any.
    #[must_use]
    pub fn final_outbound(&self) -> Option<&str> {
        self.final_outbound.as_deref()
    }

    /// Selects a route with authenticated context from the admitting frontend.
    ///
    /// # Errors
    /// Returns a route rejection or the same resolution failures as [`Self::pick_route`].
    pub fn pick_route_with_ingress<Q: Resolver>(
        &self,
        target: &Destination,
        resolver: &Q,
        ingress: IngressContext<'_>,
    ) -> Result<Option<RouteDecision>, RouteError> {
        if let Some(rules) = &self.native_rules {
            return self.evaluate_native(rules, target, Some(resolver), &ingress);
        }
        let mut cache = ResolutionCache::new(resolver, target);
        let decision = match self.strategy {
            RoutingStrategy::AsIs => Ok(self.evaluate(target, false, &mut cache)),
            RoutingStrategy::IpOnDemand => self.evaluate_with_resolution(target, &mut cache),
            RoutingStrategy::IpIfNonMatch => {
                if let Some(decision) = self.evaluate(target, false, &mut cache) {
                    return Ok(Some(decision));
                }
                self.evaluate_with_resolution(target, &mut cache)
            }
        }?;
        Ok(decision.or_else(|| self.final_decision(target, &cache)))
    }

    /// Selects the first matching rule without performing route-time DNS.
    ///
    /// This deliberately ignores the configured [`RoutingStrategy`] for this
    /// call. Domain conditions still inspect the logical target, while IP
    /// conditions only inspect literal IP targets. The original target is
    /// preserved in the returned decision and the resolver is never invoked.
    #[must_use]
    pub fn pick_route_without_resolution(&self, target: &Destination) -> Option<RouteDecision> {
        let mut cache = ResolutionCache::new(&self.resolver, target);
        if let Some(rules) = &self.native_rules {
            self.evaluate_native::<R>(rules, target, None, &IngressContext::default())
                .ok()
                .flatten()
        } else {
            self.evaluate(target, false, &mut cache)
                .or_else(|| self.final_decision(target, &cache))
        }
    }

    /// Evaluates static routes with full [`IngressContext`], returning explicit rejections
    /// without performing route-time DNS. Callers can inspect a custom zero-DNS `resolver`
    /// after this call to detect whether any rule attempted DNS resolution.
    ///
    /// # Errors
    /// Returns [`RouteError`] when a rule explicitly rejects, intercepts DNS, or fails validation.
    pub fn pick_route_without_resolution_with_ingress<Q: Resolver>(
        &self,
        target: &Destination,
        resolver: &Q,
        ingress: IngressContext<'_>,
    ) -> Result<Option<RouteDecision>, RouteError> {
        if let Some(rules) = &self.native_rules {
            return self.evaluate_native(rules, target, Some(resolver), &ingress);
        }
        let mut cache = ResolutionCache::new(resolver, target);
        Ok(self
            .evaluate(target, false, &mut cache)
            .or_else(|| self.final_decision(target, &cache)))
    }

    fn final_decision<Q: Resolver>(
        &self,
        target: &Destination,
        cache: &ResolutionCache<'_, Q>,
    ) -> Option<RouteDecision> {
        self.final_outbound.as_ref().map(|tag| RouteDecision {
            outbound_tag: tag.clone(),
            rule_tag: None,
            target: target.clone(),
            dial_target: None,
            dial_addresses: Vec::new(),
            options: RouteOptions::default(),
            resolution: cache.report(),
            matched_asn: None,
            audit_tags: Box::default(),
        })
    }

    fn evaluate_native<Q: Resolver>(
        &self,
        rules: &[NativeRouteRule],
        target: &Destination,
        resolver: Option<&Q>,
        ingress: &IngressContext<'_>,
    ) -> Result<Option<RouteDecision>, RouteError> {
        let normalized = target
            .normalize_native()
            .map_err(RouteError::InvalidDestination)?;
        let shared_env = NativeRouteRule::find_shared_route_env(rules);
        let host_env_owned = shared_env.and_then(|env| {
            ingress
                .host_env
                .is_none()
                .then(|| env.route_host_snapshot())
                .flatten()
        });
        let neighbor_owned = shared_env.and_then(|env| {
            (!ingress.source_rewritten
                && env.is_neighbor_collection_active()
                && (ingress.source_mac.is_none() || ingress.source_hostname.is_none()))
            .then(|| ingress.source.map(|src| env.neighbor_resolver().lookup_ip(src.ip())))
            .flatten()
        });
        let effective_ingress = IngressContext {
            route_time: ingress.route_time.or_else(|| shared_env.map(|env| env.route_time())),
            host_env: ingress.host_env.or(host_env_owned.as_deref()),
            source_mac: if ingress.source_rewritten {
                None
            } else {
                ingress
                    .source_mac
                    .or_else(|| neighbor_owned.as_ref().and_then(|n| n.mac))
            },
            source_hostname: if ingress.source_rewritten {
                None
            } else {
                ingress
                    .source_hostname
                    .or_else(|| neighbor_owned.as_ref().and_then(|n| n.hostname.as_deref()))
            },
            ..*ingress
        };
        let mut evaluation = NativeEvaluation {
            target: &normalized,
            resolver,
            ingress: effective_ingress,
            resolution: RouteResolution::NotUsed,
            options: RouteOptions::default(),
            dial_addresses: Vec::new(),
            matched_asn: None,
            audit_tags: Vec::new(),
        };
        let outbound = evaluation
            .evaluate(rules)?
            .or(self.final_outbound.as_deref());
        Ok(outbound.map(|tag| {
            let dial_target = evaluation
                .dial_addresses
                .first()
                .map(|ip| {
                    Destination::new(
                        normalized.network(),
                        Host::Ip(*ip),
                        evaluation.options.port.unwrap_or(normalized.port()),
                    )
                })
                .or_else(|| evaluation.options.destination(&normalized))
                .or_else(|| (normalized != *target).then(|| normalized.clone()));
            RouteDecision {
                outbound_tag: tag.into(),
                rule_tag: None,
                target: target.clone(),
                dial_target,
                dial_addresses: evaluation.dial_addresses,
                options: evaluation.options,
                resolution: evaluation.resolution,
                matched_asn: evaluation.matched_asn,
                audit_tags: evaluation.audit_tags.into_boxed_slice(),
            }
        }))
    }

    fn evaluate_with_resolution<Q: Resolver>(
        &self,
        target: &Destination,
        cache: &mut ResolutionCache<'_, Q>,
    ) -> Result<Option<RouteDecision>, RouteError> {
        let decision = self.evaluate(target, true, cache);
        if matches!(cache.result.as_ref(), Some(Err(ResolveError::Cancelled))) {
            return Err(RouteError::ResolutionFailed(ResolveError::Cancelled));
        }
        if let Some(decision) = decision {
            return Ok(Some(decision));
        }
        match cache.result.as_ref() {
            Some(Err(error)) => Err(RouteError::ResolutionFailed(error.clone())),
            _ => Ok(None),
        }
    }

    fn evaluate<Q: Resolver>(
        &self,
        target: &Destination,
        allow_resolution: bool,
        cache: &mut ResolutionCache<'_, Q>,
    ) -> Option<RouteDecision> {
        for rule in &self.rules {
            if !rule.conditions.matches_without_ips(target) {
                continue;
            }
            if !matches_ip_condition(&rule.conditions, target, allow_resolution, cache) {
                continue;
            }
            return Some(RouteDecision {
                outbound_tag: rule.outbound_tag.clone(),
                rule_tag: rule.rule_tag.clone(),
                target: target.clone(),
                dial_target: None,
                dial_addresses: Vec::new(),
                options: RouteOptions::default(),
                resolution: cache.report(),
                matched_asn: None,
                audit_tags: Box::default(),
            });
        }
        None
    }
}

struct NativeEvaluation<'a, R> {
    target: &'a Destination,
    resolver: Option<&'a R>,
    ingress: IngressContext<'a>,
    resolution: RouteResolution,
    options: RouteOptions,
    dial_addresses: Vec<IpAddr>,
    matched_asn: Option<Box<str>>,
    audit_tags: Vec<Box<str>>,
}

impl<R: Resolver> NativeEvaluation<'_, R> {
    fn evaluate<'a>(
        &mut self,
        rules: &'a [NativeRouteRule],
    ) -> Result<Option<&'a str>, RouteError> {
        for rule in rules {
            if matches!(
                rule.ext,
                RouteRuleExt::EnvCarrier(_) | RouteRuleExt::BypassOnly
            ) {
                continue;
            }
            let ips = match &self.resolution {
                RouteResolution::Resolved(ips) => ips.as_slice(),
                _ => &[],
            };
            let target = MatchTarget::flow(self.target)
                .with_ingress(self.ingress)
                .with_resolved(ips);
            if !rule.matches(&target) {
                continue;
            }
            if self.matched_asn.is_none()
                && let Some(asn) = target.matched_asn()
            {
                self.matched_asn = Some(asn.into());
            }
            if let Some(audit_tag) = &rule.audit_tag
                && !self.audit_tags.iter().any(|existing| existing == audit_tag)
            {
                self.audit_tags.push(audit_tag.clone());
            }
            if matches!(rule.ext, RouteRuleExt::Sniff(_)) {
                continue;
            }
            match &rule.action {
                NativeRouteAction::Reject => return Err(RouteError::Rejected),
                NativeRouteAction::HijackDns => return Err(RouteError::DnsIntercept),
                NativeRouteAction::Outbound {
                    tag,
                    options: terminal,
                } => {
                    self.apply_options(terminal);
                    return Ok(Some(tag));
                }
                NativeRouteAction::SetOptions(update) => self.apply_options(update),
                NativeRouteAction::Resolve { options, resolver, override_destination } => {
                    self.resolve(*options, *resolver, *override_destination)?;
                }
                NativeRouteAction::SubRule { rules, .. } => {
                    if let Some(tag) = self.evaluate(rules)? {
                        return Ok(Some(tag));
                    }
                }
            }
        }
        Ok(None)
    }

    fn apply_options(&mut self, update: &RouteOptions) {
        if update.address.is_some() {
            self.dial_addresses.clear();
        }
        self.options.apply(update);
    }

    fn resolve(
        &mut self,
        options: crate::DnsQueryOptions,
        selected: Option<DnsResolverId>,
        override_destination: bool,
    ) -> Result<(), RouteError> {
        let (Host::Domain(domain), Some(resolver)) = (self.target.host(), self.resolver) else {
            return Ok(());
        };
        let query = options.address_families();
        let answer = resolver.lookup_with_options(selected, domain, query, options);
        self.resolution = match answer.and_then(|ips| normalize_answers(ips, query)) {
            Ok(ips) => {
                if override_destination {
                    self.options.address = None;
                    self.dial_addresses.clone_from(&ips);
                }
                RouteResolution::Resolved(ips)
            }
            Err(ResolveError::Cancelled) => {
                return Err(RouteError::ResolutionFailed(ResolveError::Cancelled));
            }
            Err(error) => RouteResolution::Failed(error),
        };
        Ok(())
    }
}

fn matches_ip_condition<R: Resolver>(
    conditions: &RouteConditions,
    target: &Destination,
    allow_resolution: bool,
    cache: &mut ResolutionCache<'_, R>,
) -> bool {
    if conditions.ips.is_empty() {
        return true;
    }
    match target.host() {
        Host::Ip(address) => conditions
            .ips
            .iter()
            .any(|prefix| prefix.contains(*address)),
        Host::Domain(_) if !allow_resolution => false,
        Host::Domain(_) => cache.resolve().is_ok_and(|addresses| {
            addresses.iter().any(|address| {
                conditions
                    .ips
                    .iter()
                    .any(|prefix| prefix.contains(*address))
            })
        }),
    }
}

struct ResolutionCache<'a, R> {
    resolver: &'a R,
    domain: Option<&'a DomainName>,
    result: Option<Result<Vec<IpAddr>, ResolveError>>,
}

impl<'a, R: Resolver> ResolutionCache<'a, R> {
    fn new(resolver: &'a R, target: &'a Destination) -> Self {
        let domain = match target.host() {
            Host::Domain(domain) => Some(domain),
            Host::Ip(_) => None,
        };
        Self {
            resolver,
            domain,
            result: None,
        }
    }

    fn resolve(&mut self) -> Result<&[IpAddr], &ResolveError> {
        let result = self.result.get_or_insert_with(|| {
            let Some(domain) = self.domain else {
                return Err(ResolveError::EmptyResponse);
            };
            self.resolver
                .lookup(domain, ResolveQuery::BOTH)
                .and_then(|answers| normalize_answers(answers, ResolveQuery::BOTH))
        });
        result.as_deref()
    }

    fn report(&self) -> RouteResolution {
        match &self.result {
            None => RouteResolution::NotUsed,
            Some(Ok(addresses)) => RouteResolution::Resolved(addresses.clone()),
            Some(Err(error)) => RouteResolution::Failed(error.clone()),
        }
    }
}

/// Route construction or lookup failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteError {
    /// The first matching native rule explicitly rejected the target.
    Rejected,
    /// The selected terminal action transfers the flow to the inbound DNS frontend.
    DnsIntercept,
    /// A runtime destination cannot be normalized as a native hostname.
    InvalidDestination(crate::DestinationError),
    /// Port interval is reversed.
    InvalidPortRange { from: u16, to: u16 },
    /// CIDR prefix exceeds its address width.
    InvalidIpPrefix { address: IpAddr, prefix: u8 },
    /// Domain matcher value is invalid.
    InvalidDomainPattern(crate::DestinationError),
    /// Outbound tag is empty.
    EmptyOutboundTag,
    /// Present rule tag is empty.
    EmptyRuleTag,
    /// Rule has no effective condition.
    EmptyConditions,
    /// DNS was required, failed, and no independent rule matched.
    ResolutionFailed(ResolveError),
}

impl fmt::Display for RouteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected => formatter.write_str("route rejected the target"),
            Self::DnsIntercept => formatter.write_str("route selected DNS interception"),
            Self::InvalidDestination(error) => error.fmt(formatter),
            Self::InvalidPortRange { from, to } => {
                write!(formatter, "invalid port range {from}-{to}")
            }
            Self::InvalidIpPrefix { address, prefix } => {
                write!(formatter, "invalid prefix {address}/{prefix}")
            }
            Self::InvalidDomainPattern(error) => {
                write!(formatter, "invalid domain pattern: {error}")
            }
            Self::EmptyOutboundTag => formatter.write_str("outbound tag is empty"),
            Self::EmptyRuleTag => formatter.write_str("rule tag is empty"),
            Self::EmptyConditions => formatter.write_str("route rule has no effective conditions"),
            Self::ResolutionFailed(error) => write!(formatter, "route DNS failed: {error}"),
        }
    }
}

impl std::error::Error for RouteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidDomainPattern(error) | Self::InvalidDestination(error) => Some(error),
            Self::ResolutionFailed(error) => Some(error),
            _ => None,
        }
    }
}

/// Kernel `tun.settings.autoRedirect` prematch verdict produced without DNS/I/O side effects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AutoRedirectDecision {
    /// Kernel may bypass this flow directly (with optional explicit target outbound tag).
    Bypass {
        /// Omitted `outbound` yields `None`; explicit equivalent `direct` yields `Some(tag)`.
        outbound_tag: Option<Box<str>>,
    },
    /// Kernel cannot safely execute the matched rule; abort prematch and deliver to userspace Core.
    FallbackToUserspace,
    /// Flow matched a side-effect-free `reject` (`default`/`drop`).
    Reject(RejectMethod),
}

fn options_allow_kernel_bypass(options: &RouteOptions) -> bool {
    options.address.is_none()
        && options.port.is_none()
        && !options
            .udp_nat
            .is_some_and(crate::UdpNatOverride::is_non_default)
        && !options.tcp_fragment.as_ref().is_some_and(|p| p.enabled)
        && !options.tls_spoof.as_ref().is_some_and(|p| p.enabled)
        && !options.udp_noise.as_ref().is_some_and(|p| p.enabled)
}

/// `override_tag` omitted -> `None`, explicit equivalent `direct` -> `Some(tag)`.
#[must_use]
pub fn evaluate_auto_redirect_prematch(
    rules: &[NativeRouteRule],
    target: &Destination,
    ingress: IngressContext<'_>,
    is_fake_ip: bool,
    is_active_tun_loop: impl Fn(IpAddr) -> bool,
    can_bypass_outbound: impl Fn(&str, &RouteOptions) -> bool,
) -> AutoRedirectDecision {
    let mut stack = vec![(rules, 0_usize)];
    let mut ingress = ingress;
    if let Some(env) = NativeRouteRule::find_shared_route_env(rules) {
        ingress.route_time.get_or_insert_with(|| env.route_time());
    }
    let mut options = RouteOptions::default();
    let dst_ip = match target.host() {
        Host::Ip(ip) => Some(canonicalize_ip(*ip)),
        Host::Domain(_) => None,
    };

    while let Some((slice, idx)) = stack.last_mut() {
        let Some(rule) = slice.get(*idx) else {
            stack.pop();
            continue;
        };
        *idx += 1;
        if matches!(rule.ext, RouteRuleExt::EnvCarrier(_)) {
            continue;
        }
        let match_target = MatchTarget::flow(target).with_ingress(ingress);
        if !rule.matches(&match_target) {
            continue;
        }

        if let RouteRuleExt::Sniff(_) = &rule.ext {
            return AutoRedirectDecision::FallbackToUserspace;
        }
        match &rule.action {
            NativeRouteAction::HijackDns | NativeRouteAction::Resolve { .. } => {
                return AutoRedirectDecision::FallbackToUserspace;
            }
            NativeRouteAction::Reject => {
                let method = match rule.ext {
                    RouteRuleExt::Reject(m) => m,
                    _ => RejectMethod::Default,
                };
                return if matches!(method, RejectMethod::Reply) {
                    AutoRedirectDecision::FallbackToUserspace
                } else {
                    AutoRedirectDecision::Reject(method)
                };
            }
            NativeRouteAction::SetOptions(update) => {
                if matches!(rule.ext, RouteRuleExt::BypassOnly) {
                    let loop_trapped = dst_ip.is_some_and(&is_active_tun_loop);
                    return if !is_fake_ip && !loop_trapped && options_allow_kernel_bypass(&options)
                    {
                        AutoRedirectDecision::Bypass { outbound_tag: None }
                    } else {
                        AutoRedirectDecision::FallbackToUserspace
                    };
                }
                if update.address.is_some()
                    || update.port.is_some()
                    || update.tcp_fragment.as_ref().is_some_and(|p| p.enabled)
                    || update.tls_spoof.as_ref().is_some_and(|p| p.enabled)
                    || update.udp_noise.as_ref().is_some_and(|p| p.enabled)
                {
                    return AutoRedirectDecision::FallbackToUserspace;
                }
                options.apply(update);
            }
            NativeRouteAction::SubRule { rules: sub, .. } => {
                stack.push((sub, 0));
            }
            NativeRouteAction::Outbound { tag, options: term } => {
                if !matches!(rule.ext, RouteRuleExt::BypassWithOutbound) {
                    return AutoRedirectDecision::FallbackToUserspace;
                }
                let mut effective = options.clone();
                effective.apply(term);
                let loop_trapped = dst_ip.is_some_and(&is_active_tun_loop);
                return if !is_fake_ip
                    && !loop_trapped
                    && options_allow_kernel_bypass(&effective)
                    && can_bypass_outbound(tag, &effective)
                {
                    AutoRedirectDecision::Bypass {
                        outbound_tag: Some(tag.clone().into_boxed_str()),
                    }
                } else {
                    AutoRedirectDecision::FallbackToUserspace
                };
            }
        }
    }

    AutoRedirectDecision::FallbackToUserspace
}

/// Step result yielded by [`RouteStepDriver`] for async runtime execution (`sniff` / `resolve`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteStepOutcome<'a> {
    /// Pause rule evaluation to run protocol sniffing with the provided plan.
    NeedSniff(Arc<SniffRulePlan>),
    /// Pause rule evaluation to perform route-time DNS resolution.
    NeedResolve {
        /// Explicit resolver index (`None` skips `fakeIp` and uses default DNS rules).
        resolver: Option<DnsResolverId>,
        /// Single-shot resolution options.
        options: DnsQueryOptions,
        /// Replace dial destination with resolved IP addresses.
        override_destination: bool,
    },
    /// Selected terminal outbound tag (from `"route"` or userspace `"bypass"` with `outbound`).
    Outbound {
        /// Selected outbound/group/endpoint tag.
        tag: &'a str,
        /// True when matched from `"bypass"` with explicit `outbound`.
        is_bypass_outbound: bool,
        /// Accumulated route options including terminal override fields.
        options: RouteOptions,
        /// Overridden dial IP addresses from `resolve(overrideDest: true)`.
        dial_addresses: Vec<IpAddr>,
        /// Route DNS resolution report.
        resolution: RouteResolution,
        /// Matched MMDB ASN diagnostic string.
        matched_asn: Option<Box<str>>,
        /// Hit-ordered deduplicated audit tags.
        audit_tags: Box<[Box<str>]>,
    },
    /// Flow explicitly rejected.
    Rejected {
        /// Configured rejection behavior (`Default`, `Drop`, or `Reply`).
        method: RejectMethod,
        /// Accumulated audit tags.
        audit_tags: Box<[Box<str>]>,
    },
    /// Flow routed to internal DNS engine (`hijackDns`).
    HijackDns {
        /// Accumulated audit tags.
        audit_tags: Box<[Box<str>]>,
    },
    /// Exhausted all rules without terminal match (use `final_outbound`).
    Miss {
        /// Configured `route.final` tag, if any.
        final_outbound: Option<&'a str>,
        /// Accumulated `setOptions` overrides.
        options: RouteOptions,
        /// Overridden dial IP addresses from `resolve(overrideDest: true)`.
        dial_addresses: Vec<IpAddr>,
        /// Route DNS resolution report.
        resolution: RouteResolution,
        /// Matched MMDB ASN diagnostic string.
        matched_asn: Option<Box<str>>,
        /// Hit-ordered deduplicated audit tags.
        audit_tags: Box<[Box<str>]>,
    },
}

/// Re-entrant state machine evaluating native rules (including nested `subRules`) across async
/// `sniff` and `resolve` yield points.
#[derive(Clone, Debug)]
pub struct RouteStepDriver<'a> {
    stack: Vec<(&'a [NativeRouteRule], usize)>,
    final_outbound: Option<&'a str>,
    options: RouteOptions,
    dial_addresses: Vec<IpAddr>,
    resolution: RouteResolution,
    matched_asn: Option<Box<str>>,
    audit_tags: Vec<Box<str>>,
    sniff_protocol: Option<crate::SniffProtocol>,
}

impl<'a> RouteStepDriver<'a> {
    /// Initializes a driver over `rules` with optional `final_outbound`.
    #[must_use]
    pub fn new(rules: &'a [NativeRouteRule], final_outbound: Option<&'a str>) -> Self {
        Self {
            stack: vec![(rules, 0)],
            final_outbound,
            options: RouteOptions::default(),
            dial_addresses: Vec::new(),
            resolution: RouteResolution::NotUsed,
            matched_asn: None,
            audit_tags: Vec::new(),
            sniff_protocol: None,
        }
    }

    /// Records the latest sniffed application protocol so downstream `resolve` steps can propagate
    /// `when.protocol` into `dns.rules[]` evaluation.
    pub fn record_sniff_protocol(&mut self, protocol: Option<crate::SniffProtocol>) {
        if protocol.is_some() {
            self.sniff_protocol = protocol;
        }
    }

    /// Returns the latest sniffed application protocol recorded on this driver, if any.
    #[must_use]
    pub const fn sniff_protocol(&self) -> Option<crate::SniffProtocol> {
        self.sniff_protocol
    }

    /// Returns resolved target IPs from prior `resolve` steps, for populating `MatchTarget::with_resolved`.
    #[must_use]
    pub fn resolved_ips(&self) -> &[IpAddr] {
        match &self.resolution {
            RouteResolution::Resolved(ips) => ips.as_slice(),
            _ => &[],
        }
    }

    /// Clears prior `resolve` cached IPs when `sniff(overrideDest: true)` rewrites destination host.
    pub fn record_sniff_domain_override(&mut self) {
        self.dial_addresses.clear();
        self.resolution = RouteResolution::NotUsed;
    }

    /// Applies the outcome of a [`RouteStepOutcome::NeedResolve`] step.
    ///
    /// # Errors
    /// Propagates [`ResolveError::Cancelled`] immediately so cancellation cannot select later rules.
    pub fn record_resolve_result(
        &mut self,
        result: Result<Vec<IpAddr>, ResolveError>,
        override_destination: bool,
        query: ResolveQuery,
    ) -> Result<(), ResolveError> {
        self.resolution = match result.and_then(|ips| normalize_answers(ips, query)) {
            Ok(ips) => {
                if override_destination {
                    self.options.address = None;
                    self.dial_addresses.clone_from(&ips);
                }
                RouteResolution::Resolved(ips)
            }
            Err(ResolveError::Cancelled) => return Err(ResolveError::Cancelled),
            Err(error) => RouteResolution::Failed(error),
        };
        Ok(())
    }

    /// Advances evaluation using the supplied `target` (which must reflect any prior `resolved_ips()`,
    /// sniffed metadata, and domain overrides).
    pub fn step(&mut self, target: &MatchTarget<'_>) -> RouteStepOutcome<'a> {
        while let Some((slice, idx)) = self.stack.last_mut() {
            let Some(rule) = slice.get(*idx) else {
                self.stack.pop();
                continue;
            };
            *idx += 1;

            if matches!(
                rule.ext,
                RouteRuleExt::EnvCarrier(_) | RouteRuleExt::BypassOnly
            ) {
                continue;
            }
            if !rule.matches(target) {
                continue;
            }
            if self.matched_asn.is_none()
                && let Some(asn) = target.matched_asn()
            {
                self.matched_asn = Some(asn.into());
            }
            if let Some(audit_tag) = &rule.audit_tag
                && !self.audit_tags.iter().any(|existing| existing == audit_tag)
            {
                self.audit_tags.push(audit_tag.clone());
            }

            if let RouteRuleExt::Sniff(plan) = &rule.ext {
                return RouteStepOutcome::NeedSniff(Arc::clone(plan));
            }
            match &rule.action {
                NativeRouteAction::Reject => {
                    let method = match rule.ext {
                        RouteRuleExt::Reject(m) => m,
                        _ => RejectMethod::Default,
                    };
                    return RouteStepOutcome::Rejected {
                        method,
                        audit_tags: self.audit_tags.clone().into_boxed_slice(),
                    };
                }
                NativeRouteAction::HijackDns => {
                    return RouteStepOutcome::HijackDns {
                        audit_tags: self.audit_tags.clone().into_boxed_slice(),
                    };
                }
                NativeRouteAction::Outbound { tag, options } => {
                    let mut final_opts = self.options.clone();
                    let mut dial_addrs = self.dial_addresses.clone();
                    if options.address.is_some() {
                        dial_addrs.clear();
                    }
                    final_opts.apply(options);
                    return RouteStepOutcome::Outbound {
                        tag: tag.as_str(),
                        is_bypass_outbound: matches!(rule.ext, RouteRuleExt::BypassWithOutbound),
                        options: final_opts,
                        dial_addresses: dial_addrs,
                        resolution: self.resolution.clone(),
                        matched_asn: self.matched_asn.clone(),
                        audit_tags: self.audit_tags.clone().into_boxed_slice(),
                    };
                }
                NativeRouteAction::SetOptions(update) => {
                    if update.address.is_some() {
                        self.dial_addresses.clear();
                    }
                    self.options.apply(update);
                }
                NativeRouteAction::Resolve {
                    resolver,
                    options,
                    override_destination,
                } => {
                    return RouteStepOutcome::NeedResolve {
                        resolver: *resolver,
                        options: *options,
                        override_destination: *override_destination,
                    };
                }
                NativeRouteAction::SubRule { rules: sub, .. } => {
                    self.stack.push((sub, 0));
                }
            }
        }

        RouteStepOutcome::Miss {
            final_outbound: self.final_outbound,
            options: self.options.clone(),
            dial_addresses: self.dial_addresses.clone(),
            resolution: self.resolution.clone(),
            matched_asn: self.matched_asn.clone(),
            audit_tags: self.audit_tags.clone().into_boxed_slice(),
        }
    }
}

#[cfg(test)]
mod scoped_tests {
    use super::*;

    struct Never;
    impl Resolver for Never {
        fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
            panic!("the unscoped resolver must not run");
        }
    }
    struct Fixed(Result<Vec<IpAddr>, ResolveError>);
    impl Resolver for Fixed {
        fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
            self.0.clone()
        }
    }
    fn setup() -> (Router<Never>, Destination) {
        let target = Destination::new(
            Network::Tcp,
            Host::Domain(DomainName::new("scope.test").unwrap()),
            443,
        );
        let rules = vec![
            RouteRule::new(
                "ip",
                None::<&str>,
                RouteConditions::new().with_ips([IpPrefix::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    32,
                )
                .unwrap()]),
            )
            .unwrap(),
            RouteRule::new(
                "domain",
                None::<&str>,
                RouteConditions::new().with_domains([DomainPattern::full("scope.test").unwrap()]),
            )
            .unwrap(),
        ];
        (
            Router::new(RoutingStrategy::IpOnDemand, rules, Never),
            target,
        )
    }
    #[test]
    fn scoped_route_uses_only_the_request_resolver() {
        let (router, target) = setup();
        let resolver = Fixed(Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
        let route = router
            .pick_route_with_resolver(&target, &resolver)
            .unwrap()
            .unwrap();
        assert_eq!(route.outbound_tag(), "ip");
        assert_eq!(route.target(), &target);
    }
    #[test]
    fn typed_cancellation_cannot_select_a_later_independent_rule() {
        let (router, target) = setup();
        assert!(matches!(
            router.pick_route_with_resolver(&target, &Fixed(Err(ResolveError::Cancelled))),
            Err(RouteError::ResolutionFailed(ResolveError::Cancelled))
        ));
    }
    #[test]
    fn ordinary_resolution_failure_keeps_independent_rule_semantics() {
        let (router, target) = setup();
        let resolver = Fixed(Err(ResolveError::failed("ordinary upstream failure")));
        assert_eq!(
            router
                .pick_route_with_resolver(&target, &resolver)
                .unwrap()
                .unwrap()
                .outbound_tag(),
            "domain"
        );
    }
}

#[cfg(test)]
mod route_rule_matching_tests {
    use std::sync::Arc;

    use super::*;
    use crate::{Condition, NativeRouteAction, NativeRouteRule, RouteModeMatcher, RouteModeState, RouteOptions};

    struct NoDns;
    impl Resolver for NoDns {
        fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
            Err(ResolveError::EmptyResponse)
        }
    }

    #[test]
    fn route_mode_switching_constant_and_audit_tag_accumulation() {
        let mode_state = Arc::new(RouteModeState::new(
            Box::new(["rule".into(), "global".into(), "direct".into()]),
            0,
        ));
        assert_eq!(mode_state.active_mode(), "rule");
        let sub_rules: Arc<[NativeRouteRule]> = Arc::from([
            NativeRouteRule {
                when: Some(Condition::All(Box::new([
                    Condition::Constant(true),
                    Condition::Mode(RouteModeMatcher::new(Arc::clone(&mode_state), Box::new([1]))),
                ]))),
                audit_tag: Some("sub-global".into()),
                action: NativeRouteAction::SetOptions(RouteOptions {
                    address: None,
                    port: Some(8443),
                    ..RouteOptions::default()
                }),
                ext: RouteRuleExt::Normal,
            },
            NativeRouteRule {
                when: Some(Condition::Constant(false)),
                audit_tag: Some("never-hit".into()),
                action: NativeRouteAction::Reject,
                ext: RouteRuleExt::Normal,
            },
        ]);
        let router = Router::new(RoutingStrategy::AsIs, Vec::new(), NoDns)
            .with_final_outbound("final-out")
            .with_native_rules(vec![
                NativeRouteRule {
                    when: None,
                    audit_tag: Some("entry".into()),
                    action: NativeRouteAction::SubRule {
                        rules: sub_rules,
                        always_terminates: false,
                    },
                    ext: RouteRuleExt::Normal,
                },
                NativeRouteRule {
                    when: Some(Condition::Mode(RouteModeMatcher::new(
                        Arc::clone(&mode_state),
                        Box::new([1]),
                    ))),
                    audit_tag: Some("entry".into()), // duplicate should be deduplicated
                    action: NativeRouteAction::Outbound {
                        tag: "proxy".into(),
                        options: RouteOptions::default(),
                    },
                    ext: RouteRuleExt::Normal,
                },
                NativeRouteRule {
                    when: Some(Condition::Mode(RouteModeMatcher::new(
                        Arc::clone(&mode_state),
                        Box::new([0]),
                    ))),
                    audit_tag: Some("term-rule".into()),
                    action: NativeRouteAction::Outbound {
                        tag: "direct".into(),
                        options: RouteOptions::default(),
                    },
                    ext: RouteRuleExt::Normal,
                },
            ]);
        let target = Destination::new(
            Network::Tcp,
            Host::Domain(DomainName::from_hostname("example.test").unwrap()),
            443,
        );
        let d_rule = router.pick_route(&target).unwrap().unwrap();
        assert_eq!(d_rule.outbound_tag(), "direct");
        assert_eq!(
            d_rule.audit_tags(),
            &["entry".into(), "term-rule".into()]
        );

        let selected = mode_state.select_by_name("GLOBAL");
        assert_eq!(selected, Some((1, true)));
        assert_eq!(mode_state.active_mode(), "global");
        let d_global = router.pick_route(&target).unwrap().unwrap();
        assert_eq!(d_global.outbound_tag(), "proxy");
        assert_eq!(d_global.dial_target().port(), 8443);
        assert_eq!(
            d_global.audit_tags(),
            &["entry".into(), "sub-global".into()]
        );

        mode_state.reset_to_default();
        assert_eq!(mode_state.active_mode(), "rule");
    }
}

#[cfg(test)]
mod routing_core_tests {
    use super::*;
    use crate::dial_overrides::{
        HostNetworkType, NetworkSelectionPlan, NetworkSelectionStrategy, TcpFragmentMode,
        TcpFragmentPlan, TlsSpoofMethod, TlsSpoofPlan, UdpNoiseApplyTo, UdpNoisePacketPlan,
        UdpNoisePayloadKind, UdpNoisePlan,
    };
    use crate::ip_set::IpSet;
    use crate::live_rule_set::{LiveIpSet, LiveIpSetReject, LiveRuleSet, SafetyIpPolicy};
    use crate::native::{Condition, DscpRange, RouteNetwork, Truth};
    use crate::neighbor::{HostInterfaceSnapshot, HostNetworkSnapshot};
    use crate::sniff::{HttpRequestAttrs, SniffProtocol, SniffProtocolMask, SniffRulePlan};
    use crate::tz::TimeWindowRule;
    use crate::{DomainPattern, IpInterval, IpPrefix, PortRange};

    fn interval(from: &str, to: &str) -> IpInterval {
        IpInterval::new(from.parse().unwrap(), to.parse().unwrap()).unwrap()
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "integration test covers full RouteStepDriver sniff, resolve, override, and sub-rule pipeline"
    )]
    fn route_step_driver_yields_sniff_resolve_overrides_and_sub_rules() {
        let excluded_domain = DomainPattern::suffix("excluded.test").unwrap();
        let sniff_plan = Arc::new(SniffRulePlan {
            override_dest: true,
            protocols: SniffProtocolMask::from_slice(&[SniffProtocol::Tls, SniffProtocol::Http]),
            timeout_ms: 250,
            exclude_rule_sets: Box::new([Arc::new(Condition::Domain(Box::new([
                excluded_domain,
            ])))]),
        });
        assert!(sniff_plan.is_domain_excluded(&DomainName::from_hostname("a.excluded.test").unwrap()));
        assert!(!sniff_plan.is_domain_excluded(&DomainName::from_hostname("a.allowed.test").unwrap()));

        let frag = Arc::new(TcpFragmentPlan {
            enabled: true,
            mode: TcpFragmentMode::TlsSni {
                split_packet: true,
                split_record: true,
                ack_fallback_ms: 400,
            },
        });
        let spoof = Arc::new(TlsSpoofPlan {
            enabled: true,
            server_name: Some("decoy.example".into()),
            method: TlsSpoofMethod::WrongSequence,
        });
        let noise = Arc::new(UdpNoisePlan {
            enabled: true,
            reset_secs: crate::dial_overrides::InclusiveRangeU64::fixed(10),
            packets: Box::new([UdpNoisePacketPlan {
                kind: UdpNoisePayloadKind::Bytes(Box::from(*b"hi")),
                delay_ms: crate::dial_overrides::InclusiveRangeU64::fixed(5),
                apply_to: UdpNoiseApplyTo::Both,
            }]),
        });
        let net_sel = Arc::new(NetworkSelectionPlan {
            strategy: NetworkSelectionStrategy::Hybrid,
            types: Some(Box::new([HostNetworkType::Wifi, HostNetworkType::Ethernet])),
            fallback_types: None,
            fallback_delay_ms: 150,
        });

        let nested_rules: Arc<[NativeRouteRule]> = Arc::from([
            NativeRouteRule {
                when: Some(Condition::Constant(true)),
                audit_tag: Some("sub-set".into()),
                action: NativeRouteAction::SetOptions(RouteOptions {
                    udp_timeout_secs: Some(45),
                    udp_disable_domain_unmapping: Some(true),
                    udp_connect: Some(true),
                    tcp_fragment: Some(Arc::clone(&frag)),
                    tls_spoof: Some(Arc::clone(&spoof)),
                    udp_noise: Some(Arc::clone(&noise)),
                    network_selection: Some(Arc::clone(&net_sel)),
                    ..RouteOptions::default()
                }),
                ext: RouteRuleExt::Normal,
            },
            NativeRouteRule {
                when: None,
                audit_tag: Some("bypass-skip".into()),
                action: NativeRouteAction::SetOptions(RouteOptions::default()),
                ext: RouteRuleExt::BypassOnly,
            },
            NativeRouteRule {
                when: None,
                audit_tag: Some("do-resolve".into()),
                action: NativeRouteAction::Resolve {
                    resolver: None,
                    options: DnsQueryOptions::default(),
                    override_destination: true,
                },
                ext: RouteRuleExt::Normal,
            },
            NativeRouteRule {
                when: None,
                audit_tag: Some("do-sniff".into()),
                action: NativeRouteAction::SetOptions(RouteOptions::default()),
                ext: RouteRuleExt::Sniff(Arc::clone(&sniff_plan)),
            },
            NativeRouteRule {
                when: Some(Condition::Protocol(Box::new([SniffProtocol::Tls]))),
                audit_tag: Some("bypass-out".into()),
                action: NativeRouteAction::Outbound {
                    tag: "direct".to_owned(),
                    options: RouteOptions {
                        udp_connect: Some(false),
                        ..RouteOptions::default()
                    },
                },
                ext: RouteRuleExt::BypassWithOutbound,
            },
        ]);

        let top_rules = [NativeRouteRule {
            when: None,
            audit_tag: Some("enter-sub".into()),
            action: NativeRouteAction::SubRule {
                rules: nested_rules,
                always_terminates: true,
            },
            ext: RouteRuleExt::Normal,
        }];

        let mut driver = RouteStepDriver::new(&top_rules, Some("fallback"));
        let dest = Destination::new(
            Network::Tcp,
            Host::Domain(DomainName::from_hostname("initial.test").unwrap()),
            443,
        );
        let t0 = MatchTarget::flow(&dest);

        match driver.step(&t0) {
            RouteStepOutcome::NeedResolve {
                resolver: None,
                override_destination: true,
                ..
            } => {}
            other => panic!("expected NeedResolve, got {other:?}"),
        }
        driver
            .record_resolve_result(
                Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
                true,
                ResolveQuery::BOTH,
            )
            .unwrap();
        assert_eq!(
            driver.resolved_ips(),
            &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );

        let resolved = driver.resolved_ips().to_vec();
        let t1 = MatchTarget::flow(&dest).with_resolved(&resolved);
        match driver.step(&t1) {
            RouteStepOutcome::NeedSniff(plan) => assert_eq!(plan, sniff_plan),
            other => panic!("expected NeedSniff, got {other:?}"),
        }

        // Sniff(overrideDest: true) clears prior resolve IPs so dial uses sniffed domain.
        driver.record_sniff_domain_override();
        assert_eq!(driver.resolved_ips(), [] as [IpAddr; 0]);

        let sniffed = DomainName::from_hostname("sniffed.test").unwrap();
        let t2 = MatchTarget::flow(&dest)
            .with_domain_override(Some(&sniffed))
            .with_sniff_metadata(Some(SniffProtocol::Tls), None, None);
        match driver.step(&t2) {
            RouteStepOutcome::Outbound {
                tag,
                is_bypass_outbound,
                options,
                dial_addresses,
                audit_tags,
                ..
            } => {
                assert_eq!(tag, "direct");
                assert!(is_bypass_outbound);
                assert_eq!(dial_addresses, Vec::<IpAddr>::new());
                assert_eq!(options.udp_timeout_secs, Some(45));
                assert_eq!(options.udp_disable_domain_unmapping, Some(true));
                assert_eq!(options.udp_connect, Some(false)); // overridden by terminal
                assert_eq!(options.tcp_fragment, Some(frag));
                assert_eq!(options.tls_spoof, Some(spoof));
                assert_eq!(options.udp_noise, Some(noise));
                assert_eq!(options.network_selection, Some(net_sel));
                assert_eq!(
                    audit_tags,
                    Box::from([
                        "enter-sub".into(),
                        "sub-set".into(),
                        "do-resolve".into(),
                        "do-sniff".into(),
                        "bypass-out".into(),
                    ])
                );
            }
            other => panic!("expected Outbound, got {other:?}"),
        }
    }

    #[test]
    fn auto_redirect_prematch_enforces_three_gates_and_reject_methods() {
        let bypass_only_rules = [NativeRouteRule {
            when: None,
            audit_tag: None,
            action: NativeRouteAction::SetOptions(RouteOptions::default()),
            ext: RouteRuleExt::BypassOnly,
        }];
        let bypass_out_rules = [NativeRouteRule {
            when: None,
            audit_tag: None,
            action: NativeRouteAction::Outbound {
                tag: "direct-eth".to_owned(),
                options: RouteOptions::default(),
            },
            ext: RouteRuleExt::BypassWithOutbound,
        }];
        let reject_reply = [NativeRouteRule {
            when: None,
            audit_tag: None,
            action: NativeRouteAction::Reject,
            ext: RouteRuleExt::Reject(RejectMethod::Reply),
        }];
        let reject_drop = [NativeRouteRule {
            when: None,
            audit_tag: None,
            action: NativeRouteAction::Reject,
            ext: RouteRuleExt::Reject(RejectMethod::Drop),
        }];

        let dest = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), 443);
        let ing = IngressContext::default();

        assert_eq!(
            evaluate_auto_redirect_prematch(&bypass_only_rules, &dest, ing, false, |_| false, |_, _| true),
            AutoRedirectDecision::Bypass { outbound_tag: None }
        );
        // Gate 1: fake IP falls back to userspace.
        assert_eq!(
            evaluate_auto_redirect_prematch(&bypass_only_rules, &dest, ing, true, |_| false, |_, _| true),
            AutoRedirectDecision::FallbackToUserspace
        );
        // Gate 2: TUN self-loop falls back to userspace.
        assert_eq!(
            evaluate_auto_redirect_prematch(&bypass_only_rules, &dest, ing, false, |_| true, |_, _| true),
            AutoRedirectDecision::FallbackToUserspace
        );
        // Gate 3: non-direct outbound cannot kernel-bypass.
        assert_eq!(
            evaluate_auto_redirect_prematch(&bypass_out_rules, &dest, ing, false, |_| false, |_, _| false),
            AutoRedirectDecision::FallbackToUserspace
        );
        assert_eq!(
            evaluate_auto_redirect_prematch(&bypass_out_rules, &dest, ing, false, |_| false, |_, _| true),
            AutoRedirectDecision::Bypass {
                outbound_tag: Some("direct-eth".into())
            }
        );
        assert_eq!(
            evaluate_auto_redirect_prematch(&reject_reply, &dest, ing, false, |_| false, |_, _| true),
            AutoRedirectDecision::FallbackToUserspace
        );
        assert_eq!(
            evaluate_auto_redirect_prematch(&reject_drop, &dest, ing, false, |_| false, |_, _| true),
            AutoRedirectDecision::Reject(RejectMethod::Drop)
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "comprehensive predicate test verifies all 17 routing predicates, ICMP, and domain-only Kleene logic"
    )]
    fn new_17_predicates_icmp_kleene_and_domain_only() {
        let dest = Destination::new(
            Network::Udp,
            Host::Domain(DomainName::from_hostname("app.example.test").unwrap()),
            80,
        );
        let local_addr: SocketAddr = "192.168.10.1:8080".parse().unwrap();
        let src_addr: SocketAddr = "192.168.10.42:55555".parse().unwrap();
        let attrs = HttpRequestAttrs::from_pairs([
            (":method".to_owned(), "GET".to_owned()),
            ("User-Agent".to_owned(), "CustomAgent/1.0".to_owned()),
        ]);
        let host_env = HostNetworkSnapshot {
            network_type: Some(HostNetworkType::Wifi),
            wifi_ssid: Some("OfficeNet".into()),
            wifi_bssid: Some("aa:bb:cc:dd:ee:ff".into()),
            network_is_expensive: Some(false),
            network_is_constrained: Some(true),
            default_interface_addresses: Box::new([IpAddr::V4(Ipv4Addr::new(192, 168, 10, 5))]),
            interfaces: Box::new([HostInterfaceSnapshot {
                name: "wlan0".into(),
                network_type: HostNetworkType::Wifi,
                addresses: Box::new([IpAddr::V4(Ipv4Addr::new(192, 168, 10, 5))]),
                is_default: true,
                is_expensive: false,
                is_constrained: true,
                wifi_ssid: Some("OfficeNet".into()),
                wifi_bssid: Some("aa:bb:cc:dd:ee:ff".into()),
            }]),
        };

        let target = MatchTarget::flow(&dest).with_ingress(IngressContext {
            source: Some(src_addr),
            local_addr: Some(local_addr),
            dscp: Some(46),
            sniff_protocol: Some(SniffProtocol::Http),
            sniff_client: Some("curl"),
            http_attrs: Some(&attrs),
            source_mac: Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]),
            source_hostname: Some("workstation"),
            host_env: Some(&host_env),
            route_time: Some(crate::RouteTime::new(1_700_000_000_000, None)), // 2023-11-14T22:13:20Z
            ..IngressContext::default()
        });

        let tw = TimeWindowRule::parse(None, "22:00", "23:00", Some("UTC")).unwrap();
        let hdr_re = crate::native::DomainRegex::new("^CustomAgent/").unwrap();
        let all = Condition::All(Box::new([
            Condition::Protocol(Box::new([SniffProtocol::Http])),
            Condition::Client(Box::new(["curl".into()])),
            Condition::Dscp(Box::new([DscpRange::new(40, 48).unwrap()])),
            Condition::HttpAttrs(Box::new([("user-agent".into(), hdr_re)])),
            Condition::LocalIp(Box::new([interval("192.168.10.0", "192.168.10.255")])),
            Condition::LocalPort(Box::new([PortRange::single(8080)])),
            Condition::SourceMacAddress(Box::new([[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]])),
            Condition::SourceHostname(Box::new(["workstation".into()])),
            Condition::TimeWindow(Box::new([tw])),
            Condition::NetworkType(Box::new([HostNetworkType::Wifi])),
            Condition::WifiSsid(Box::new(["OfficeNet".into()])),
            Condition::WifiBssid(Box::new(["aa:bb:cc:dd:ee:ff".into()])),
            Condition::NetworkIsExpensive(false),
            Condition::NetworkIsConstrained(true),
            Condition::DefaultInterfaceAddress(Box::new([interval("192.168.10.0", "192.168.10.255")])),
            Condition::NetworkInterfaceAddress(Box::new([(
                HostNetworkType::Wifi,
                Box::new([interval("192.168.10.0", "192.168.10.255")]),
            )])),
            Condition::InterfaceAddress(Box::new([(
                "wlan0".into(),
                Box::new([interval("192.168.10.0", "192.168.10.255")]),
            )])),
        ]));
        assert_eq!(all.evaluate(&target), Truth::True);

        // source_rewritten forces neighbor predicates to Unknown (survives negation).
        let rewritten = MatchTarget::flow(&dest).with_ingress(IngressContext {
            source_rewritten: true,
            source_mac: Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]),
            source_hostname: Some("workstation"),
            ..IngressContext::default()
        });
        assert_eq!(
            Condition::Not(Box::new(Condition::SourceMacAddress(Box::new([[0; 6]])))).evaluate(&rewritten),
            Truth::Unknown
        );
        assert_eq!(
            Condition::Not(Box::new(Condition::SourceHostname(Box::new(["x".into()])))).evaluate(&rewritten),
            Truth::Unknown
        );

        // ICMP route network: True on RouteNetwork::Icmp, False on Network([Tcp, Udp]), Unknown on ports.
        let icmp_dest = Destination::new(Network::Udp, Host::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), 0);
        let icmp_target = MatchTarget::flow(&icmp_dest).with_ingress(IngressContext {
            route_network: Some(RouteNetwork::Icmp),
            ..IngressContext::default()
        });
        assert_eq!(
            Condition::RouteNetwork(Box::new([RouteNetwork::Icmp])).evaluate(&icmp_target),
            Truth::True
        );
        assert_eq!(
            Condition::Network(Box::new([Network::Tcp, Network::Udp])).evaluate(&icmp_target),
            Truth::False
        );
        assert_eq!(
            Condition::Not(Box::new(Condition::TargetPort(Box::new([PortRange::single(443)]))))
                .evaluate(&icmp_target),
            Truth::Unknown
        );

        // Domain-only Kleene projection: live unloaded -> Unknown; Domain -> True; IP-only rule -> Unknown.
        let live = Arc::new(LiveRuleSet::new_unloaded("dyn"));
        assert_eq!(
            Condition::Not(Box::new(Condition::Live(Arc::clone(&live))))
                .evaluate_domain_only(&DomainName::from_hostname("a.test").unwrap()),
            Truth::Unknown
        );
        let combo = Condition::All(Box::new([
            Condition::Domain(Box::new([DomainPattern::suffix("test").unwrap()])),
            Condition::TargetIp(Box::new([interval("1.1.1.1", "1.1.1.1")])),
        ]));
        assert_eq!(
            combo.evaluate_domain_only(&DomainName::from_hostname("a.test").unwrap()),
            Truth::Unknown
        );
        assert_eq!(
            Condition::DnsQueryClientSubnet(Box::new([
                IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24).unwrap()
            ]))
                .evaluate_domain_only(&DomainName::from_hostname("a.test").unwrap()),
            Truth::Unknown
        );

        // LiveIpSet::try_commit_detailed returns structured diff even on EmptySetNotAllowed.
        let strict = LiveIpSet::new_dynamic(
            "egress:1",
            "geo",
            SafetyIpPolicy::Deny {
                required_bounds: None,
                allow_shrink: true,
                allow_empty: false,
            },
            Some(Arc::new(IpSet::from_iter([interval("10.0.0.1", "10.0.0.2")]))),
        );
        let err = strict.try_commit_detailed(Arc::new(IpSet::default())).unwrap_err();
        assert_eq!(err.reason, LiveIpSetReject::EmptySetNotAllowed);
        assert!(err.diff.removed_intervals > 0);
        assert!(err.previous_hash.is_some());
    }

    #[test]
    fn udp_nat_override_accumulates_subfields_and_resolves() {
        use crate::{UdpNatOverride, UdpNatPolicy};

        let rules = [
            NativeRouteRule {
                when: Some(Condition::Constant(true)),
                audit_tag: None,
                action: NativeRouteAction::SetOptions(RouteOptions {
                    udp_nat: Some(UdpNatOverride {
                        mapping: Some(UdpNatPolicy::AddressDependent),
                        filtering: None,
                    }),
                    ..RouteOptions::default()
                }),
                ext: RouteRuleExt::Normal,
            },
            NativeRouteRule {
                when: Some(Condition::Constant(true)),
                audit_tag: None,
                action: NativeRouteAction::SetOptions(RouteOptions {
                    udp_nat: Some(UdpNatOverride {
                        mapping: None,
                        filtering: Some(UdpNatPolicy::AddressAndPortDependent),
                    }),
                    ..RouteOptions::default()
                }),
                ext: RouteRuleExt::Normal,
            },
            NativeRouteRule {
                when: None,
                audit_tag: None,
                action: NativeRouteAction::Outbound {
                    tag: "direct".to_owned(),
                    options: RouteOptions {
                        udp_nat: Some(UdpNatOverride {
                            mapping: Some(UdpNatPolicy::AddressAndPortDependent),
                            filtering: None,
                        }),
                        ..RouteOptions::default()
                    },
                },
                ext: RouteRuleExt::Normal,
            },
        ];

        let mut driver = RouteStepDriver::new(&rules, Some("fallback"));
        let dest = Destination::new(
            Network::Udp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            443,
        );
        let t = MatchTarget::flow(&dest);
        match driver.step(&t) {
            RouteStepOutcome::Outbound { tag, options, .. } => {
                assert_eq!(tag, "direct");
                let ov = options.udp_nat.expect("merged udp_nat override");
                assert_eq!(ov.mapping, Some(UdpNatPolicy::AddressAndPortDependent));
                assert_eq!(ov.filtering, Some(UdpNatPolicy::AddressAndPortDependent));
                assert_eq!(
                    ov.resolve(
                        UdpNatPolicy::EndpointIndependent,
                        UdpNatPolicy::EndpointIndependent
                    ),
                    (
                        UdpNatPolicy::AddressAndPortDependent,
                        UdpNatPolicy::AddressAndPortDependent
                    )
                );
            }
            other => panic!("expected Outbound, got {other:?}"),
        }

        // Partial override preserves base policy on unspecified subfield.
        let partial = UdpNatOverride {
            mapping: Some(UdpNatPolicy::AddressDependent),
            filtering: None,
        };
        assert_eq!(
            partial.resolve(
                UdpNatPolicy::EndpointIndependent,
                UdpNatPolicy::AddressAndPortDependent
            ),
            (
                UdpNatPolicy::AddressDependent,
                UdpNatPolicy::AddressAndPortDependent
            )
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "test verifies bypass-with-outbound UDP NAT override fallback semantics across cases"
    )]
    fn bypass_with_outbound_non_default_udp_nat_falls_back_to_userspace() {
        use crate::{UdpNatOverride, UdpNatPolicy};

        let dest = Destination::new(
            Network::Udp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
            443,
        );

        // 1. Direct non-default udpNat on bypass-with-outbound falls back to userspace.
        let rules_non_default = [NativeRouteRule {
            when: None,
            audit_tag: None,
            action: NativeRouteAction::Outbound {
                tag: "direct".to_owned(),
                options: RouteOptions {
                    udp_nat: Some(UdpNatOverride {
                        mapping: Some(UdpNatPolicy::AddressAndPortDependent),
                        filtering: None,
                    }),
                    ..RouteOptions::default()
                },
            },
            ext: RouteRuleExt::BypassWithOutbound,
        }];
        assert_eq!(
            evaluate_auto_redirect_prematch(
                &rules_non_default,
                &dest,
                IngressContext::default(),
                false,
                |_| false,
                |_, _| true,
            ),
            AutoRedirectDecision::FallbackToUserspace
        );

        // 2. Non-default udpNat inherited from setOptions into bypass-with-outbound falls back.
        let rules_inherited = [
            NativeRouteRule {
                when: None,
                audit_tag: None,
                action: NativeRouteAction::SetOptions(RouteOptions {
                    udp_nat: Some(UdpNatOverride {
                        mapping: None,
                        filtering: Some(UdpNatPolicy::AddressDependent),
                    }),
                    ..RouteOptions::default()
                }),
                ext: RouteRuleExt::Normal,
            },
            NativeRouteRule {
                when: None,
                audit_tag: None,
                action: NativeRouteAction::Outbound {
                    tag: "direct".to_owned(),
                    options: RouteOptions::default(),
                },
                ext: RouteRuleExt::BypassWithOutbound,
            },
        ];
        assert_eq!(
            evaluate_auto_redirect_prematch(
                &rules_inherited,
                &dest,
                IngressContext::default(),
                false,
                |_| false,
                |_, _| true,
            ),
            AutoRedirectDecision::FallbackToUserspace
        );

        // 3. Resetting back to default EIM/EIF on terminal bypass-with-outbound still allows kernel bypass.
        let rules_reset_default = [
            NativeRouteRule {
                when: None,
                audit_tag: None,
                action: NativeRouteAction::SetOptions(RouteOptions {
                    udp_nat: Some(UdpNatOverride {
                        mapping: Some(UdpNatPolicy::AddressAndPortDependent),
                        filtering: None,
                    }),
                    ..RouteOptions::default()
                }),
                ext: RouteRuleExt::Normal,
            },
            NativeRouteRule {
                when: None,
                audit_tag: None,
                action: NativeRouteAction::Outbound {
                    tag: "direct".to_owned(),
                    options: RouteOptions {
                        udp_nat: Some(UdpNatOverride {
                            mapping: Some(UdpNatPolicy::EndpointIndependent),
                            filtering: Some(UdpNatPolicy::EndpointIndependent),
                        }),
                        ..RouteOptions::default()
                    },
                },
                ext: RouteRuleExt::BypassWithOutbound,
            },
        ];
        assert_eq!(
            evaluate_auto_redirect_prematch(
                &rules_reset_default,
                &dest,
                IngressContext::default(),
                false,
                |_| false,
                |_, _| true,
            ),
            AutoRedirectDecision::Bypass {
                outbound_tag: Some("direct".into()),
            }
        );
    }
}

#[cfg(test)]
#[path = "unit_tests/domain_pattern_trailing_dot_tests.rs"]
mod domain_pattern_trailing_dot_tests;
