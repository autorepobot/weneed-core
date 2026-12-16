// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use weneed_routing_core::{
    Condition, DnsResolverId, DomainPattern, IpSet, LiveIpSet, LiveRuleSet, MmdbDatabase,
    MmdbSelection, SafetyIpPolicy, SharedRouteEnv,
};

use super::certificates::Certificates;
use super::dns::DnsReferences;
use super::{
    integer, invalid, missing, optional_bool, optional_string, required, required_string,
    take_object,
};
use crate::json::JsonObject;
use crate::{
    ConfigError, ConfigErrorKind, ConfigWarning, NativeStatePlan, OutboundHandlerPlan,
    OutboundProtocolPlan,
};

#[path = "rules_adguard.rs"]
mod adguard;
#[path = "rules_domain_skip.rs"]
mod domain_skip;
#[path = "rules_geo.rs"]
mod geo;
#[path = "rules_mihomo.rs"]
mod mihomo;
#[path = "rules_mrs.rs"]
mod mrs;
#[path = "rules_remote.rs"]
pub(super) mod remote;
#[path = "rules_singbox.rs"]
mod singbox;
#[path = "rules_srs.rs"]
mod srs;


mod matchers;

pub(super) use domain_skip::{SkippedDomains, external_hostname, is_skippable_domain_syntax};
#[cfg(test)]
use domain_skip::{MAX_SKIPPED_DOMAIN_SAMPLE_CHARS, sanitize_domain_sample};
pub(super) use matchers::{
    Context, InboundRuleContext, array_entries, host, ip_interval, nonempty_array,
    parse_network_selection, parse_tcp_fragment, parse_tls_spoof, parse_udp_noise, parse_when,
    port, port_range, string, take_dial_sources, uid_range, warn_unreachable_inbounds,
};
use matchers::{parse_condition, prefix_interval};
#[cfg(test)]
use std::net::{IpAddr, Ipv4Addr};
#[cfg(test)]
use weneed_routing_core::DomainName;

use self::remote::{
    NativeLocalReloadPlan, NativeRemoteDeclarationPlan, NativeRemoteGroupPlan,
    NativeRuleRuntimePlan, NativeRuleSetFormatPlan, ParsedRuleSetPayload, ParsedRemoteTemplate,
    StagedRemoteEntry, append_fetch_identity, resolve_rule_path,
};

#[derive(Clone, Copy)]
pub(super) enum SafetyDirection {
    Allow,
    Deny,
    SkipAuth,
    TrustedProxy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleEntryKind {
    Static,
    LocalReload(usize),
    Remote(usize),
}

struct RuleEntry {
    tag_path: String,
    condition: Arc<Condition>,
    kind: RuleEntryKind,
    domain_only: bool,
}

struct SafetyRefRecord {
    tag: String,
    outbound_tag: Option<String>,
}

struct StagedLocalReload {
    tag: Box<str>,
    path: PathBuf,
    format: NativeRuleSetFormatPlan,
    live: Arc<LiveRuleSet>,
    safety_consumers: Vec<Arc<LiveIpSet>>,
}

fn contains_not(condition: &Condition) -> bool {
    match condition {
        Condition::Not(_) => true,
        Condition::All(children) | Condition::Any(children) => children.iter().any(contains_not),
        Condition::RuleSets(children) => children.iter().any(|c| contains_not(c)),
        Condition::Live(live) => live.snapshot_condition().is_some_and(|c| contains_not(&c)),
        _ => false,
    }
}

fn is_pure_ip_condition(condition: &Condition) -> bool {
    match condition {
        Condition::TargetIp(_) | Condition::Mmdb(_) => true,
        Condition::All(children) | Condition::Any(children) => {
            !children.is_empty() && children.iter().all(is_pure_ip_condition)
        }
        Condition::RuleSets(children) => {
            !children.is_empty() && children.iter().all(|c| is_pure_ip_condition(c))
        }
        Condition::Live(live) => live
            .snapshot_condition()
            .is_none_or(|c| is_pure_ip_condition(&c)),
        _ => false,
    }
}

fn materialize_pure_ip_condition(condition: &Condition) -> Option<IpSet> {
    if let Some(set) = IpSet::from_condition(condition) {
        return Some(set);
    }
    match condition {
        Condition::RuleSets(children) => {
            let mut ranges_v4 = Vec::new();
            let mut ranges_v6 = Vec::new();
            for child in children {
                let set = materialize_pure_ip_condition(child)?;
                ranges_v4.extend(
                    set.v4_ranges()
                        .iter()
                        .filter_map(|&(s, e)| Some((u32::try_from(s).ok()?, u32::try_from(e).ok()?))),
                );
                ranges_v6.extend(set.v6_ranges().iter().copied());
            }
            Some(IpSet::from_canonical_ranges(ranges_v4, ranges_v6))
        }
        _ => None,
    }
}

/// Source reference for a TUN route `includeRuleSets` / `excludeRuleSets` entry.
#[derive(Clone)]
pub enum TunRouteRuleSetSource {
    Static {
        tag: Box<str>,
        ip_set: Arc<IpSet>,
    },
    Live {
        tag: Box<str>,
        live: Arc<LiveRuleSet>,
    },
}

impl std::fmt::Debug for TunRouteRuleSetSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Static { tag, ip_set } => f
                .debug_struct("TunRouteRuleSetSource::Static")
                .field("tag", tag)
                .field("interval_count", &ip_set.interval_count())
                .finish(),
            Self::Live { tag, live } => f
                .debug_struct("TunRouteRuleSetSource::Live")
                .field("tag", tag)
                .field("version", &live.version())
                .finish(),
        }
    }
}

impl PartialEq for TunRouteRuleSetSource {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Static {
                    tag: t1,
                    ip_set: s1,
                },
                Self::Static {
                    tag: t2,
                    ip_set: s2,
                },
            ) => t1 == t2 && s1 == s2,
            (Self::Live { tag: t1, live: l1 }, Self::Live { tag: t2, live: l2 }) => {
                t1 == t2 && Arc::ptr_eq(l1, l2)
            }
            _ => false,
        }
    }
}

impl Eq for TunRouteRuleSetSource {}

impl TunRouteRuleSetSource {
    #[must_use]
    pub fn tag(&self) -> &str {
        match self {
            Self::Static { tag, .. } | Self::Live { tag, .. } => tag,
        }
    }

    #[must_use]
    pub fn version(&self) -> u64 {
        match self {
            Self::Static { .. } => 0,
            Self::Live { live, .. } => live.version(),
        }
    }

    #[must_use]
    pub const fn is_live(&self) -> bool {
        matches!(self, Self::Live { .. })
    }

    /// Returns an already-loaded pure-IP set if available without blocking on network fetches.
    ///
    /// # Errors
    /// Returns an error if a loaded snapshot contains non-IP predicates or `not`/`invert`.
    pub fn current_snapshot_if_loaded(&self) -> Result<Option<Arc<IpSet>>, String> {
        match self {
            Self::Static { ip_set, .. } => Ok(Some(Arc::clone(ip_set))),
            Self::Live { tag, live } => {
                let Some(cond) = live.snapshot_condition() else {
                    return Ok(None);
                };
                if contains_not(&cond) || !is_pure_ip_condition(&cond) {
                    return Err(format!(
                        "TUN route rule set '{tag}' must be a pure IP rule set without not/invert"
                    ));
                }
                materialize_pure_ip_condition(&cond)
                    .map(|set| Some(Arc::new(set)))
                    .ok_or_else(|| format!("failed to materialize TUN route rule set '{tag}'"))
            }
        }
    }

    /// Materializes the current pure-IP snapshot, failing closed if unloaded or non-pure-IP.
    ///
    /// # Errors
    /// Returns an error when unloaded, inverted, or containing non-IP predicates.
    pub fn materialize_pure_ip(&self) -> Result<Arc<IpSet>, String> {
        match self.current_snapshot_if_loaded()? {
            Some(set) => Ok(set),
            None => Err(format!(
                "TUN route rule set '{}' has no loaded snapshot",
                self.tag()
            )),
        }
    }
}

pub(super) struct SafetyConsumerSpec<'a> {
    pub(super) tag: String,
    pub(super) rule_set_path: &'a str,
    pub(super) direction: SafetyDirection,
    pub(super) ref_identity: String,
    pub(super) outbound_tag: Option<String>,
}

pub(super) struct RuleRuntimeBuildInputs<'a> {
    pub(super) outbounds: &'a [OutboundHandlerPlan],
    pub(super) outbound_digests: &'a HashMap<String, Vec<u8>>,
    pub(super) resolver_digests: &'a HashMap<String, Vec<u8>>,
    pub(super) general_trust: &'a crate::NativeTrustPlan,
    pub(super) state: Option<NativeStatePlan>,
}

#[derive(Default)]
pub(super) struct RuleSets {
    sets: HashMap<String, RuleEntry>,
    used: HashSet<String>,
    materialized_ips: HashMap<String, Arc<IpSet>>,
    source_without_ip: Vec<String>,
    dns_pure_ip_refs: Vec<String>,
    local_reloads: Vec<StagedLocalReload>,
    remote_entries: Vec<StagedRemoteEntry>,
    safety_refs: Vec<SafetyRefRecord>,
    shared_route_env: Arc<SharedRouteEnv>,
    time_zones: weneed_routing_core::TimeZoneDatabase,
    config_dir: Option<PathBuf>,
}

impl RuleSets {
    pub(super) fn shared_route_env(&self) -> Arc<SharedRouteEnv> {
        Arc::clone(&self.shared_route_env)
    }

    pub(super) fn config_dir(&self) -> Option<&Path> {
        self.config_dir.as_deref()
    }

    pub(super) fn safety_refs_snapshot(&self) -> Vec<(String, Option<String>)> {
        self.safety_refs
            .iter()
            .map(|r| (r.tag.clone(), r.outbound_tag.clone()))
            .collect()
    }

    pub(super) fn sniff_exclude_conditions(
        &mut self,
        tags: &[String],
        path: &str,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Box<[Arc<Condition>]>, ConfigError> {
        let mut out = Vec::with_capacity(tags.len());
        for (idx, tag) in tags.iter().enumerate() {
            let entry_path = format!("{path}[{idx}]");
            let entry = self
                .sets
                .get(tag.as_str())
                .ok_or_else(|| invalid(&entry_path, "sniff.excludeRuleSets rule set tag does not exist"))?;
            self.used.insert(tag.clone());
            let cond = Arc::clone(&entry.condition);
            if let Condition::Live(live) = cond.as_ref() {
                self.shared_route_env.watch_live_rule_set(live);
            }
            if cond.has_only_ip_predicates_and_non_empty() {
                warnings.push(ConfigWarning {
                    path: entry_path,
                    message: "sniff.excludeRuleSets rule set has only IP predicates and never excludes sniffed domains".into(),
                });
            }
            out.push(cond);
        }
        Ok(out.into_boxed_slice())
    }
    pub(super) fn register_safety_consumer(
        &mut self,
        mut reference: JsonObject,
        spec: SafetyConsumerSpec<'_>,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Arc<LiveIpSet>, ConfigError> {
        let SafetyConsumerSpec {
            tag,
            rule_set_path,
            direction,
            ref_identity,
            outbound_tag,
        } = spec;
        let entry = self
            .sets
            .get(&tag)
            .ok_or_else(|| invalid(rule_set_path, "rule set tag does not exist"))?;
        if entry.domain_only {
            return Err(invalid(rule_set_path, "expected a pure IP rule set"));
        }
        let kind = entry.kind;
        let condition = Arc::clone(&entry.condition);
        self.used.insert(tag.clone());
        self.safety_refs.push(SafetyRefRecord {
            tag: tag.clone(),
            outbound_tag,
        });

        match kind {
            RuleEntryKind::Static => {
                warn_ignored_remote_options(&mut reference, direction, warnings)?;
                reference.finish()?;
                let set = self.materialize_static(&tag, &condition, rule_set_path)?;
                Ok(Arc::new(LiveIpSet::new_static(set)))
            }
            RuleEntryKind::LocalReload(local_idx) => {
                warn_ignored_remote_options(&mut reference, direction, warnings)?;
                reference.finish()?;
                let inner = match condition.as_ref() {
                    Condition::Live(live) => live
                        .snapshot_condition()
                        .ok_or_else(|| invalid(rule_set_path, "local rule set has no loaded state"))?,
                    _ => condition,
                };
                let set = self.materialize_static(&tag, &inner, rule_set_path)?;
                let live_ip = Arc::new(LiveIpSet::new_dynamic(
                    ref_identity,
                    tag,
                    SafetyIpPolicy::LocalPureIp,
                    Some(set),
                ));
                if let Some(local) = self.local_reloads.get_mut(local_idx) {
                    local.safety_consumers.push(Arc::clone(&live_ip));
                }
                Ok(live_ip)
            }
            RuleEntryKind::Remote(remote_idx) => {
                let policy = parse_remote_safety_policy(
                    &mut reference,
                    direction,
                    warnings,
                )?;
                reference.finish()?;
                let live_ip = Arc::new(LiveIpSet::new_dynamic(ref_identity, tag, policy, None));
                if let Some(remote) = self.remote_entries.get_mut(remote_idx) {
                    remote.safety_consumers.push(Arc::clone(&live_ip));
                }
                Ok(live_ip)
            }
        }
    }

    pub(super) fn resolve_tun_route_rule_set(
        &mut self,
        tag: &str,
        path: &str,
    ) -> Result<(TunRouteRuleSetSource, Option<Arc<IpSet>>), ConfigError> {
        let entry = self
            .sets
            .get(tag)
            .ok_or_else(|| invalid(path, "rule set tag does not exist"))?;
        if entry.domain_only {
            return Err(invalid(
                path,
                "expected a pure IP rule set without domain predicates",
            ));
        }
        let kind = entry.kind;
        let condition = Arc::clone(&entry.condition);
        self.used.insert(tag.to_owned());
        if contains_not(&condition) || !is_pure_ip_condition(&condition) {
            return Err(invalid(
                path,
                "TUN route rule set must be a pure IP rule set without not/invert",
            ));
        }
        match kind {
            RuleEntryKind::Static => {
                let set = self.materialize_static(tag, &condition, path)?;
                Ok((
                    TunRouteRuleSetSource::Static {
                        tag: Box::from(tag),
                        ip_set: Arc::clone(&set),
                    },
                    Some(set),
                ))
            }
            RuleEntryKind::LocalReload(_) => {
                let Condition::Live(live) = condition.as_ref() else {
                    return Err(invalid(path, "local reload rule set missing live handle"));
                };
                let inner = live
                    .snapshot_condition()
                    .ok_or_else(|| invalid(path, "local rule set has no loaded state"))?;
                if contains_not(&inner) || !is_pure_ip_condition(&inner) {
                    return Err(invalid(
                        path,
                        "TUN route rule set must be a pure IP rule set without not/invert",
                    ));
                }
                let set = self.materialize_static(tag, &inner, path)?;
                Ok((
                    TunRouteRuleSetSource::Live {
                        tag: Box::from(tag),
                        live: Arc::clone(live),
                    },
                    Some(set),
                ))
            }
            RuleEntryKind::Remote(_) => {
                let Condition::Live(live) = condition.as_ref() else {
                    return Err(invalid(path, "remote rule set missing live handle"));
                };
                Ok((
                    TunRouteRuleSetSource::Live {
                        tag: Box::from(tag),
                        live: Arc::clone(live),
                    },
                    None,
                ))
            }
        }
    }

    pub(super) fn restricted_remote_upper_bound(
        policy: &SafetyIpPolicy,
    ) -> Option<RemoteUpperBound<'_>> {
        match policy {
            SafetyIpPolicy::Allow {
                bounds,
                allow_unbounded,
            } => {
                if *allow_unbounded {
                    Some(RemoteUpperBound::Unbounded)
                } else {
                    Some(bounds.as_ref().map_or(
                        RemoteUpperBound::Unbounded,
                        RemoteUpperBound::Bounded,
                    ))
                }
            }
            SafetyIpPolicy::Deny { .. } | SafetyIpPolicy::LocalPureIp => None,
        }
    }

    fn materialize_static(
        &mut self,
        tag: &str,
        condition: &Arc<Condition>,
        path: &str,
    ) -> Result<Arc<IpSet>, ConfigError> {
        if let Some(set) = self.materialized_ips.get(tag) {
            return Ok(Arc::clone(set));
        }
        if let Condition::Mmdb(selection) = condition.as_ref() {
            let related = self
                .sets
                .iter()
                .filter_map(|(other_tag, entry)| match entry.condition.as_ref() {
                    Condition::Mmdb(other) if selection.shares_snapshot(other) => {
                        Some((other_tag, other.as_ref()))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            let selectors = related
                .iter()
                .map(|(_, selection)| *selection)
                .collect::<Vec<_>>();
            let ip_sets =
                MmdbSelection::materialize(&selectors).map_err(|error| invalid(path, error))?;
            self.materialized_ips.extend(
                related
                    .into_iter()
                    .zip(ip_sets)
                    .map(|((other_tag, _), set)| (other_tag.clone(), Arc::new(set))),
            );
            return self
                .materialized_ips
                .get(tag)
                .map(Arc::clone)
                .ok_or_else(|| invalid(path, "expected materialized MMDB rule set"));
        }
        let set = Arc::new(
            IpSet::from_condition(condition)
                .ok_or_else(|| invalid(path, "expected a pure IP rule set"))?,
        );
        self.materialized_ips.insert(tag.to_owned(), Arc::clone(&set));
        Ok(set)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "parses inline, local, and remote $.ruleSets entries and initializes live handles"
    )]
    pub(super) fn parse(
        values: Vec<Value>,
        directory: Option<&Path>,
        certificates: &mut Certificates<'_>,
        state: Option<&NativeStatePlan>,
        default_user_agent: &str,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Self, ConfigError> {
        let mut result = Self {
            config_dir: directory.map(Path::to_path_buf),
            ..Self::default()
        };
        let mut files = LocalRuleFiles::default();
        for (index, value) in values.into_iter().enumerate() {
            let path = format!("$.ruleSets[{index}]");
            let mut object = JsonObject::from_value(value, path)?;
            optional_string(&mut object, "name")?;
            let kind = required_string(&mut object, "type")?;
            let (tags, template) = take_rule_set_tags(&mut object, &result.sets)?;
            let mut settings = take_object(&mut object, "settings")?
                .ok_or_else(|| missing(&object, "settings"))?;
            let source = match kind.as_str() {
                "inline" => {
                    if template {
                        return Err(invalid(
                            object.field_path("tags"),
                            "inline rule sets use one tag",
                        ));
                    }
                    let rules_path = settings.field_path("rules");
                    let rules = nonempty_array(required(&mut settings, "rules")?, &rules_path)?;
                    settings.finish()?;
                    RuleSource::Inline(Arc::new(Condition::Any(parse_set_entries(
                        rules,
                        &rules_path,
                    )?)))
                }
                "local" => RuleSource::Local(LocalRuleSet::parse(settings, template)?),
                "remote" => {
                    let format = RulePayloadFormat::parse(&mut settings)?;
                    let size_path = settings.field_path("maxSizeBytes");
                    let max_size = parse_max_size(&mut settings, &size_path)?;
                    let remote = ParsedRemoteTemplate::parse(
                        settings,
                        remote::RemoteTemplateSpec {
                            template,
                            format,
                            max_size_bytes: max_size,
                            directory,
                            state_enabled: state.is_some(),
                        },
                        certificates,
                        warnings,
                    )?;
                    RuleSource::Remote(Box::new(remote))
                }
                _ => {
                    return Err(invalid(
                        object.field_path("type"),
                        "supported rule set types are inline, local and remote",
                    ));
                }
            };
            object.finish()?;
            for (tag, tag_path) in tags {
                let entry = match &source {
                    RuleSource::Inline(condition) => RuleEntry {
                        tag_path,
                        condition: Arc::clone(condition),
                        kind: RuleEntryKind::Static,
                        domain_only: !condition.has_ip_predicate(),
                    },
                    RuleSource::Local(local) => {
                        let (path, format_plan, parsed) =
                            local.read(directory, &tag, warnings, &mut files)?;
                        let domain_only = local.format.is_domain_only(&parsed.condition);
                        if parsed.is_empty {
                            warnings.push(ConfigWarning {
                                path: tag_path.clone(),
                                message: "local rule set is empty".into(),
                            });
                        }
                        if local.auto_reload {
                            let live = Arc::new(LiveRuleSet::new_loaded(
                                tag.as_str(),
                                Arc::clone(&parsed.condition),
                            ));
                            let cond = Arc::new(Condition::Live(Arc::clone(&live)));
                            let idx = result.local_reloads.len();
                            result.local_reloads.push(StagedLocalReload {
                                tag: tag.as_str().into(),
                                path,
                                format: format_plan,
                                live,
                                safety_consumers: Vec::new(),
                            });
                            RuleEntry {
                                tag_path,
                                condition: cond,
                                kind: RuleEntryKind::LocalReload(idx),
                                domain_only,
                            }
                        } else {
                            RuleEntry {
                                tag_path,
                                condition: parsed.condition,
                                kind: RuleEntryKind::Static,
                                domain_only,
                            }
                        }
                    }
                    RuleSource::Remote(remote) => {
                        let staged = remote.instantiate(
                            &tag,
                            &tag_path,
                            template,
                            directory,
                            default_user_agent,
                            warnings,
                        )?;
                        let domain_only = staged.format.format.is_domain_only_static();
                        let cond = Arc::new(Condition::Live(Arc::clone(&staged.live)));
                        let idx = result.remote_entries.len();
                        result.remote_entries.push(staged);
                        RuleEntry {
                            tag_path,
                            condition: cond,
                            kind: RuleEntryKind::Remote(idx),
                            domain_only,
                        }
                    }
                };
                result.sets.insert(tag, entry);
            }
        }
        Ok(result)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "resolves remote detours, DNS resolvers, general trust identity, cache path collisions, and deduplicated fetch groups"
    )]
    pub(super) fn finish_and_build_runtime_plan(
        mut self,
        inputs: RuleRuntimeBuildInputs<'_>,
        dns_references: &mut DnsReferences,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Option<NativeRuleRuntimePlan>, ConfigError> {
        let RuleRuntimeBuildInputs {
            outbounds,
            outbound_digests,
            resolver_digests,
            general_trust,
            state,
        } = inputs;
        let mut initial_paths_seen: HashSet<PathBuf> = HashSet::new();
        let mut cache_paths_owner: HashMap<PathBuf, (String, Vec<u8>, String)> = HashMap::new();

        for entry in &mut self.remote_entries {
            if let Some((detour_tag, detour_path)) = &entry.detour_tag {
                let Some(idx) = outbounds.iter().position(|o| o.tag() == detour_tag) else {
                    return Err(invalid(detour_path, "remote detour outbound tag does not exist"));
                };
                entry.detour_outbound_index = Some(idx);
                entry.detour_digest = Some(
                    outbound_digests
                        .get(detour_tag)
                        .cloned()
                        .unwrap_or_else(|| detour_tag.as_bytes().to_vec()),
                );
                if !super::group::outbound_supports_tcp(idx, outbounds) {
                    return Err(invalid(
                        detour_path,
                        "remote rule set detour outbound does not support TCP relay",
                    ));
                }
                // Static bootstrap self-cycle check: detour pointing directly or through groups
                // to a `direct` outbound whose egressFilter references this remote rule set.
                let reachable = super::group::collect_reachable_outbounds(idx, outbounds);
                if reachable.iter().any(|&member_idx| {
                    outbounds.get(member_idx).is_some_and(|member| {
                        matches!(member.protocol(), OutboundProtocolPlan::Freedom(_))
                            && self.safety_refs.iter().any(|r| {
                                r.tag.as_str() == entry.tag.as_ref()
                                    && r.outbound_tag.as_deref() == Some(member.tag())
                            })
                    })
                }) {
                    return Err(invalid(
                        detour_path,
                        "remote rule set bootstrap cycle: detour routes through direct egressFilter referencing itself",
                    ));
                }
            }
            if let Some((resolver_tag, resolver_path)) = &entry.domain_resolver_tag {
                let id: DnsResolverId = dns_references.link(resolver_tag, resolver_path)?;
                entry.domain_resolver = Some(id);
                entry.domain_resolver_digest = Some(
                    resolver_digests
                        .get(resolver_tag)
                        .cloned()
                        .unwrap_or_else(|| resolver_tag.as_bytes().to_vec()),
                );
            }
            if let Some(tls) = entry.tls.as_mut()
                && let Some(ech) = tls.ech.as_mut()
                && let crate::ClientEchSource::DynamicDns {
                    domain_resolver,
                    domain_resolver_tag,
                    ..
                } = &mut ech.source
            {
                if let Some(tag) = domain_resolver_tag.as_deref() {
                    let ech_resolver_path = format!(
                        "{}.tls.ech.domainResolver",
                        entry.format.path_hint.strip_suffix(".url").unwrap_or(&entry.format.path_hint)
                    );
                    let id = dns_references.link_ech_resolver(tag, &ech_resolver_path)?;
                    *domain_resolver = Some(id);
                    entry.ech_domain_resolver_digest = Some(
                        resolver_digests
                            .get(tag)
                            .cloned()
                            .unwrap_or_else(|| tag.as_bytes().to_vec()),
                    );
                } else if entry.detour_tag.is_some() {
                    warnings.push(ConfigWarning {
                        path: format!(
                            "{}.tls.ech",
                            entry.format.path_hint.strip_suffix(".url").unwrap_or(&entry.format.path_hint)
                        ),
                        message: "remote rule set uses detour and dynamic ECH without ech.domainResolver; DNS lookup falls back to local rules/final and may leak the query domain".into(),
                    });
                }
            }
            if let Some(p) = &entry.initial_path {
                initial_paths_seen.insert(p.clone());
            }
        }

        // Check path collisions after full detour/resolver fetch identity is resolved.
        for entry in &self.remote_entries {
            if let Some(cache) = &entry.cache_path {
                if initial_paths_seen.contains(cache) {
                    return Err(invalid(
                        &entry.cache_path_error_field,
                        "remote rule set cachePath must not collide with any initialPath",
                    ));
                }
                let mut id_bytes = Vec::new();
                append_fetch_identity(entry, general_trust, &mut id_bytes);
                if let Some((existing_url, existing_id, _)) = cache_paths_owner.get(cache) {
                    if *existing_url != entry.canonical_url || *existing_id != id_bytes {
                        return Err(invalid(
                            &entry.cache_path_error_field,
                            "distinct remote rule sets cannot share the same explicit cachePath",
                        ));
                    }
                } else {
                    cache_paths_owner.insert(
                        cache.clone(),
                        (entry.canonical_url.clone(), id_bytes, entry.tag.to_string()),
                    );
                }
            }
        }

        dns_references.validate_final_self_loops()?;
        self.warn_unused(warnings);

        if self.local_reloads.is_empty() && self.remote_entries.is_empty() {
            return Ok(None);
        }

        let local_reloads = self
            .local_reloads
            .into_iter()
            .map(|local| NativeLocalReloadPlan {
                tag: local.tag,
                path: local.path,
                format: local.format,
                live: local.live,
                safety_consumers: local.safety_consumers.into_boxed_slice(),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();

        // Group remote declarations by exact `(canonical_url, fetch_identity_bytes)`.
        let mut group_order: Vec<(String, Vec<u8>)> = Vec::new();
        let mut group_map: HashMap<(String, Vec<u8>), Vec<usize>> = HashMap::new();
        for (idx, entry) in self.remote_entries.iter().enumerate() {
            let mut id_bytes = Vec::new();
            append_fetch_identity(entry, general_trust, &mut id_bytes);
            let key = (entry.canonical_url.clone(), id_bytes);
            if let Some(bucket) = group_map.get_mut(&key) {
                bucket.push(idx);
            } else {
                group_order.push(key.clone());
                group_map.insert(key, vec![idx]);
            }
        }

        let mut remote_entries_opt: Vec<Option<StagedRemoteEntry>> =
            self.remote_entries.into_iter().map(Some).collect();
        let mut remote_groups = Vec::with_capacity(group_order.len());
        for key in group_order {
            let Some(indices) = group_map.remove(&key) else {
                continue;
            };
            let Some(first) = indices
                .first()
                .and_then(|&idx| remote_entries_opt.get(idx))
                .and_then(Option::as_ref)
            else {
                continue;
            };
            let canonical_url: Box<str> = first.canonical_url.clone().into();
            let origin = first.origin.clone();
            let allow_insecure_http = first.allow_insecure_http;
            let allow_loopback_http = first.allow_loopback_http;
            let mut timeout = first.timeout;
            let headers = first.headers.clone();
            let default_user_agent = first.default_user_agent.clone();
            let tls = first.tls.clone();
            let detour_outbound_index = first.detour_outbound_index;
            let detour_tag = first.detour_tag.as_ref().map(|(t, _)| t.clone().into());
            let domain_resolver = first.domain_resolver;
            let fetch_identity_bytes = key.1.into_boxed_slice();

            let mut cache_paths: Vec<Option<PathBuf>> = Vec::new();
            let mut initial_paths: Vec<PathBuf> = Vec::new();
            let mut any_referenced = false;
            let mut declarations = Vec::with_capacity(indices.len());

            for idx in indices {
                let Some(entry) = remote_entries_opt.get_mut(idx).and_then(Option::take) else {
                    continue;
                };
                let referenced = self.used.contains(entry.tag.as_ref());
                any_referenced |= referenced;
                timeout = timeout.max(entry.timeout);
                if !cache_paths.contains(&entry.cache_path) {
                    cache_paths.push(entry.cache_path.clone());
                }
                if let Some(ip) = &entry.initial_path
                    && !initial_paths.contains(ip)
                {
                    initial_paths.push(ip.clone());
                }
                declarations.push(NativeRemoteDeclarationPlan {
                    tag: entry.tag,
                    format: entry.format,
                    update_interval: entry.update_interval,
                    timeout: entry.timeout,
                    initial_path: entry.initial_path,
                    cache_path: entry.cache_path,
                    referenced,
                    live: entry.live,
                    safety_consumers: entry.safety_consumers.into_boxed_slice(),
                });
            }

            remote_groups.push(NativeRemoteGroupPlan {
                canonical_url,
                origin,
                allow_insecure_http,
                allow_loopback_http,
                timeout,
                headers,
                default_user_agent,
                tls,
                detour_outbound_index,
                detour_tag,
                domain_resolver,
                fetch_identity_bytes,
                cache_paths: cache_paths.into_boxed_slice(),
                initial_paths: initial_paths.into_boxed_slice(),
                any_referenced,
                declarations: declarations.into_boxed_slice(),
            });
        }

        Ok(Some(NativeRuleRuntimePlan {
            state,
            local_reloads,
            remote_groups: remote_groups.into_boxed_slice(),
            shared_route_env: Arc::clone(&self.shared_route_env),
        }))
    }

    pub(super) fn warn_unused(&self, warnings: &mut Vec<ConfigWarning>) {
        let mut unused = self
            .sets
            .iter()
            .filter(|(tag, _)| !self.used.contains(*tag))
            .map(|(_, entry)| &entry.tag_path)
            .collect::<Vec<_>>();
        unused.sort();
        warnings.extend(unused.into_iter().map(|path| ConfigWarning {
            path: path.clone(),
            message: "rule set is declared but never referenced".into(),
        }));
        warnings.extend(self.source_without_ip.iter().cloned().map(|path| ConfigWarning {
            path,
            message: "source rule set has no IP predicates".into(),
        }));
        warnings.extend(self.dns_pure_ip_refs.iter().cloned().map(|path| ConfigWarning {
            path,
            message: "DNS when.ruleSet references a pure IP rule set (consider evaluate with responseRuleSet or srcRuleSet)".into(),
        }));
    }
}

fn parse_bounds_set(
    reference: &mut JsonObject,
    field: &str,
) -> Result<Option<IpSet>, ConfigError> {
    let Some(value) = reference.take_exact(field) else {
        return Ok(None);
    };
    let path = reference.field_path(field);
    let intervals = array_entries(value, &path, |entry, ep| {
        ip_interval(&string(entry, ep)?).ok_or_else(|| invalid(ep, "invalid IP bound range"))
    })?;
    let set: IpSet = intervals.iter().copied().collect();
    if set.is_empty() {
        return Err(invalid(&path, "IP bounds must be non-empty"));
    }
    Ok(Some(set))
}

pub(super) enum RemoteUpperBound<'a> {
    Bounded(&'a IpSet),
    Unbounded,
}

#[allow(
    clippy::too_many_lines,
    reason = "validates safety-direction rules for remote rule set allow/deny bounds"
)]
fn parse_remote_safety_policy(
    reference: &mut JsonObject,
    direction: SafetyDirection,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<SafetyIpPolicy, ConfigError> {
    match direction {
        SafetyDirection::SkipAuth => {
            if reference.get_exact("allowUnboundedRemote").is_some() {
                return Err(invalid(
                    reference.field_path("allowUnboundedRemote"),
                    "skipAuthIps never permits allowUnboundedRemote",
                ));
            }
            let allow_remote_path = reference.field_path("allowRemote");
            if optional_bool(reference, "allowRemote")? != Some(true) {
                return Err(invalid(
                    allow_remote_path,
                    "skipAuthIps requires explicit allowRemote: true with bounded allowedIpBounds for remote rule sets",
                ));
            }
            let bounds_path = reference.field_path("allowedIpBounds");
            let bounds = parse_bounds_set(reference, "allowedIpBounds")?.ok_or_else(|| {
                invalid(
                    &bounds_path,
                    "skipAuthIps requires non-empty allowedIpBounds for remote rule sets",
                )
            })?;
            if IpSet::covers_address_family([&bounds]) {
                return Err(invalid(
                    &bounds_path,
                    "allowedIpBounds must not cover an entire IP address family",
                ));
            }
            Ok(SafetyIpPolicy::Allow {
                bounds: Some(bounds),
                allow_unbounded: false,
            })
        }
        SafetyDirection::Allow | SafetyDirection::TrustedProxy => {
            let bounds_path = reference.field_path("allowedIpBounds");
            let bounds = parse_bounds_set(reference, "allowedIpBounds")?;
            let unbounded_path = reference.field_path("allowUnboundedRemote");
            let unbounded = optional_bool(reference, "allowUnboundedRemote")?;
            match (bounds, unbounded) {
                (Some(_), Some(true)) => Err(invalid(
                    &unbounded_path,
                    "allowedIpBounds and allowUnboundedRemote are mutually exclusive",
                )),
                (Some(bounds), _) => {
                    if IpSet::covers_address_family([&bounds]) {
                        return Err(invalid(
                            &bounds_path,
                            "allowedIpBounds must not cover an entire IP address family",
                        ));
                    }
                    Ok(SafetyIpPolicy::Allow {
                        bounds: Some(bounds),
                        allow_unbounded: false,
                    })
                }
                (None, Some(true)) => {
                    warnings.push(ConfigWarning {
                        path: unbounded_path,
                        message: "high severity: remote rule set uses allowUnboundedRemote: true in security allow context".into(),
                    });
                    Ok(SafetyIpPolicy::Allow {
                        bounds: None,
                        allow_unbounded: true,
                    })
                }
                (None, _) => Err(invalid(
                    &bounds_path,
                    "remote rule set in allow context requires allowedIpBounds or allowUnboundedRemote: true",
                )),
            }
        }
        SafetyDirection::Deny => {
            let required_bounds = parse_bounds_set(reference, "requiredIpBounds")?;
            let shrink_path = reference.field_path("allowRemoteShrink");
            let allow_shrink = optional_bool(reference, "allowRemoteShrink")?.unwrap_or(false);
            let empty_path = reference.field_path("allowEmptyRemote");
            let allow_empty = optional_bool(reference, "allowEmptyRemote")?.unwrap_or(false);
            if allow_empty && !allow_shrink {
                return Err(invalid(
                    &empty_path,
                    "allowEmptyRemote requires allowRemoteShrink: true",
                ));
            }
            if allow_empty && required_bounds.is_some() {
                return Err(invalid(
                    &empty_path,
                    "allowEmptyRemote cannot be combined with requiredIpBounds",
                ));
            }
            if allow_shrink {
                warnings.push(ConfigWarning {
                    path: shrink_path,
                    message: "high severity: remote rule set permits deny list shrinkage with allowRemoteShrink: true".into(),
                });
            }
            Ok(SafetyIpPolicy::Deny {
                required_bounds,
                allow_shrink,
                allow_empty,
            })
        }
    }
}

fn warn_ignored_remote_options(
    reference: &mut JsonObject,
    direction: SafetyDirection,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let (bounds, flags): (_, &[_]) = match direction {
        SafetyDirection::Allow | SafetyDirection::TrustedProxy => {
            ("allowedIpBounds", &["allowUnboundedRemote"])
        }
        SafetyDirection::Deny => (
            "requiredIpBounds",
            &["allowRemoteShrink", "allowEmptyRemote"],
        ),
        SafetyDirection::SkipAuth => ("allowedIpBounds", &["allowRemote"]),
    };
    let mut warn = |path| {
        warnings.push(ConfigWarning {
            path,
            message: "this field applies only to remote rule sets and is ignored for a static rule set".into(),
        });
    };
    if let Some(value) = reference.take_exact(bounds) {
        let path = reference.field_path(bounds);
        array_entries(value, &path, |value, ep| {
            ip_interval(&string(value, ep)?).ok_or_else(|| invalid(ep, "invalid source IP range"))
        })?;
        warn(path);
    }
    for flag in flags {
        if optional_bool(reference, flag)?.is_some() {
            warn(reference.field_path(flag));
        }
    }
    Ok(())
}

type RuleSetTable = HashMap<String, RuleEntry>;

enum RuleSource {
    Inline(Arc<Condition>),
    Local(LocalRuleSet),
    Remote(Box<ParsedRemoteTemplate>),
}

fn take_rule_set_tags(
    object: &mut JsonObject,
    previous: &RuleSetTable,
) -> Result<(Vec<(String, String)>, bool), ConfigError> {
    let tag = optional_string(object, "tag")?;
    let tags = object.take_exact("tags");
    let template = tags.is_some();
    let values = match (tag, tags) {
        (Some(tag), None) => vec![(tag, object.field_path("tag"))],
        (None, Some(tags)) => {
            let path = object.field_path("tags");
            array_entries(tags, &path, |value, path| {
                Ok((string(value, path)?, path.to_owned()))
            })?
            .into_vec()
        }
        _ => {
            return Err(invalid(
                object.field_path("tag"),
                "specify one of tag or tags",
            ));
        }
    };
    let mut seen = HashSet::new();
    for (tag, path) in &values {
        if tag.is_empty() || !valid_rule_set_tag(tag) {
            return Err(invalid(path, "invalid rule set tag"));
        }
        if previous.contains_key(tag) || !seen.insert(tag) {
            return Err(invalid(path, "duplicate rule set tag"));
        }
    }
    Ok((values, template))
}

#[derive(Clone, Debug)]
pub(super) enum RulePayloadFormat {
    Native,
    SingboxJson,
    SingboxSrs,
    Domain,
    Ip,
    Adguard,
    MihomoText(mihomo::Behavior),
    MihomoYaml(mihomo::Behavior),
    Mrs(Option<mrs::Behavior>),
    Mmdb {
        select: String,
        select_path: String,
    },
    Geodata {
        kind: geo::Kind,
        select: String,
        attributes: Box<[String]>,
    },
}

impl RulePayloadFormat {
    fn parse(object: &mut JsonObject) -> Result<Self, ConfigError> {
        match required_string(object, "format")?.as_str() {
            "weneedJson" => Ok(Self::Native),
            "singboxJson" => Ok(Self::SingboxJson),
            "singboxSrs" => Ok(Self::SingboxSrs),
            "textDomain" => Ok(Self::Domain),
            "textIp" => Ok(Self::Ip),
            "adguard" => Ok(Self::Adguard),
            format @ ("mihomoText" | "mihomoYaml") => {
                let path = object.field_path("behavior");
                let value = required_string(object, "behavior")?;
                let behavior = mihomo::Behavior::parse(&value, &path)?;
                if format == "mihomoYaml" {
                    Ok(Self::MihomoYaml(behavior))
                } else {
                    Ok(Self::MihomoText(behavior))
                }
            }
            "mrs" => {
                let path = object.field_path("behavior");
                let behavior = optional_string(object, "behavior")?
                    .map(|value| mrs::Behavior::parse(&value, &path))
                    .transpose()?;
                Ok(Self::Mrs(behavior))
            }
            "geoip" => geo_format(object, geo::Kind::Ip),
            "geosite" => geo_format(object, geo::Kind::Site),
            "mmdb" => Ok(Self::Mmdb {
                select: required_string(object, "select")?,
                select_path: object.field_path("select"),
            }),
            _ => Err(invalid(
                object.field_path("format"),
                "supported formats include weneedJson, singboxJson, singboxSrs, textDomain, textIp, adguard, mihomoText, mihomoYaml, mrs, geoip, geosite and mmdb",
            )),
        }
    }

    pub(super) fn expand(&self, tag: &str, template: bool) -> Self {
        let mut cloned = self.clone();
        if !template {
            return cloned;
        }
        match &mut cloned {
            Self::Mmdb { select, .. } | Self::Geodata { select, .. } => {
                *select = select.replace("{tag}", tag);
            }
            _ => {}
        }
        cloned
    }

    pub(super) const fn is_domain_only_static(&self) -> bool {
        matches!(
            self,
            Self::Domain
                | Self::Adguard
                | Self::MihomoText(mihomo::Behavior::Domain)
                | Self::MihomoYaml(mihomo::Behavior::Domain)
                | Self::Mrs(Some(mrs::Behavior::Domain))
                | Self::Geodata {
                    kind: geo::Kind::Site,
                    ..
                }
        )
    }

    fn is_domain_only(&self, condition: &Condition) -> bool {
        matches!(condition, Condition::DomainTrie(_)) || self.is_domain_only_static()
    }
}

#[derive(Default)]
struct LocalRuleFiles {
    bytes: HashMap<PathBuf, Arc<[u8]>>,
    mmdb: HashMap<PathBuf, Arc<MmdbDatabase>>,
}

struct LocalRuleSet {
    source: String,
    path: String,
    max_size: u64,
    format: RulePayloadFormat,
    template: bool,
    auto_reload: bool,
}

fn parse_max_size(object: &mut JsonObject, size_path: &str) -> Result<u64, ConfigError> {
    let max_size = object
        .take_exact("maxSizeBytes")
        .map(|value| integer(size_path, &value))
        .transpose()?
        .unwrap_or(64 * 1024 * 1024);
    if max_size == 0 {
        return Err(invalid(size_path, "rule set byte limit must be positive"));
    }
    Ok(max_size)
}

impl LocalRuleSet {
    fn parse(mut object: JsonObject, template: bool) -> Result<Self, ConfigError> {
        let path = object.field_path("path");
        let source = required_string(&mut object, "path")?;
        let format = RulePayloadFormat::parse(&mut object)?;
        let select_template = matches!(
            &format,
            RulePayloadFormat::Geodata { select, .. } | RulePayloadFormat::Mmdb { select, .. }
                if select.contains("{tag}")
        );
        if template && !source.contains("{tag}") && !select_template {
            return Err(invalid(
                &path,
                "the local file path or geodata selector must include {tag}",
            ));
        }
        let size_path = object.field_path("maxSizeBytes");
        let max_size = parse_max_size(&mut object, &size_path)?;
        let auto_reload = optional_bool(&mut object, "autoReload")?.unwrap_or(false);
        object.finish()?;
        Ok(Self {
            source,
            path,
            max_size,
            format,
            template,
            auto_reload,
        })
    }

    fn read(
        &self,
        directory: Option<&Path>,
        tag: &str,
        warnings: &mut Vec<ConfigWarning>,
        files: &mut LocalRuleFiles,
    ) -> Result<(PathBuf, NativeRuleSetFormatPlan, ParsedRuleSetPayload), ConfigError> {
        let source = if self.template {
            self.source.replace("{tag}", tag)
        } else {
            self.source.clone()
        };
        let resolved = resolve_rule_path(&source, &self.path, directory)?;
        let path = resolved
            .canonicalize()
            .map_err(|_| invalid(&self.path, "cannot inspect local rule set file"))?;
        let format_expanded = self.format.expand(tag, self.template);
        let format_plan = NativeRuleSetFormatPlan {
            tag: tag.into(),
            path_hint: self.path.clone().into(),
            max_size_bytes: self.max_size,
            format: format_expanded.clone(),
        };
        if let RulePayloadFormat::Mmdb {
            select,
            select_path,
        } = &format_expanded
        {
            let database = if let Some(database) = files.mmdb.get(&path) {
                if database.byte_len() > self.max_size {
                    return Err(invalid(&self.path, "MMDB exceeds its byte limit"));
                }
                Arc::clone(database)
            } else {
                let metadata = std::fs::metadata(&path)
                    .map_err(|_| invalid(&self.path, "cannot inspect local rule set file"))?;
                if !metadata.is_file() || metadata.len() == 0 || metadata.len() > self.max_size {
                    return Err(invalid(
                        &self.path,
                        if metadata.is_file() && metadata.len() == 0 {
                            "rule set file is empty"
                        } else {
                            "local rule set must be a regular file within its byte limit"
                        },
                    ));
                }
                let file =
                    File::open(&path).map_err(|_| invalid(&self.path, "cannot open MMDB file"))?;
                let database = Arc::new(
                    MmdbDatabase::from_file(file, self.max_size)
                        .map_err(|error| invalid(&self.path, error))?,
                );
                files.mmdb.insert(path.clone(), Arc::clone(&database));
                database
            };
            let selection = MmdbSelection::new(Arc::clone(&database), select)
                .map_err(|error| invalid(select_path, error))?;
            let payload = ParsedRuleSetPayload {
                condition: Arc::new(Condition::Mmdb(Arc::new(selection))),
                is_empty: false,
                warnings: Vec::new(),
                mmdb: Some(database),
            };
            return Ok((path, format_plan, payload));
        }
        let bytes = self.read_bytes(&path, &mut files.bytes)?;
        let (parsed, cfg_err) =
            parse_payload_inner(tag, &self.path, &format_expanded, self.max_size, &bytes, None);
        if let Some(err) = cfg_err {
            return Err(err);
        }
        let payload = parsed.map_err(|msg| {
            // Unreachable when ConfigError branch ran; safeguard.
            ConfigError::new(&self.path, ConfigErrorKind::UnsupportedField { field: msg })
        })?;
        for w in &payload.warnings {
            warnings.push(ConfigWarning {
                path: self.path.clone(),
                message: w.clone().into(),
            });
        }
        Ok((path, format_plan, payload))
    }

    fn read_bytes(
        &self,
        path: &Path,
        files: &mut HashMap<PathBuf, Arc<[u8]>>,
    ) -> Result<Arc<[u8]>, ConfigError> {
        if let Some(bytes) = files.get(path) {
            if bytes.len() as u64 > self.max_size {
                return Err(invalid(&self.path, "local rule set exceeds its byte limit"));
            }
            return Ok(Arc::clone(bytes));
        }
        let metadata = std::fs::metadata(path)
            .map_err(|_| invalid(&self.path, "cannot inspect local rule set file"))?;
        if !metadata.is_file() || metadata.len() > self.max_size {
            return Err(invalid(
                &self.path,
                "local rule set must be a regular file within its byte limit",
            ));
        }
        let mut bytes = Vec::new();
        File::open(path)
            .and_then(|file| {
                file.take(self.max_size.saturating_add(1))
                    .read_to_end(&mut bytes)
            })
            .map_err(|_| invalid(&self.path, "cannot read local rule set file"))?;
        if bytes.len() as u64 > self.max_size {
            return Err(invalid(&self.path, "local rule set exceeds its byte limit"));
        }
        let bytes: Arc<[u8]> = bytes.into();
        files.insert(path.to_owned(), Arc::clone(&bytes));
        Ok(bytes)
    }
}

pub(super) fn parse_payload_bytes(
    tag: &str,
    path_hint: &str,
    format: &RulePayloadFormat,
    max_size: u64,
    bytes: &[u8],
    shared_mmdb: Option<&Arc<MmdbDatabase>>,
) -> Result<ParsedRuleSetPayload, String> {
    let (res, cfg_err) = parse_payload_inner(tag, path_hint, format, max_size, bytes, shared_mmdb);
    if let Some(err) = cfg_err {
        return Err(err.to_string());
    }
    res
}

#[allow(
    clippy::too_many_lines,
    reason = "dispatches every supported binary and text rule-set payload format"
)]
fn parse_payload_inner(
    tag: &str,
    path_hint: &str,
    format: &RulePayloadFormat,
    max_size: u64,
    bytes: &[u8],
    shared_mmdb: Option<&Arc<MmdbDatabase>>,
) -> (Result<ParsedRuleSetPayload, String>, Option<ConfigError>) {
    if bytes.len() as u64 > max_size {
        let err = invalid(path_hint, "rule set exceeds its maxSizeBytes byte limit");
        let msg = err.to_string();
        return (Err(msg), Some(err));
    }
    if bytes.is_empty() {
        let err = invalid(path_hint, "rule set file is empty");
        let msg = err.to_string();
        return (Err(msg), Some(err));
    }
    match format {
        RulePayloadFormat::Mmdb {
            select,
            select_path,
        } => {
            let db = if let Some(existing) = shared_mmdb {
                if existing.byte_len() > max_size {
                    let err = invalid(path_hint, "MMDB exceeds its byte limit");
                    let msg = err.to_string();
                    return (Err(msg), Some(err));
                }
                Arc::clone(existing)
            } else {
                match MmdbDatabase::from_bytes(bytes, max_size) {
                    Ok(db) => Arc::new(db),
                    Err(msg) => {
                        let err = invalid(path_hint, msg);
                        return (Err(err.to_string()), Some(err));
                    }
                }
            };
            match MmdbSelection::new(Arc::clone(&db), select) {
                Ok(selection) => (
                    Ok(ParsedRuleSetPayload {
                        condition: Arc::new(Condition::Mmdb(Arc::new(selection))),
                        is_empty: false,
                        warnings: Vec::new(),
                        mmdb: Some(db),
                    }),
                    None,
                ),
                Err(msg) => {
                    let err = invalid(select_path, msg);
                    (Err(err.to_string()), Some(err))
                }
            }
        }
        RulePayloadFormat::Geodata {
            kind,
            select,
            attributes,
        } => {
            let mut skipped = SkippedDomains::default();
            match geo::load(bytes, *kind, select, attributes, path_hint, &mut skipped) {
                Ok((condition, empty)) => {
                    let mut warnings = Vec::new();
                    if let Some(warning) = skipped.into_warning(
                        "GeoSite",
                        &format!("{tag:?} (category {select:?})"),
                    ) {
                        warnings.push(warning);
                    }
                    (
                        Ok(ParsedRuleSetPayload {
                            condition: Arc::new(condition),
                            is_empty: empty,
                            warnings,
                            mmdb: None,
                        }),
                        None,
                    )
                }
                Err(err) => (Err(err.to_string()), Some(err)),
            }
        }
        RulePayloadFormat::Mrs(behavior) => match mrs::load(bytes, *behavior, max_size, path_hint) {
            Ok((condition, empty)) => (
                Ok(ParsedRuleSetPayload {
                    condition: Arc::new(condition),
                    is_empty: empty,
                    warnings: Vec::new(),
                    mmdb: None,
                }),
                None,
            ),
            Err(err) => (Err(err.to_string()), Some(err)),
        },
        RulePayloadFormat::SingboxSrs => match srs::load(path_hint, bytes, max_size) {
            Ok(conditions) => {
                let empty = conditions.is_empty();
                (
                    Ok(ParsedRuleSetPayload {
                        condition: Arc::new(Condition::Any(conditions)),
                        is_empty: empty,
                        warnings: Vec::new(),
                        mmdb: None,
                    }),
                    None,
                )
            }
            Err(err) => (Err(err.to_string()), Some(err)),
        },
        RulePayloadFormat::Native
        | RulePayloadFormat::SingboxJson
        | RulePayloadFormat::Domain
        | RulePayloadFormat::Ip
        | RulePayloadFormat::Adguard
        | RulePayloadFormat::MihomoText(_)
        | RulePayloadFormat::MihomoYaml(_) => {
            let Ok(text) = std::str::from_utf8(bytes) else {
                let err = invalid(path_hint, "rule set file must contain UTF-8");
                return (Err(err.to_string()), Some(err));
            };
            let text = text.strip_prefix('\u{feff}').unwrap_or(text);
            let mut warn_msgs = Vec::new();
            let res: Result<(Condition, bool), ConfigError> = match format {
                RulePayloadFormat::Native => {
                    json_rules(text, path_hint).map(|c| {
                        let empty = c.is_empty();
                        (Condition::Any(c), empty)
                    })
                }
                RulePayloadFormat::SingboxJson => {
                    let mut skipped = SkippedDomains::default();
                    singbox::parse(text, path_hint, &mut skipped).map(|c| {
                        if let Some(warning) =
                            skipped.into_warning("sing-box JSON", &format!("{tag:?}"))
                        {
                            warn_msgs.push(warning);
                        }
                        let empty = c.is_empty();
                        (Condition::Any(c), empty)
                    })
                }
                RulePayloadFormat::Domain => {
                    let mut skipped = SkippedDomains::default();
                    text_rules(text, path_hint, true, &mut skipped).map(|c| {
                        if let Some(warning) =
                            skipped.into_warning("textDomain", &format!("{tag:?}"))
                        {
                            warn_msgs.push(warning);
                        }
                        let empty = c.is_empty();
                        (Condition::Any(c), empty)
                    })
                }
                RulePayloadFormat::Ip => {
                    let mut skipped = SkippedDomains::default();
                    text_rules(text, path_hint, false, &mut skipped).map(|c| {
                        let empty = c.is_empty();
                        (Condition::Any(c), empty)
                    })
                }
                RulePayloadFormat::MihomoText(behavior) => {
                    let mut skipped = SkippedDomains::default();
                    behavior.read(text, path_hint, &mut skipped).map(|c| {
                        if let Some(warning) = skipped.into_warning("Mihomo", &format!("{tag:?}")) {
                            warn_msgs.push(warning);
                        }
                        let empty = c.is_empty();
                        (Condition::Any(c), empty)
                    })
                }
                RulePayloadFormat::MihomoYaml(behavior) => {
                    let mut skipped = SkippedDomains::default();
                    behavior.read_yaml(text, path_hint, &mut skipped).map(|c| {
                        if let Some(warning) = skipped.into_warning("Mihomo", &format!("{tag:?}")) {
                            warn_msgs.push(warning);
                        }
                        let empty = c.is_empty();
                        (Condition::Any(c), empty)
                    })
                }
                RulePayloadFormat::Adguard => adguard::parse(text, path_hint).map(|res| {
                    if res.skipped != 0 {
                        warn_msgs.push(format!(
                            "AdGuard rule set {tag} skipped {} unsupported lines",
                            res.skipped
                        ));
                    }
                    if let Some(warning) = res
                        .skipped_domains
                        .into_warning("AdGuard", &format!("{tag:?}"))
                    {
                        warn_msgs.push(warning);
                    }
                    if res.exceptions_only {
                        warn_msgs.push(
                            "AdGuard rule set contains only exceptions and matches nothing"
                                .to_owned(),
                        );
                    }
                    (res.condition, res.empty)
                }),
                RulePayloadFormat::Geodata { .. }
                | RulePayloadFormat::Mrs(_)
                | RulePayloadFormat::SingboxSrs
                | RulePayloadFormat::Mmdb { .. } => unreachable!("binary format"),
            };
            match res {
                Ok((condition, is_empty)) => (
                    Ok(ParsedRuleSetPayload {
                        condition: Arc::new(condition),
                        is_empty,
                        warnings: warn_msgs,
                        mmdb: None,
                    }),
                    None,
                ),
                Err(err) => (Err(err.to_string()), Some(err)),
            }
        }
    }
}

fn json_rules(text: &str, path_hint: &str) -> Result<Box<[Condition]>, ConfigError> {
    let (mut object, duplicate) = super::strict_json::parse(text)
        .map_err(|_| invalid(path_hint, "invalid native rule set file JSON"))?;
    if duplicate.is_some() {
        return Err(invalid(path_hint, "duplicate key in native rule set file"));
    }
    if required(&mut object, "version")?.as_u64() != Some(1) {
        return Err(invalid(path_hint, "unsupported native rule set file version"));
    }
    let Value::Array(values) = required(&mut object, "rules")? else {
        return Err(invalid(path_hint, "rule set file rules must be an array"));
    };
    object.finish()?;
    parse_set_entries(values, &format!("{path_hint}.rules"))
}

fn text_rules(
    text: &str,
    path_hint: &str,
    is_domain: bool,
    skipped: &mut SkippedDomains,
) -> Result<Box<[Condition]>, ConfigError> {
    let mut conditions = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let path = format!("{path_hint}[{}]", index + 1);
        if is_domain {
            let suffix = line.strip_prefix("+.");
            let candidate = suffix.unwrap_or(line);
            let Some(domain) = external_hostname(candidate, line, &path, skipped)? else {
                continue;
            };
            let pattern = if suffix.is_some() {
                DomainPattern::suffix(domain)
            } else {
                DomainPattern::full(domain)
            }
            .map_err(|_| invalid(&path, "invalid domain in rule set"))?;
            conditions.push(Condition::Domain(Box::new([pattern])));
        } else {
            let interval = ip_interval(line)
                .ok_or_else(|| invalid(&path, "invalid IP interval in rule set"))?;
            conditions.push(Condition::TargetIp(Box::new([interval])));
        }
    }
    Ok(conditions.into_boxed_slice())
}

fn geo_format(object: &mut JsonObject, kind: geo::Kind) -> Result<RulePayloadFormat, ConfigError> {
    let path = object.field_path("select");
    let select = required_string(object, "select")?;
    if !valid_geo_selector(&select) {
        return Err(invalid(path, "invalid geodata category selector"));
    }
    let mut seen = HashSet::new();
    let attributes = if matches!(kind, geo::Kind::Site) {
        let path = object.field_path("attributes");
        object
            .take_exact("attributes")
            .map(|value| {
                array_entries(value, &path, |value, path| {
                    let attribute = string(value, path)?.to_ascii_lowercase();
                    if !valid_geo_selector(&attribute) || !seen.insert(attribute.clone()) {
                        return Err(invalid(path, "invalid or duplicate GeoSite attribute"));
                    }
                    Ok(attribute)
                })
            })
            .transpose()?
            .unwrap_or_default()
    } else {
        Box::new([])
    };
    Ok(RulePayloadFormat::Geodata {
        kind,
        select,
        attributes,
    })
}

fn valid_geo_selector(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii() && !byte.is_ascii_control() && !byte.is_ascii_whitespace())
}

fn parse_set_entries(values: Vec<Value>, path: &str) -> Result<Box<[Condition]>, ConfigError> {
    values
        .into_iter()
        .enumerate()
        .map(|(i, value)| {
            parse_condition(
                value,
                &format!("{path}[{i}]"),
                1,
                None,
                Context::Set,
                InboundRuleContext::empty(),
            )
        })
        .collect()
}

pub(super) fn valid_rule_set_tag(tag: &str) -> bool {
    if tag == "."
        || tag.contains("..")
        || tag
            .chars()
            .any(|ch| ch.is_control() || "/\\:*?\"<>|".contains(ch))
    {
        return false;
    }
    let base = tag
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    !matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !["COM", "LPT"].iter().any(|prefix| {
            base.strip_prefix(prefix).is_some_and(|suffix| {
                matches!(
                    suffix,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        })
}

#[cfg(test)]
#[path = "../unit_tests/native_rule_sets_extended_tests.rs"]
mod rule_sets_extended_config_tests;

#[cfg(test)]
mod tls_spoof_platform_tests {
    use serde_json::json;

    use crate::{TunHostPlatform, parse_native_config_json_for_platform};

    #[test]
    fn tls_spoof_enabled_fails_closed_on_windows_macos_ios_freebsd_and_allows_linux() {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18941},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "direct",
                "protocol": "direct",
                "dial": {
                    "tlsSpoof": {
                        "enabled": true,
                        "serverName": "decoy.example",
                        "method": "wrongChecksum"
                    }
                }
            }],
            "route": {"final": "direct"}
        });
        let raw = cfg.to_string();

        // Linux & Android support raw-socket decoy injection.
        assert!(parse_native_config_json_for_platform(&raw, None, TunHostPlatform::Linux).is_ok());
        assert!(parse_native_config_json_for_platform(&raw, None, TunHostPlatform::Android).is_ok());

        // Windows, macOS, iOS, FreeBSD must fail closed at config/startup time.
        for platform in [
            TunHostPlatform::Windows,
            TunHostPlatform::MacOs,
            TunHostPlatform::Ios,
            TunHostPlatform::FreeBsd,
        ] {
            let err = parse_native_config_json_for_platform(&raw, None, platform)
                .expect_err(&format!("expected tlsSpoof.enabled=true to fail on {platform:?}"));
            assert!(
                err.to_string().contains("tlsSpoof"),
                "unexpected error on {platform:?}: {err}"
            );
        }

        // Disabled tlsSpoof opt-out remains allowed on all platforms.
        let disabled_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18942},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "direct",
                "protocol": "direct",
                "dial": {"tlsSpoof": {"enabled": false}}
            }],
            "route": {"final": "direct"}
        });
        let disabled_raw = disabled_cfg.to_string();
        for platform in [
            TunHostPlatform::Windows,
            TunHostPlatform::MacOs,
            TunHostPlatform::Ios,
            TunHostPlatform::FreeBsd,
        ] {
            assert!(
                parse_native_config_json_for_platform(&disabled_raw, None, platform).is_ok(),
                "disabled tlsSpoof should remain valid on {platform:?}"
            );
        }
    }
}
