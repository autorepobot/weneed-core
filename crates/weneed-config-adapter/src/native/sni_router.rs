// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::direct_inbound::{DirectTarget, parse_host_port};
use super::rules::{nonempty_array, string};
use super::{integer, invalid, missing, optional_string, required, take_object};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning, InboundHandlerPlan, TunHostPlatform};

const DEFAULT_SNI_ROUTER_TIMEOUT_MS: u64 = 5_000;

/// Normalized SNI matching pattern in `sniRouter.settings.rules[].sni` (`L943`).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum SniPattern {
    Exact(String),
    WildcardSuffix(String),
}

impl SniPattern {
    /// Matches a normalized (lowercase ASCII, no trailing dot) SNI hostname.
    /// Returns matching specificity: `Exact` (`usize::MAX`) > `WildcardSuffix` (`suffix.len()`).
    #[must_use]
    pub fn specificity(&self, normalized_sni: &str) -> Option<usize> {
        match self {
            Self::Exact(exact) => (normalized_sni == exact).then_some(usize::MAX),
            Self::WildcardSuffix(suffix) => {
                let prefix = normalized_sni.strip_suffix(suffix)?;
                let label = prefix.strip_suffix('.')?;
                (!label.is_empty() && !label.contains('.')).then_some(suffix.len())
            }
        }
    }
}

/// External destination endpoint for `sniRouter` (`host:port` TCP or Unix/abstract domain socket, `L1107`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SniRouterDestTarget {
    Tcp(DirectTarget),
    Unix(Box<str>),
}

/// External pass-through target (`dest` + optional `proxyProtocol`) for `sniRouter` (`L943`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SniRouterDest {
    pub target: SniRouterDestTarget,
    pub proxy_protocol: u8,
}

/// Destination for one `sniRouter` rule or `default` (`L943-944`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SniRouterTarget {
    Inbound {
        tag: String,
        inbound_index: usize,
        path: String,
    },
    DnsInbound {
        tag: String,
        dns_index: usize,
        path: String,
    },
    Dest(SniRouterDest),
}

/// One SNI matching rule (`sni` patterns + target) in `sniRouter` (`L943`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SniRouterRule {
    patterns: Vec<SniPattern>,
    target: SniRouterTarget,
}

impl SniRouterRule {
    pub(super) fn synthetic(patterns: Vec<SniPattern>, target: SniRouterTarget) -> Self {
        Self { patterns, target }
    }

    #[must_use]
    pub fn patterns(&self) -> &[SniPattern] {
        &self.patterns
    }

    #[must_use]
    pub const fn target(&self) -> &SniRouterTarget {
        &self.target
    }

    pub(super) fn target_mut(&mut self) -> &mut SniRouterTarget {
        &mut self.target
    }
}

/// Validated `protocol: "sniRouter"` inbound plan (`L933-947`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SniRouterInboundPlan {
    sniff_timeout_ms: u64,
    rules: Vec<SniRouterRule>,
    acme_ip_rules: Vec<SniRouterRule>,
    default: Option<SniRouterTarget>,
}

impl SniRouterInboundPlan {
    #[must_use]
    pub const fn sniff_timeout_ms(&self) -> u64 {
        self.sniff_timeout_ms
    }

    #[must_use]
    pub fn rules(&self) -> &[SniRouterRule] {
        &self.rules
    }

    pub(super) fn rules_mut(&mut self) -> &mut [SniRouterRule] {
        &mut self.rules
    }

    #[must_use]
    pub const fn default_target(&self) -> Option<&SniRouterTarget> {
        self.default.as_ref()
    }

    pub(super) fn default_target_mut(&mut self) -> Option<&mut SniRouterTarget> {
        self.default.as_mut()
    }

    /// Matches explicit user rules only (excluding synthetic ACME IP `.arpa` rules and `default`).
    #[must_use]
    pub(super) fn explicit_match_sni(&self, raw_sni: &str) -> Option<&SniRouterTarget> {
        let normalized = raw_sni
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if normalized.is_empty() {
            return None;
        }
        let mut best: Option<(usize, &SniRouterTarget)> = None;
        for rule in &self.rules {
            for pattern in &rule.patterns {
                if let Some(score) = pattern.specificity(&normalized)
                    && best.is_none_or(|(best_score, _)| score > best_score)
                {
                    best = Some((score, &rule.target));
                }
            }
        }
        best.map(|(_, target)| target)
    }

    pub(super) fn push_acme_ip_rule(&mut self, rule: SniRouterRule) {
        self.acme_ip_rules.push(rule);
    }

    /// Selects target using exact > longest single-label wildcard > declaration order (`L943`).
    #[must_use]
    pub fn match_sni(&self, raw_sni: &str) -> Option<&SniRouterTarget> {
        let normalized = raw_sni
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if normalized.is_empty() {
            return self.default.as_ref();
        }
        if let Some(explicit) = self.explicit_match_sni(&normalized) {
            return Some(explicit);
        }
        for rule in &self.acme_ip_rules {
            if rule.patterns.iter().any(|p| p.specificity(&normalized).is_some()) {
                return Some(&rule.target);
            }
        }
        self.default.as_ref()
    }

    pub(super) fn for_each_inbound_tag(&self, mut f: impl FnMut(&str)) {
        for rule in &self.rules {
            match &rule.target {
                SniRouterTarget::Inbound { tag, .. } | SniRouterTarget::DnsInbound { tag, .. } => {
                    f(tag);
                }
                SniRouterTarget::Dest(_) => {}
            }
        }
        match &self.default {
            Some(SniRouterTarget::Inbound { tag, .. } | SniRouterTarget::DnsInbound { tag, .. }) => {
                f(tag);
            }
            Some(SniRouterTarget::Dest(_)) | None => {}
        }
    }

    /// Validates static ECH `public_name` conflict and inner-name misrouting rules (`B-19`, Spec L1111 ②).
    #[allow(
        clippy::too_many_lines,
        reason = "keeps ECH target discovery, public_name conflict check, and inner-name warning pass cohesive"
    )]
    pub(super) fn validate_ech_routing(
        &self,
        socket_inbounds: &[InboundHandlerPlan],
        dns_inbounds: &[super::dns_inbound::NativeDnsInboundPlan],
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<(), ConfigError> {
        #[derive(Clone, Copy, Eq, Hash, PartialEq)]
        enum TargetKey {
            Inbound(usize),
            Dns(usize),
        }

        fn target_key_and_path(target: &SniRouterTarget) -> Option<(TargetKey, &str)> {
            match target {
                SniRouterTarget::Inbound {
                    inbound_index,
                    path,
                    ..
                } => Some((TargetKey::Inbound(*inbound_index), path.as_str())),
                SniRouterTarget::DnsInbound {
                    dns_index, path, ..
                } => Some((TargetKey::Dns(*dns_index), path.as_str())),
                SniRouterTarget::Dest(_) => None,
            }
        }

        let target_ech_public_names = |key: TargetKey| -> Vec<String> {
            let raw_server = match key {
                TargetKey::Inbound(idx) => socket_inbounds
                    .get(idx)
                    .and_then(InboundHandlerPlan::stream)
                    .and_then(|s| match s.security() {
                        crate::StreamSecurityPlan::Tls(tls) => tls.raw_server(),
                        _ => None,
                    }),
                TargetKey::Dns(idx) => dns_inbounds.get(idx).and_then(|d| match d.transport() {
                    super::dns_inbound::NativeDnsInboundTransport::Dot(dot) => Some(dot),
                    super::dns_inbound::NativeDnsInboundTransport::Doh(doh) => doh.tls(),
                    _ => None,
                }),
            };
            let Some(ech) = raw_server.and_then(crate::RawTlsServerPlan::ech) else {
                return Vec::new();
            };
            let mut names = Vec::new();
            for entry in ech.initial_keys() {
                let norm = entry
                    .public_name()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !norm.is_empty() && !names.contains(&norm) {
                    names.push(norm);
                }
            }
            names
        };

        // 1. Detect multiple distinct ECH targets sharing the same ECH public_name, and verify
        //    every ECH target's public_name does not route to a conflicting different target.
        let mut owner_by_public_name: HashMap<String, (TargetKey, String)> = HashMap::new();
        let mut ech_targets: HashMap<TargetKey, (Vec<String>, String)> = HashMap::new();
        for target in self
            .rules
            .iter()
            .map(SniRouterRule::target)
            .chain(self.default.iter())
        {
            let Some((key, path)) = target_key_and_path(target) else {
                continue;
            };
            let public_names = target_ech_public_names(key);
            if public_names.is_empty() {
                continue;
            }
            ech_targets
                .entry(key)
                .or_insert_with(|| (public_names.clone(), path.to_owned()));
            for pub_name in public_names {
                if let Some((prev_key, _)) = owner_by_public_name.get(&pub_name) {
                    if *prev_key != key {
                        return Err(invalid(
                            path,
                            "sniRouter cannot route multiple distinct ECH target inbounds sharing the same ECH public_name",
                        ));
                    }
                } else {
                    owner_by_public_name.insert(pub_name, (key, path.to_owned()));
                }
            }
        }

        for (pub_name, (owner_key, owner_path)) in &owner_by_public_name {
            match self.match_sni(pub_name) {
                Some(matched) => {
                    let matched_key = target_key_and_path(matched).map(|(k, _)| k);
                    if matched_key != Some(*owner_key) {
                        return Err(invalid(
                            owner_path,
                            "sniRouter routes an ECH target's public_name to a different target (ECH outer SNI conflict)",
                        ));
                    }
                }
                None => {
                    warnings.push(ConfigWarning {
                        path: owner_path.clone(),
                        message: format!(
                            "sniRouter does not route ECH public_name {pub_name:?} to its ECH target inbound; ECH clients send ClientHelloOuter public_name on the wire"
                        )
                        .into(),
                    });
                }
            }
        }

        // 2. Warn when an explicit rule points to an ECH target inbound using an SNI pattern that
        //    does not match any of that target's ECH public_names (likely inner-name misrouting).
        for rule in &self.rules {
            let Some((key, path)) = target_key_and_path(&rule.target) else {
                continue;
            };
            let Some((public_names, _)) = ech_targets.get(&key) else {
                continue;
            };
            let matches_any_public_name = rule.patterns.iter().any(|pattern| {
                public_names
                    .iter()
                    .any(|pub_name| pattern.specificity(pub_name).is_some())
            });
            if !matches_any_public_name {
                warnings.push(ConfigWarning {
                    path: path.to_owned(),
                    message: format!(
                        "sniRouter rule targeting ECH inbound does not match any ECH public_name ({public_names:?}); sniRouter matches plaintext ClientHelloOuter SNI and cannot dispatch by encrypted ClientHelloInner SNI"
                    )
                    .into(),
                });
            }
        }

        Ok(())
    }

    pub(crate) fn for_each_inbound_index(&self, mut f: impl FnMut(usize)) {
        for rule in &self.rules {
            if let SniRouterTarget::Inbound { inbound_index, .. } = &rule.target {
                f(*inbound_index);
            }
        }
        if let Some(SniRouterTarget::Inbound { inbound_index, .. }) = &self.default {
            f(*inbound_index);
        }
    }

    pub fn for_each_dns_inbound_index(&self, mut f: impl FnMut(usize)) {
        for rule in &self.rules {
            if let SniRouterTarget::DnsInbound { dns_index, .. } = &rule.target {
                f(*dns_index);
            }
        }
        if let Some(SniRouterTarget::DnsInbound { dns_index, .. }) = &self.default {
            f(*dns_index);
        }
    }

    #[must_use]
    pub fn has_internal_inbound_targets(&self) -> bool {
        self.rules.iter().any(|r| {
            matches!(
                r.target,
                SniRouterTarget::Inbound { .. } | SniRouterTarget::DnsInbound { .. }
            )
        }) || matches!(
            self.default,
            Some(SniRouterTarget::Inbound { .. } | SniRouterTarget::DnsInbound { .. })
        )
    }
}

pub(super) fn parse(
    object: &mut JsonObject,
    tun_platform: TunHostPlatform,
) -> Result<SniRouterInboundPlan, ConfigError> {
    for forbidden in ["transport", "security", "multiplex", "detour"] {
        if object.get_exact(forbidden).is_some() {
            return Err(invalid(
                object.field_path(forbidden),
                "sniRouter does not support transport, security, multiplex, or detour",
            ));
        }
    }
    let mut settings = take_object(object, "settings")?
        .ok_or_else(|| missing(object, "settings"))?;

    let timeout_path = settings.field_path("sniffTimeoutMs");
    let sniff_timeout_ms = match settings.take_exact("sniffTimeoutMs") {
        Some(value) => {
            let ms = integer(&timeout_path, &value)?;
            if ms == 0 {
                return Err(invalid(timeout_path, "sniffTimeoutMs must be positive"));
            }
            ms
        }
        None => DEFAULT_SNI_ROUTER_TIMEOUT_MS,
    };

    let rules_path = settings.field_path("rules");
    let rule_items = nonempty_array(required(&mut settings, "rules")?, &rules_path)?;
    let mut global_patterns = HashSet::new();
    let mut rules = Vec::with_capacity(rule_items.len());
    for (idx, item) in rule_items.into_iter().enumerate() {
        let rule_path = format!("{rules_path}[{idx}]");
        rules.push(parse_rule(item, &rule_path, &mut global_patterns, tun_platform)?);
    }

    let default = take_object(&mut settings, "default")?
        .map(|obj| parse_target(obj, tun_platform))
        .transpose()?;
    settings.finish()?;

    Ok(SniRouterInboundPlan {
        sniff_timeout_ms,
        rules,
        acme_ip_rules: Vec::new(),
        default,
    })
}

fn parse_rule(
    value: Value,
    path: &str,
    global_patterns: &mut HashSet<SniPattern>,
    tun_platform: TunHostPlatform,
) -> Result<SniRouterRule, ConfigError> {
    let mut obj = JsonObject::from_value(value, path.to_owned())?;
    let sni_path = obj.field_path("sni");
    let sni_items = nonempty_array(required(&mut obj, "sni")?, &sni_path)?;
    let mut rule_patterns = HashSet::with_capacity(sni_items.len());
    let mut patterns = Vec::with_capacity(sni_items.len());
    for (idx, item) in sni_items.into_iter().enumerate() {
        let item_path = format!("{sni_path}[{idx}]");
        let text = string(item, &item_path)?;
        let pattern = parse_sni_pattern(&text, &item_path)?;
        if !rule_patterns.insert(pattern.clone()) {
            return Err(invalid(&item_path, "duplicate normalized SNI in sniRouter rule"));
        }
        if !global_patterns.insert(pattern.clone()) {
            return Err(invalid(
                &item_path,
                "duplicate normalized SNI across sniRouter rules",
            ));
        }
        patterns.push(pattern);
    }
    let target = parse_target(obj, tun_platform)?;
    Ok(SniRouterRule { patterns, target })
}

fn parse_sni_pattern(raw: &str, path: &str) -> Result<SniPattern, ConfigError> {
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty() {
        return Err(invalid(path, "SNI pattern must be non-empty"));
    }
    if let Some(rest) = stripped.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') {
            return Err(invalid(
                path,
                "SNI wildcard only supports single-label *.domain patterns",
            ));
        }
        let normalized = super::security::hostname(rest, path)?;
        Ok(SniPattern::WildcardSuffix(normalized))
    } else if stripped.contains('*') {
        Err(invalid(
            path,
            "SNI wildcard is allowed only as single-label *.domain prefix",
        ))
    } else {
        let normalized = super::security::hostname(stripped, path)?;
        Ok(SniPattern::Exact(normalized))
    }
}

fn parse_target(
    mut obj: JsonObject,
    tun_platform: TunHostPlatform,
) -> Result<SniRouterTarget, ConfigError> {
    let inbound_path = obj.field_path("inbound");
    let inbound = optional_string(&mut obj, "inbound")?;
    let dest_path = obj.field_path("dest");
    let dest = optional_string(&mut obj, "dest")?;
    let pp_path = obj.field_path("proxyProtocol");
    let proxy_protocol = obj.take_exact("proxyProtocol");

    let target = match (inbound, dest) {
        (Some(_), Some(_)) => {
            return Err(invalid(
                &dest_path,
                "sniRouter target cannot specify both inbound and dest",
            ));
        }
        (None, None) => {
            return Err(invalid(
                obj.path(),
                "sniRouter target requires either inbound or dest",
            ));
        }
        (Some(tag), None) => {
            if tag.is_empty() {
                return Err(invalid(&inbound_path, "inbound tag must be non-empty"));
            }
            if proxy_protocol.is_some() {
                return Err(invalid(
                    &pp_path,
                    "proxyProtocol is only supported when targeting external dest",
                ));
            }
            SniRouterTarget::Inbound {
                tag,
                inbound_index: usize::MAX,
                path: inbound_path,
            }
        }
        (None, Some(dest_raw)) => {
            if dest_raw.bytes().any(|b| b <= 0x1F || b == 0x7F) {
                return Err(invalid(
                    &dest_path,
                    "sniRouter dest cannot contain ASCII control characters",
                ));
            }
            let parsed_dest = if dest_raw.starts_with('/')
                || dest_raw.starts_with('@')
                || dest_raw.starts_with("./")
                || dest_raw.starts_with("../")
            {
                let _ = super::api::validate_unix_socket_path(
                    &dest_raw,
                    &dest_path,
                    None,
                    None,
                    tun_platform,
                    "Unix domain sniRouter dest is only supported on Unix platforms",
                )?;
                SniRouterDestTarget::Unix(dest_raw.into_boxed_str())
            } else {
                SniRouterDestTarget::Tcp(parse_host_port(&dest_raw, &dest_path)?)
            };
            let pp = match proxy_protocol {
                None => 0u8,
                Some(val) => {
                    let n = integer(&pp_path, &val)?;
                    u8::try_from(n)
                        .ok()
                        .filter(|&v| v <= 2)
                        .ok_or_else(|| invalid(&pp_path, "proxyProtocol must be 0, 1, or 2"))?
                }
            };
            SniRouterTarget::Dest(SniRouterDest {
                target: parsed_dest,
                proxy_protocol: pp,
            })
        }
    };
    obj.finish()?;
    Ok(target)
}
