// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;
use std::sync::Arc;

use serde_json::Value;
use weneed_routing_core::{IpInterval, IpSet, LiveIpSet};

use super::rules::{RuleSets, SafetyDirection, ip_interval, nonempty_array, string};
use super::{invalid, required_string};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

/// Admission policy for the actual peer of a physical listener.
#[derive(Debug)]
pub struct InboundAccessControl {
    allow: Option<SourceList>,
    deny: Option<SourceList>,
}

impl InboundAccessControl {
    /// Checks the socket peer against both lists, with deny taking precedence.
    #[must_use]
    pub fn allows(&self, address: IpAddr) -> bool {
        !self
            .deny
            .as_ref()
            .is_some_and(|list| list.contains(address))
            && self
                .allow
                .as_ref()
                .is_none_or(|list| list.contains(address))
    }

    pub(super) fn has_restricted_allow_list(&self) -> bool {
        self.allow
            .as_ref()
            .is_some_and(|list| !list.may_cover_address_family())
    }

    /// Evaluates an outbound TCP destination against `egressFilter`, returning the decision and sampled `rejectDelaySecs`.
    #[must_use]
    pub fn evaluate_egress_tcp(
        filter: &Arc<weneed_routing_core::EgressFilter>,
        ip: IpAddr,
        port: u16,
    ) -> (weneed_routing_core::EgressDecision, std::time::Duration) {
        super::egress::evaluate_tcp(filter, ip, port)
    }

    /// Evaluates an outbound or returning UDP endpoint against `egressFilter`, returning the decision and sampled `rejectDelaySecs`.
    #[must_use]
    pub fn evaluate_egress_udp(
        filter: &Arc<weneed_routing_core::EgressFilter>,
        ip: IpAddr,
        port: u16,
    ) -> (weneed_routing_core::EgressDecision, std::time::Duration) {
        super::egress::evaluate_udp(filter, ip, port)
    }

    /// Evaluates an outbound ICMP Echo destination against `egressFilter`, returning the decision and sampled `rejectDelaySecs`.
    #[must_use]
    pub fn evaluate_egress_icmp(
        filter: &Arc<weneed_routing_core::EgressFilter>,
        ip: IpAddr,
    ) -> (weneed_routing_core::EgressDecision, std::time::Duration) {
        super::egress::evaluate_icmp(filter, ip)
    }
}

/// Parsed IP/CIDR/rule-set/unix source matcher used by `trustedXForwardedFor` and `skipAuthIps`.
#[derive(Debug)]
pub struct SourceList {
    addresses: IpSet,
    rule_sets: Vec<Arc<LiveIpSet>>,
    trusts_unix: bool,
}

impl SourceList {
    /// Returns whether `address` (after `::ffff:` canonicalization) matches this source list.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.addresses.contains(address) || self.rule_sets.iter().any(|set| set.contains(address))
    }

    /// Returns whether this source list explicitly includes `"unix"` (`trustedXForwardedFor` only).
    #[must_use]
    pub const fn trusts_unix(&self) -> bool {
        self.trusts_unix
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.trusts_unix && self.addresses.is_empty() && self.rule_sets.is_empty()
    }

    pub(crate) fn without_unix(&self) -> Self {
        Self {
            addresses: self.addresses.clone(),
            rule_sets: self.rule_sets.clone(),
            trusts_unix: false,
        }
    }

    pub(crate) fn strip_unix(&self) -> Option<Self> {
        let stripped = self.without_unix();
        (!stripped.is_empty()).then_some(stripped)
    }

    fn may_cover_address_family(&self) -> bool {
        let mut collected = Vec::with_capacity(self.rule_sets.len());
        for set in &self.rule_sets {
            if let Some(policy) = set.policy()
                && let Some(upper) = RuleSets::restricted_remote_upper_bound(policy)
            {
                match upper {
                    super::rules::RemoteUpperBound::Bounded(bounds) => {
                        collected.push(bounds.clone());
                    }
                    super::rules::RemoteUpperBound::Unbounded => return true, // allowUnboundedRemote: true may cover an entire family.
                }
                continue;
            }
            if let Some(snapshot) = set.snapshot() {
                collected.push(snapshot.as_ref().clone());
            }
        }
        IpSet::covers_address_family(std::iter::once(&self.addresses).chain(collected.iter()))
    }
}

pub(super) fn parse(
    mut object: JsonObject,
    sets: &mut RuleSets,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<Arc<InboundAccessControl>>, ConfigError> {
    let allow = take_list(&mut object, SafetyDirection::Allow, sets, warnings)?;
    let deny = take_list(&mut object, SafetyDirection::Deny, sets, warnings)?;
    object.finish()?;
    Ok((allow.is_some() || deny.is_some()).then(|| Arc::new(InboundAccessControl { allow, deny })))
}

pub(super) fn trusted_proxies(
    value: Value,
    path: &str,
    sets: &mut RuleSets,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<Arc<SourceList>>, ConfigError> {
    if value.as_array().is_some_and(Vec::is_empty) {
        return Ok(None);
    }
    source_list(value, path, SafetyDirection::TrustedProxy, sets, warnings)
        .map(Arc::new)
        .map(Some)
}

pub(super) fn take_skip_auth_ips(
    settings: &mut JsonObject,
    sets: &mut RuleSets,
    warnings: &mut Vec<ConfigWarning>,
    has_accounts: bool,
) -> Result<Option<SourceList>, ConfigError> {
    let list = take_list(settings, SafetyDirection::SkipAuth, sets, warnings)?;
    if list.is_some() && !has_accounts {
        warnings.push(ConfigWarning {
            path: settings.field_path("skipAuthIps"),
            message: "skipAuthIps is ignored when the listener has no configured accounts".into(),
        });
        return Ok(None);
    }
    if list.as_ref().is_some_and(SourceList::may_cover_address_family) {
        warnings.push(ConfigWarning {
            path: settings.field_path("skipAuthIps"),
            message: "high severity: skipAuthIps covers an entire IP address family".into(),
        });
    }
    Ok(list)
}

fn take_list(
    object: &mut JsonObject,
    direction: SafetyDirection,
    sets: &mut RuleSets,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<SourceList>, ConfigError> {
    let field = match direction {
        SafetyDirection::Allow => "allowIps",
        SafetyDirection::Deny => "denyIps",
        SafetyDirection::SkipAuth => "skipAuthIps",
        SafetyDirection::TrustedProxy => "trustedXForwardedFor",
    };
    let Some(value) = object.take_exact(field) else {
        return Ok(None);
    };
    if matches!(direction, SafetyDirection::SkipAuth) && value.as_array().is_some_and(Vec::is_empty) {
        return Ok(None);
    }
    let path = object.field_path(field);
    source_list(value, &path, direction, sets, warnings).map(Some)
}

fn source_list(
    value: Value,
    path: &str,
    direction: SafetyDirection,
    sets: &mut RuleSets,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<SourceList, ConfigError> {
    let mut addresses = Vec::new();
    let mut rule_sets = Vec::new();
    let mut trusts_unix = false;
    for (index, entry) in nonempty_array(value, path)?.into_iter().enumerate() {
        let entry_path = format!("{path}[{index}]");
        if entry.is_object() {
            let mut reference = JsonObject::from_value(entry, entry_path.clone())?;
            let tag = required_string(&mut reference, "ruleSet")?;
            let ref_path = reference.field_path("ruleSet");
            let live_set = sets.register_safety_consumer(
                reference,
                super::rules::SafetyConsumerSpec {
                    tag,
                    rule_set_path: &ref_path,
                    direction,
                    ref_identity: entry_path,
                    outbound_tag: None,
                },
                warnings,
            )?;
            rule_sets.push(live_set);
        } else if matches!(direction, SafetyDirection::TrustedProxy) && entry.as_str() == Some("unix")
        {
            trusts_unix = true;
        } else {
            addresses.push(address_interval(entry, &entry_path)?);
        }
    }
    Ok(SourceList {
        addresses: addresses.into_iter().collect(),
        rule_sets,
        trusts_unix,
    })
}

fn address_interval(value: Value, path: &str) -> Result<IpInterval, ConfigError> {
    ip_interval(&string(value, path)?).ok_or_else(|| invalid(path, "invalid source IP range"))
}
