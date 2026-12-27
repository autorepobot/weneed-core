// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use crate::ip_set::IpSetDiffSummary;
use crate::{Condition, DomainName, IpSet, MatchTarget, RouteNetwork, Truth};

/// Detailed safety gate rejection preserving diff summary and hashes even on empty sets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafetyRejectDetail {
    /// Safety invariant that rejected the candidate update.
    pub reason: LiveIpSetReject,
    /// Exact IP interval diff summary from the prior accepted snapshot (empty if unloaded).
    pub diff: IpSetDiffSummary,
    /// Canonical SHA-256 of the prior accepted IP set (`None` if none existed yet).
    pub previous_hash: Option<[u8; 32]>,
    /// Canonical SHA-256 of the rejected candidate IP set.
    pub candidate_hash: [u8; 32],
}

#[derive(Debug)]
enum LiveRuleSetState {
    Unloaded,
    Loaded {
        condition: Arc<Condition>,
        has_ip_predicate: bool,
        has_only_ip_predicates_and_non_empty: bool,
        uses_process_predicate: bool,
        uses_neighbor_predicate: bool,
        uses_http_attrs_predicate: bool,
        version: u64,
    },
}

/// Thread-safe atomically swappable rule-set condition for dynamic local/remote rule sets.
#[derive(Debug)]
pub struct LiveRuleSet {
    tag: Box<str>,
    state: RwLock<LiveRuleSetState>,
}

impl PartialEq for LiveRuleSet {
    fn eq(&self, other: &Self) -> bool {
        self.tag == other.tag && self.version() == other.version()
    }
}

impl Eq for LiveRuleSet {}

impl LiveRuleSet {
    /// Creates an unloaded placeholder for a remote rule set prior to cold-start loading.
    #[must_use]
    pub fn new_unloaded(tag: impl Into<Box<str>>) -> Self {
        Self {
            tag: tag.into(),
            state: RwLock::new(LiveRuleSetState::Unloaded),
        }
    }

    /// Creates a pre-populated live rule set for an initially loaded `local.autoReload` set.
    #[must_use]
    pub fn new_loaded(tag: impl Into<Box<str>>, condition: Arc<Condition>) -> Self {
        let has_ip_predicate = condition.has_ip_predicate();
        let has_only_ip_predicates_and_non_empty = condition.has_only_ip_predicates_and_non_empty();
        let uses_process_predicate = condition.uses_process_predicate();
        let uses_neighbor_predicate = condition.uses_neighbor_predicate();
        let uses_http_attrs_predicate = condition.uses_http_attrs_predicate();
        Self {
            tag: tag.into(),
            state: RwLock::new(LiveRuleSetState::Loaded {
                condition,
                has_ip_predicate,
                has_only_ip_predicates_and_non_empty,
                uses_process_predicate,
                uses_neighbor_predicate,
                uses_http_attrs_predicate,
                version: 1,
            }),
        }
    }

    /// Returns the rule-set tag owning this live handle.
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Returns the monotonic commit version (`0` when unloaded).
    #[must_use]
    pub fn version(&self) -> u64 {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            LiveRuleSetState::Unloaded => 0,
            LiveRuleSetState::Loaded { version, .. } => *version,
        }
    }

    /// Reports whether any valid payload has been committed.
    #[must_use]
    pub fn is_loaded(&self) -> bool {
        self.version() != 0
    }

    /// Atomically switches the committed condition to `condition`.
    pub fn commit(&self, condition: Arc<Condition>) -> u64 {
        let has_ip_predicate = condition.has_ip_predicate();
        let has_only_ip_predicates_and_non_empty = condition.has_only_ip_predicates_and_non_empty();
        let uses_process_predicate = condition.uses_process_predicate();
        let uses_neighbor_predicate = condition.uses_neighbor_predicate();
        let uses_http_attrs_predicate = condition.uses_http_attrs_predicate();
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next_version = match &*guard {
            LiveRuleSetState::Unloaded => 1,
            LiveRuleSetState::Loaded { version, .. } => version.saturating_add(1),
        };
        *guard = LiveRuleSetState::Loaded {
            condition,
            has_ip_predicate,
            has_only_ip_predicates_and_non_empty,
            uses_process_predicate,
            uses_neighbor_predicate,
            uses_http_attrs_predicate,
            version: next_version,
        };
        next_version
    }

    /// Clones the currently committed condition if loaded.
    #[must_use]
    pub fn snapshot_condition(&self) -> Option<Arc<Condition>> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            LiveRuleSetState::Unloaded => None,
            LiveRuleSetState::Loaded { condition, .. } => Some(Arc::clone(condition)),
        }
    }

    #[must_use]
    pub fn has_ip_predicate(&self) -> bool {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            LiveRuleSetState::Unloaded => true,
            LiveRuleSetState::Loaded {
                has_ip_predicate, ..
            } => *has_ip_predicate,
        }
    }

    /// Reports whether the currently committed condition has strictly target-IP predicates (`false` when unloaded).
    #[must_use]
    pub fn has_only_ip_predicates_and_non_empty(&self) -> bool {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            LiveRuleSetState::Unloaded => false,
            LiveRuleSetState::Loaded {
                has_only_ip_predicates_and_non_empty,
                ..
            } => *has_only_ip_predicates_and_non_empty,
        }
    }

    /// Reports whether the currently loaded live rule set evaluates any process, package, or OS user/UID predicate.
    #[must_use]
    pub fn uses_process_predicate(&self) -> bool {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            LiveRuleSetState::Unloaded => false,
            LiveRuleSetState::Loaded {
                uses_process_predicate,
                ..
            } => *uses_process_predicate,
        }
    }

    /// Reports whether the currently loaded live rule set uses `sourceMacAddress` or `sourceHostname`.
    #[must_use]
    pub fn uses_neighbor_predicate(&self) -> bool {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            LiveRuleSetState::Unloaded => false,
            LiveRuleSetState::Loaded {
                uses_neighbor_predicate,
                ..
            } => *uses_neighbor_predicate,
        }
    }

    /// Reports whether the currently loaded live rule set uses `httpAttrs`.
    #[must_use]
    pub fn uses_http_attrs_predicate(&self) -> bool {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            LiveRuleSetState::Unloaded => false,
            LiveRuleSetState::Loaded {
                uses_http_attrs_predicate,
                ..
            } => *uses_http_attrs_predicate,
        }
    }

    pub(crate) fn route_network_truth(&self, network: RouteNetwork) -> Truth {
        let Some(condition) = self.snapshot_condition() else {
            return Truth::Unknown;
        };
        condition.route_network_truth(network)
    }

    pub(crate) fn evaluate_domain_only(&self, domain: &DomainName) -> Truth {
        let Some(condition) = self.snapshot_condition() else {
            return Truth::Unknown;
        };
        condition.evaluate_domain_only(domain)
    }

    pub(crate) fn evaluate_inner(&self, target: &MatchTarget<'_>, record_asn: bool) -> Truth {
        let Some(condition) = self.snapshot_condition() else {
            return Truth::Unknown;
        };
        condition.evaluate_inner(target, record_asn)
    }

    pub(crate) fn evaluate_ip_only_with_asn(
        &self,
        ip: Option<IpAddr>,
        asn_sink: Option<&std::sync::OnceLock<Box<str>>>,
    ) -> Truth {
        let Some(condition) = self.snapshot_condition() else {
            return Truth::Unknown;
        };
        condition.evaluate_ip_only_with_asn(ip, asn_sink)
    }
}

/// Configured safety boundary policy attached to one security-sensitive IP reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SafetyIpPolicy {
    /// Local auto-reloaded pure-IP reference without remote-specific bounds.
    LocalPureIp,
    /// `allowIps`, `trustedXForwardedFor`, `skipAuthIps`, or `egressFilter` allow.
    Allow {
        bounds: Option<IpSet>,
        allow_unbounded: bool,
    },
    /// `denyIps` or `egressFilter` deny.
    Deny {
        required_bounds: Option<IpSet>,
        allow_shrink: bool,
        allow_empty: bool,
    },
}

/// Accepted commit receipt produced by [`LiveIpSet::try_commit`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveIpSetCommit {
    pub accepted_hash: [u8; 32],
    pub interval_count: usize,
    pub diff: IpSetDiffSummary,
}

/// Specific gate failure why a safety consumer rejected a candidate update and kept its prior view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LiveIpSetReject {
    CoversFullAddressFamily { diff: IpSetDiffSummary },
    ExceedsAllowedBounds { diff: IpSetDiffSummary },
    EmptySetNotAllowed,
    MissingRequiredBounds { diff: IpSetDiffSummary },
    ShrinkNotAllowed { diff: IpSetDiffSummary },
}

impl fmt::Display for LiveIpSetReject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CoversFullAddressFamily { diff } => {
                write!(formatter, "candidate covers an entire IP address family ({diff})")
            }
            Self::ExceedsAllowedBounds { diff } => {
                write!(formatter, "candidate exceeds configured allowedIpBounds ({diff})")
            }
            Self::EmptySetNotAllowed => {
                formatter.write_str("empty remote IP set rejected because allowEmptyRemote is false")
            }
            Self::MissingRequiredBounds { diff } => {
                write!(formatter, "candidate dropped requiredIpBounds addresses ({diff})")
            }
            Self::ShrinkNotAllowed { diff } => {
                write!(formatter, "remote IP set shrank while allowRemoteShrink is false ({diff})")
            }
        }
    }
}

#[derive(Debug)]
struct DynamicIpSet {
    ref_identity: Box<str>,
    rule_set_tag: Box<str>,
    policy: SafetyIpPolicy,
    state: RwLock<DynamicIpState>,
}

#[derive(Debug)]
struct DynamicIpState {
    accepted: Option<Arc<IpSet>>,
    accepted_hash: Option<[u8; 32]>,
}

/// Per-consumer atomic IP-set view supporting zero-lock static references and validated live updates.
#[derive(Debug)]
pub struct LiveIpSet {
    inner: LiveIpSetInner,
}

#[derive(Debug)]
enum LiveIpSetInner {
    Static(Arc<IpSet>),
    Dynamic(DynamicIpSet),
}

impl LiveIpSet {
    /// Wraps a fixed static `IpSet` with no runtime locking overhead.
    #[must_use]
    pub fn new_static(set: Arc<IpSet>) -> Self {
        Self {
            inner: LiveIpSetInner::Static(set),
        }
    }

    /// Creates a dynamic per-consumer IP view enforced by `policy`.
    #[must_use]
    pub fn new_dynamic(
        ref_identity: impl Into<Box<str>>,
        rule_set_tag: impl Into<Box<str>>,
        policy: SafetyIpPolicy,
        initial: Option<Arc<IpSet>>,
    ) -> Self {
        let accepted_hash = initial.as_ref().map(|set| set.canonical_hash());
        Self {
            inner: LiveIpSetInner::Dynamic(DynamicIpSet {
                ref_identity: ref_identity.into(),
                rule_set_tag: rule_set_tag.into(),
                policy,
                state: RwLock::new(DynamicIpState {
                    accepted: initial,
                    accepted_hash,
                }),
            }),
        }
    }

    /// Checks canonical IP membership against the committed snapshot for this consumer.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        match &self.inner {
            LiveIpSetInner::Static(set) => set.contains(address),
            LiveIpSetInner::Dynamic(dynamic) => dynamic
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .accepted
                .as_ref()
                .is_some_and(|set| set.contains(address)),
        }
    }

    /// Returns the committed `IpSet` snapshot (`None` only for an unloaded dynamic set).
    #[must_use]
    pub fn snapshot(&self) -> Option<Arc<IpSet>> {
        match &self.inner {
            LiveIpSetInner::Static(set) => Some(Arc::clone(set)),
            LiveIpSetInner::Dynamic(dynamic) => dynamic
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .accepted
                .clone(),
        }
    }

    /// Returns whether this view is dynamic.
    #[must_use]
    pub const fn is_dynamic(&self) -> bool {
        matches!(self.inner, LiveIpSetInner::Dynamic(_))
    }

    /// Returns the consumer reference identity string (for diagnostics and state anchors).
    #[must_use]
    pub fn ref_identity(&self) -> Option<&str> {
        match &self.inner {
            LiveIpSetInner::Static(_) => None,
            LiveIpSetInner::Dynamic(dynamic) => Some(&dynamic.ref_identity),
        }
    }

    /// Returns the target rule-set tag if this is a dynamic view.
    #[must_use]
    pub fn rule_set_tag(&self) -> Option<&str> {
        match &self.inner {
            LiveIpSetInner::Static(_) => None,
            LiveIpSetInner::Dynamic(dynamic) => Some(&dynamic.rule_set_tag),
        }
    }

    /// Returns the configured safety policy if this is a dynamic view.
    #[must_use]
    pub const fn policy(&self) -> Option<&SafetyIpPolicy> {
        match &self.inner {
            LiveIpSetInner::Static(_) => None,
            LiveIpSetInner::Dynamic(dynamic) => Some(&dynamic.policy),
        }
    }

    /// Restores a previously persisted baseline before evaluating cold-start candidates.
    pub fn seed_persisted_baseline(&self, set: Arc<IpSet>, accepted_hash: [u8; 32]) {
        let LiveIpSetInner::Dynamic(dynamic) = &self.inner else {
            return;
        };
        let mut guard = dynamic
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.accepted = Some(set);
        guard.accepted_hash = Some(accepted_hash);
    }

    /// Validates `candidate` against this consumer's gate and commits atomically on success.
    ///
    /// On failure, the previously accepted view remains completely untouched.
    ///
    /// # Errors
    /// Returns [`LiveIpSetReject`] identifying which safety invariant blocked the candidate.
    pub fn try_commit(&self, candidate: Arc<IpSet>) -> Result<LiveIpSetCommit, LiveIpSetReject> {
        self.try_commit_detailed(candidate)
            .map_err(|detail| detail.reason)
    }

    /// Validates `candidate` against this consumer's gate and returns full diff/hash telemetry on rejection.
    ///
    /// # Errors
    /// Returns boxed [`SafetyRejectDetail`] with the rejection reason, canonical diff, and hashes.
    pub fn try_commit_detailed(
        &self,
        candidate: Arc<IpSet>,
    ) -> Result<LiveIpSetCommit, Box<SafetyRejectDetail>> {
        let candidate_hash = candidate.canonical_hash();
        let LiveIpSetInner::Dynamic(dynamic) = &self.inner else {
            return Ok(LiveIpSetCommit {
                accepted_hash: candidate_hash,
                interval_count: candidate.interval_count(),
                diff: IpSetDiffSummary::default(),
            });
        };
        let mut guard = dynamic
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let empty = IpSet::default();
        let previous_ref = guard.accepted.as_deref().unwrap_or(&empty);
        let previous_hash = guard.accepted_hash;
        let diff = IpSet::diff_summary(previous_ref, &candidate);

        let reject = |reason: LiveIpSetReject| {
            Box::new(SafetyRejectDetail {
                reason,
                diff: diff.clone(),
                previous_hash,
                candidate_hash,
            })
        };

        match &dynamic.policy {
            SafetyIpPolicy::LocalPureIp => {}
            SafetyIpPolicy::Allow {
                bounds,
                allow_unbounded,
            } => {
                if !*allow_unbounded && IpSet::covers_address_family([candidate.as_ref()]) {
                    return Err(reject(LiveIpSetReject::CoversFullAddressFamily {
                        diff: diff.clone(),
                    }));
                }
                if let Some(bounds) = bounds
                    && !candidate.is_subset_of(bounds)
                {
                    return Err(reject(LiveIpSetReject::ExceedsAllowedBounds {
                        diff: diff.clone(),
                    }));
                }
            }
            SafetyIpPolicy::Deny {
                required_bounds,
                allow_shrink,
                allow_empty,
            } => {
                if !*allow_empty && candidate.is_empty() {
                    return Err(reject(LiveIpSetReject::EmptySetNotAllowed));
                }
                if let Some(required) = required_bounds
                    && !candidate.contains_all(required)
                {
                    return Err(reject(LiveIpSetReject::MissingRequiredBounds {
                        diff: diff.clone(),
                    }));
                }
                if !*allow_shrink
                    && let Some(previous) = guard.accepted.as_ref()
                    && candidate.shrinks_from(previous)
                {
                    return Err(reject(LiveIpSetReject::ShrinkNotAllowed {
                        diff: diff.clone(),
                    }));
                }
            }
        }

        let interval_count = candidate.interval_count();
        guard.accepted = Some(candidate);
        guard.accepted_hash = Some(candidate_hash);
        Ok(LiveIpSetCommit {
            accepted_hash: candidate_hash,
            interval_count,
            diff,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IpInterval;

    fn ip_set(ranges: &[(&str, &str)]) -> IpSet {
        ranges
            .iter()
            .map(|(a, b)| IpInterval::new(a.parse().unwrap(), b.parse().unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn live_rule_set_evaluates_unloaded_as_unknown_and_commits_atomically() {
        let live = Arc::new(LiveRuleSet::new_unloaded("dyn"));
        let neg = Condition::Not(Box::new(Condition::Live(Arc::clone(&live))));
        let domain = crate::DomainName::new("example.com").unwrap();
        let target = MatchTarget::query(&domain);
        assert_eq!(neg.evaluate(&target), Truth::Unknown);

        live.commit(Arc::new(Condition::Domain(Box::new([
            crate::DomainPattern::full("other.com").unwrap(),
        ]))));
        assert_eq!(neg.evaluate(&target), Truth::True);
    }

    #[test]
    fn per_consumer_live_ip_sets_commit_and_reject_independently() {
        let strict_deny = LiveIpSet::new_dynamic(
            "egress:0",
            "shared",
            SafetyIpPolicy::Deny {
                required_bounds: Some(ip_set(&[("198.51.100.1", "198.51.100.1")])),
                allow_shrink: false,
                allow_empty: false,
            },
            None,
        );
        let allow_consumer = LiveIpSet::new_dynamic(
            "acl:0",
            "shared",
            SafetyIpPolicy::Allow {
                bounds: Some(ip_set(&[("198.51.100.0", "198.51.100.255")])),
                allow_unbounded: false,
            },
            None,
        );
        let v1 = Arc::new(ip_set(&[("198.51.100.1", "198.51.100.2")]));
        strict_deny.try_commit(Arc::clone(&v1)).unwrap();
        allow_consumer.try_commit(v1).unwrap();

        // Update drops 198.51.100.2 while adding 198.51.100.3: deny rejects shrink, allow advances.
        let v2 = Arc::new(ip_set(&[
            ("198.51.100.1", "198.51.100.1"),
            ("198.51.100.3", "198.51.100.3"),
        ]));
        assert!(matches!(
            strict_deny.try_commit(Arc::clone(&v2)),
            Err(LiveIpSetReject::ShrinkNotAllowed { .. })
        ));
        allow_consumer.try_commit(v2).unwrap();

        assert!(strict_deny.contains("198.51.100.2".parse().unwrap()));
        assert!(!strict_deny.contains("198.51.100.3".parse().unwrap()));
        assert!(!allow_consumer.contains("198.51.100.2".parse().unwrap()));
        assert!(allow_consumer.contains("198.51.100.3".parse().unwrap()));
    }
}

#[cfg(test)]
#[path = "unit_tests/live_ip_unbounded_allow_policy_tests.rs"]
mod live_ip_unbounded_allow_policy_tests;
