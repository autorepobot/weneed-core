// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::json::JsonObject;
use crate::native::required;
use crate::native::rules::array_entries;
use crate::{ConfigError, ConfigWarning};

use super::{
    DnsResolverId, NativeDnsResolverKind, ResolverPlan, find_resolver, integer, invalid,
    optional_string, string,
};

/// Order used to attempt the members of an internal DNS group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeDnsGroupStrategy {
    /// Tries members in declaration order.
    Fallback,
    /// Advances the initial member for each query and falls through on failure.
    RoundRobin,
    /// Checks existing answers before racing available members.
    Fastest,
}

/// Linked member references and scheduling policy for a native DNS group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeDnsGroupPlan {
    members: Box<[DnsResolverId]>,
    strategy: NativeDnsGroupStrategy,
    fallback_delay: Option<Duration>,
}

impl NativeDnsGroupPlan {
    pub(super) fn empty_fallback() -> Self {
        Self {
            members: Box::new([]),
            strategy: NativeDnsGroupStrategy::Fallback,
            fallback_delay: None,
        }
    }

    #[must_use]
    pub fn members(&self) -> &[DnsResolverId] {
        &self.members
    }

    #[must_use]
    pub const fn strategy(&self) -> NativeDnsGroupStrategy {
        self.strategy
    }

    #[must_use]
    pub const fn fallback_delay(&self) -> Option<Duration> {
        self.fallback_delay
    }

    #[must_use]
    pub const fn races(&self) -> bool {
        matches!(self.strategy, NativeDnsGroupStrategy::Fastest) || self.fallback_delay.is_some()
    }
}

pub(super) fn parse(
    mut settings: JsonObject,
    indices: &HashMap<String, usize>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeDnsGroupPlan, ConfigError> {
    let path = settings.field_path("members");
    let values = required(&mut settings, "members")?;
    let mut seen = HashSet::new();
    let members = array_entries(values, &path, |value, path| {
        let tag = string(value, path)?;
        let index = find_resolver(&tag, path, indices)?;
        if !seen.insert(index) {
            return Err(invalid(path, "duplicate DNS group member"));
        }
        Ok(DnsResolverId::from_index(index))
    })?;
    let strategy = match optional_string(&mut settings, "strategy")?.as_deref() {
        None | Some("fallback") => NativeDnsGroupStrategy::Fallback,
        Some("roundRobin") => NativeDnsGroupStrategy::RoundRobin,
        Some("fastest") => NativeDnsGroupStrategy::Fastest,
        _ => {
            return Err(invalid(
                settings.field_path("strategy"),
                "unknown DNS group strategy",
            ));
        }
    };
    let fallback_delay = if let Some(delay) = settings.take_exact("fallbackDelayMs") {
        let path = settings.field_path("fallbackDelayMs");
        let delay = integer(&path, &delay)?;
        if strategy != NativeDnsGroupStrategy::Fallback {
            warnings.push(ConfigWarning {
                path,
                message: "fallbackDelayMs applies to fallback groups".into(),
            });
            None
        } else if delay == 0 {
            None
        } else {
            let delay = Duration::from_millis(delay);
            if Instant::now().checked_add(delay).is_none() {
                return Err(invalid(
                    path,
                    "fallbackDelayMs exceeds the platform deadline range",
                ));
            }
            Some(delay)
        }
    } else {
        None
    };
    settings.finish()?;
    Ok(NativeDnsGroupPlan {
        members,
        strategy,
        fallback_delay,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Unvisited,
    Active,
    Complete,
}

pub(super) fn check_cycles(resolvers: &[ResolverPlan]) -> Result<(), ConfigError> {
    let mut states = vec![State::Unvisited; resolvers.len()];
    let mut stack = Vec::new();
    for root in 0..resolvers.len() {
        if states.get(root).copied() != Some(State::Unvisited) {
            continue;
        }
        if let Some(state) = states.get_mut(root) {
            *state = State::Active;
        }
        stack.push((root, 0));
        while let Some((index, offset)) = stack.last_mut() {
            let current_index = *index;
            let Some(resolver_plan) = resolvers.get(current_index) else {
                stack.pop();
                continue;
            };
            let (member, is_ech) = match &resolver_plan.kind {
                NativeDnsResolverKind::Group(group) => (group.members.get(*offset).copied(), false),
                resolver => match (
                    *offset,
                    resolver.server().and_then(|server| server.bootstrap),
                    resolver.ech_domain_resolver(),
                ) {
                    (0, Some(b), _) => (Some(b), false),
                    (0, None, Some(e)) | (1, Some(_), Some(e)) => (Some(e), true),
                    _ => (None, false),
                },
            };
            let Some(member) = member else {
                if let Some(state) = states.get_mut(current_index) {
                    *state = State::Complete;
                }
                stack.pop();
                continue;
            };
            let member = member.index();
            let position = *offset;
            *offset += 1;
            match states.get(member).copied() {
                Some(State::Unvisited) => {
                    if let Some(state) = states.get_mut(member) {
                        *state = State::Active;
                    }
                    stack.push((member, 0));
                }
                Some(State::Active) => {
                    let suffix = if matches!(resolver_plan.kind, NativeDnsResolverKind::Group(_)) {
                        format!("settings.members[{position}]")
                    } else if is_ech {
                        "tls.ech.domainResolver".to_owned()
                    } else {
                        "dial.domainResolver".to_owned()
                    };
                    return Err(invalid(
                        format!("$.dns.resolvers[{current_index}].{suffix}"),
                        "DNS resolver dependencies contain a cycle",
                    ));
                }
                Some(State::Complete) | None => {}
            }
        }
    }
    Ok(())
}
