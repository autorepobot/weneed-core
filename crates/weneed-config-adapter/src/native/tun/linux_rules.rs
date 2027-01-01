// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Linux routing priorities shared by configuration checks and netlink setup.

use std::collections::{HashMap, HashSet};

use super::NativeTunPlan;

#[cfg(test)]
mod tests;

/// Priorities installed for one Linux TUN and one IP family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeTunLinuxRules {
    pub capture: u32,
    pub suppress: Option<u32>,
    pub bypass: Option<u32>,
}

impl NativeTunPlan {
    /// The effective capture priority can include the single-device default.
    /// Strict mode also rejects traffic from missing address families.
    #[must_use]
    pub fn linux_rules(&self, capture: u32, has_address: bool) -> Option<NativeTunLinuxRules> {
        if !self.route().auto_route() || !(has_address || self.route().strict_route()) {
            return None;
        }
        let ordinary = !self.auto_redirect().enabled;
        let filter = self.filter();
        let exclusions = !filter.exclude_uids.is_empty()
            || !filter.exclude_interfaces.is_empty()
            || !filter.exclude_src_ports.is_empty()
            || !filter.exclude_dst_ports.is_empty();
        // Active redirect families use nftables exclusions and marked capture
        // rules. A missing strict family still gets IP bypass and reject rules.
        Some(NativeTunLinuxRules {
            capture,
            suppress: (ordinary && has_address && capture > 1).then(|| capture - 1),
            bypass: ((ordinary || !has_address) && exclusions)
                .then(|| capture.saturating_sub(2).max(1)),
        })
    }
}

pub(super) fn validate_owners(owners: &[&NativeTunPlan]) -> Result<(), &'static str> {
    let mut tables = HashSet::new();
    let mut rules = HashSet::new();
    let mut priorities = HashMap::new();
    for (index, tun) in owners.iter().enumerate() {
        let route = tun.route();
        let rule = route.rule_index();
        if route.table_index() == 0 || rule == 0 {
            return Err(
                "multiple Linux autoRoute TUN inbounds in the same netns require explicit non-zero route.tableIndex and ruleIndex on each device",
            );
        }
        if !tables.insert(route.table_index()) {
            return Err(
                "Linux TUN route.tableIndex must be unique across autoRoute TUN inbounds in the same netns",
            );
        }
        if !rules.insert(rule) {
            return Err(
                "Linux TUN route.ruleIndex must be unique across autoRoute TUN inbounds in the same netns",
            );
        }
        for (ipv6, active) in [
            (false, !tun.ipv4_addresses().is_empty()),
            (true, !tun.ipv6_addresses().is_empty()),
        ] {
            let Some(installed) = tun.linux_rules(rule, active) else {
                continue;
            };
            for priority in [
                Some(installed.capture),
                installed.suppress,
                installed.bypass,
            ]
            .into_iter()
            .flatten()
            {
                // Several selectors of the same device may share a priority.
                if priorities
                    .insert((ipv6, priority), index)
                    .is_some_and(|owner| owner != index)
                {
                    return Err(
                        "Linux TUN route.ruleIndex overlaps a policy rule of another autoRoute TUN in the same netns",
                    );
                }
            }
        }
    }
    Ok(())
}
