// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::{IpInterval, LiveIpSet, Nat64Prefix, Network, PortRange};

/// Ordered policy for actual direct-dial candidates.
#[derive(Clone, Debug)]
pub struct EgressFilter {
    pub rules: Box<[EgressRule]>,
    pub nat64_prefixes: Box<[Nat64Prefix]>,
    pub deny_non_global: bool,
    pub default_allow: bool,
}

/// Result at the final socket candidate, before a network side effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EgressDecision {
    Allow,
    Denied,
    InvalidNat64Format,
}

/// One rule against the final IP, network and port.
#[derive(Clone, Debug)]
pub struct EgressRule {
    pub allow: bool,
    pub private_ip: Option<bool>,
    pub ips: Box<[IpInterval]>,
    pub rule_sets: Box<[Arc<LiveIpSet>]>,
    pub networks: Box<[Network]>,
    pub ports: Box<[PortRange]>,
}

impl EgressFilter {
    /// Checks the address the socket owner will actually use.
    #[must_use]
    pub fn allows(&self, network: Network, address: SocketAddr) -> bool {
        self.check(network, address) == EgressDecision::Allow
    }

    /// Applies the format gate before consulting ordered rules or defaults.
    #[must_use]
    pub fn check(&self, network: Network, address: SocketAddr) -> EgressDecision {
        let ip = address.ip().to_canonical();
        let private = if let IpAddr::V6(address) = ip
            && let Some(prefix) = self
                .nat64_prefixes
                .iter()
                .find(|prefix| prefix.contains(address))
        {
            let Some(embedded) = prefix.decode(address) else {
                return EgressDecision::InvalidNat64Format;
            };
            !crate::ip_scope::ipv4_global(embedded)
        } else {
            crate::is_non_global_egress(ip)
        };
        for rule in &self.rules {
            if rule.private_ip.is_some_and(|expected| expected != private)
                || (!rule.ips.is_empty() && !rule.ips.iter().any(|range| range.contains(ip)))
                || (!rule.rule_sets.is_empty()
                    && !rule.rule_sets.iter().any(|set| set.contains(ip)))
                || (!rule.networks.is_empty() && !rule.networks.contains(&network))
                || (!rule.ports.is_empty()
                    && !rule
                        .ports
                        .iter()
                        .any(|range| range.contains(address.port())))
            {
                continue;
            }
            return if rule.allow {
                EgressDecision::Allow
            } else {
                EgressDecision::Denied
            };
        }
        if self.default_allow && !(private && self.deny_non_global) {
            EgressDecision::Allow
        } else {
            EgressDecision::Denied
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_nat64_decodes_private_facts_and_rejects_bad_format_before_allow_rules() {
        let mut filter = EgressFilter {
            rules: Box::new([]),
            nat64_prefixes: Box::new([
                Nat64Prefix::new("64:ff9b:1::".parse().unwrap(), 48).unwrap()
            ]),
            deny_non_global: true,
            default_allow: true,
        };
        let public = "[64:ff9b:1:808:8:800::]:443".parse().unwrap();
        let private = "[64:ff9b:1:7f00:0:100::]:443".parse().unwrap();
        let noncanonical_u = "[64:ff9b:1:7f00:100:100::]:443".parse().unwrap();
        let noncanonical_suffix = "[64:ff9b:1:7f00:0:100::1]:443".parse().unwrap();
        assert_eq!(filter.check(Network::Tcp, public), EgressDecision::Allow);
        assert_eq!(filter.check(Network::Tcp, private), EgressDecision::Denied);
        filter.rules = Box::new([EgressRule {
            allow: true,
            private_ip: None,
            ips: Box::new([]),
            rule_sets: Box::new([]),
            networks: Box::new([]),
            ports: Box::new([]),
        }]);
        assert_eq!(filter.check(Network::Tcp, private), EgressDecision::Allow);
        assert_eq!(
            filter.check(Network::Tcp, noncanonical_u),
            EgressDecision::InvalidNat64Format
        );
        assert_eq!(
            filter.check(Network::Udp, noncanonical_suffix),
            EgressDecision::InvalidNat64Format
        );
    }
}
