// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A compiled input requirement is scoped to the route environment. A
//! lookup never scans the rule graph to decide whether to sample the OS.
use super::{HostNetworkRead, HostNetworkSnapshot, SharedRouteEnv};
use crate::{Condition, NativeRouteAction, NativeRouteRule};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Default)]
pub(super) struct HostInputs {
    route: Demand,
    dns: Demand,
}

/// Unregistered environments (including direct Rust consumers) keep the
/// original eager behavior. Shared consumers can add a requirement but may
/// never withdraw another consumer's requirement.
#[derive(Debug, Default)]
struct Demand(AtomicU8);

impl Demand {
    const UNUSED: u8 = 1;
    const REQUIRED: u8 = 2;

    fn record(&self, needed: bool) {
        let value = if needed { Self::REQUIRED } else { Self::UNUSED };
        self.0.fetch_max(value, Ordering::Release);
    }

    fn requested(&self) -> bool {
        self.0.load(Ordering::Acquire) != Self::UNUSED
    }
}

fn reads_host(condition: &Condition) -> bool {
    use Condition as C;
    match condition {
        // A live set can start reading host data while sniffing or resolving.
        // Keep the original observation point even before its first load.
        C::Live(_)
        | C::NetworkType(_)
        | C::WifiSsid(_)
        | C::WifiBssid(_)
        | C::NetworkIsExpensive(_)
        | C::NetworkIsConstrained(_)
        | C::DefaultInterfaceAddress(_)
        | C::NetworkInterfaceAddress(_)
        | C::InterfaceAddress(_) => true,
        C::All(children) | C::Any(children) => children.iter().any(reads_host),
        C::Not(child) => reads_host(child),
        C::RuleSets(sets) => sets.iter().any(|s| reads_host(s)),
        // Source and DNS response sets project nested conditions onto IP only.
        C::SourceRuleSets(_)
        | C::DnsResponseRuleSets(_)
        | C::Domain(_)
        | C::DomainTrie(_)
        | C::DomainRegex(_)
        | C::TargetIp(_)
        | C::Mmdb(_)
        | C::TargetIpIsPrivate(_)
        | C::TargetPort(_)
        | C::SourceIp(_)
        | C::SourceIpIsPrivate(_)
        | C::SourcePort(_)
        | C::Inbound(_)
        | C::InboundProtocol(_)
        | C::InboundUser(_)
        | C::InboundRouteId(_)
        | C::DnsQueryType(_)
        | C::DnsQueryIpVersion { .. }
        | C::DnsQueryClientSubnet(_)
        | C::DnsQueryDnssec(_)
        | C::DnsPreferredBy(_)
        | C::DnsResponseIp(_)
        | C::DnsResponseIpIsPrivate(_)
        | C::DnsResponseRcode(_)
        | C::DnsResponseHasAnswer(_)
        | C::DnsResponseRecords { .. }
        | C::Network(_)
        | C::RouteNetwork(_)
        | C::TargetIpVersion { .. }
        | C::HasDomain(_)
        | C::InboundTargetType { .. }
        | C::ProcessName(_)
        | C::ProcessNameRegex(_)
        | C::ProcessPath(_)
        | C::ProcessPathRegex(_)
        | C::PackageName(_)
        | C::PackageNameRegex(_)
        | C::OsUser(_)
        | C::OsUid(_)
        | C::Protocol(_)
        | C::Client(_)
        | C::Dscp(_)
        | C::HttpAttrs(_)
        | C::LocalIp(_)
        | C::LocalPort(_)
        | C::SourceMacAddress(_)
        | C::SourceHostname(_)
        | C::TimeWindow(_)
        | C::Constant(_)
        | C::Mode(_) => false,
    }
}

fn route_reads_host(rules: &[NativeRouteRule]) -> bool {
    let mut pending = vec![rules];
    let mut visited = HashSet::new();
    while let Some(table) = pending.pop() {
        for rule in table {
            if rule.when.as_ref().is_some_and(reads_host) {
                return true;
            }
            if let NativeRouteAction::SubRule { rules, .. } = &rule.action
                && visited.insert(rules.as_ptr())
            {
                // All table allocations remain owned by the root rule graph.
                pending.push(rules);
            }
        }
    }
    false
}

impl SharedRouteEnv {
    /// Record all reachable packet/stream rules before publishing this config.
    pub fn register_route_host_inputs(&self, rules: &[NativeRouteRule]) {
        self.host_inputs.route.record(route_reads_host(rules));
    }

    /// A Rust caller can edit a copied rule table while retaining its original
    /// environment. Only promote demand here: a standalone environment that
    /// has never been registered must retain its eager fallback.
    pub(crate) fn retain_installed_host_inputs(&self, rules: &[NativeRouteRule]) {
        let demand = &self.host_inputs.route;
        if demand.0.load(Ordering::Acquire) != Demand::REQUIRED && route_reads_host(rules) {
            demand.record(true);
        }
    }

    /// Record DNS inputs separately even when both plans share the same environment.
    pub fn register_dns_host_inputs<'a>(&self, rules: impl IntoIterator<Item = &'a Condition>) {
        self.host_inputs
            .dns
            .record(rules.into_iter().any(reads_host));
    }

    /// Pin host attributes only for a decision that can observe them.
    #[must_use]
    pub fn route_host_snapshot(&self) -> Option<Arc<HostNetworkSnapshot>> {
        self.sample_for(&self.host_inputs.route)
    }

    /// Pin host attributes once for DNS selection or response matching.
    #[must_use]
    pub fn dns_host_snapshot(&self) -> Option<Arc<HostNetworkSnapshot>> {
        self.sample_for(&self.host_inputs.dns)
    }

    /// Start reading only the host inputs requested by the route plan.
    #[must_use]
    pub fn begin_route_host_read(&self) -> Option<HostNetworkRead> {
        self.begin_host_read(&self.host_inputs.route)
    }

    /// Start reading only the host inputs requested by the DNS plan.
    #[must_use]
    pub fn begin_dns_host_read(&self) -> Option<HostNetworkRead> {
        self.begin_host_read(&self.host_inputs.dns)
    }

    fn begin_host_read(&self, demand: &Demand) -> Option<HostNetworkRead> {
        if !demand.requested() {
            return None;
        }
        self.host_env_provider.get().map(|provider| provider.begin_read())
    }

    fn sample_for(&self, demand: &Demand) -> Option<Arc<HostNetworkSnapshot>> {
        if !demand.requested() {
            return None;
        }
        self.host_env_provider
            .get()
            .map(|provider| provider.shared_snapshot())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LiveRuleSet;

    #[test]
    fn every_network_predicate_needs_a_snapshot_even_inside_static_groups() {
        for condition in [
            Condition::NetworkType(Box::new([])),
            Condition::WifiSsid(Box::new([])),
            Condition::WifiBssid(Box::new([])),
            Condition::NetworkIsExpensive(false),
            Condition::NetworkIsConstrained(false),
            Condition::DefaultInterfaceAddress(Box::new([])),
            Condition::NetworkInterfaceAddress(Box::new([])),
            Condition::InterfaceAddress(Box::new([])),
        ] {
            let nested =
                Condition::RuleSets(Box::new([Arc::new(Condition::Not(Box::new(condition)))]));
            assert!(reads_host(&nested), "{nested:?}");
        }
        assert!(!reads_host(&Condition::Constant(false)));
    }

    #[test]
    fn live_swaps_preserve_inputs_without_turning_ip_projections_into_host_reads() {
        let set = Arc::new(LiveRuleSet::new_unloaded("local"));
        let current = Arc::new(Condition::Live(Arc::clone(&set)));
        let condition = Condition::RuleSets(Box::new([Arc::clone(&current)]));
        assert!(reads_host(&condition));
        let version = set.commit(Arc::new(Condition::Constant(true)));
        assert!(reads_host(&condition));
        assert!(set.commit(Arc::new(Condition::NetworkIsExpensive(true))) > version);
        assert!(reads_host(&condition));
        assert!(!reads_host(&Condition::SourceRuleSets(Box::new([
            Arc::clone(&current)
        ]))));
        assert!(!reads_host(&Condition::DnsResponseRuleSets(Box::new([
            current
        ]))));
    }

    #[test]
    fn registration_is_generation_local_and_cannot_clear_another_consumers_requirement() {
        let previous = SharedRouteEnv::default();
        previous.retain_installed_host_inputs(&[]);
        assert!(previous.host_inputs.route.requested());
        assert!(previous.host_inputs.dns.requested());
        previous.register_dns_host_inputs(std::iter::empty());
        assert!(!previous.host_inputs.dns.requested());
        assert!(previous.host_inputs.route.requested());
        let active = Condition::NetworkIsConstrained(true);
        previous.register_dns_host_inputs([&active]);
        previous.register_dns_host_inputs(std::iter::empty());
        assert!(previous.host_inputs.dns.requested());
        let fresh = SharedRouteEnv::default();
        fresh.register_dns_host_inputs(std::iter::empty());
        assert!(!fresh.host_inputs.dns.requested());
        assert!(previous.host_inputs.dns.requested());
    }
}
