// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Resolve a direct UDP binding for each candidate against one routing view.
//! Only the selected source and interface survive into the socket pool.

use super::{
    NetworkSelectionCandidates, PlatformNetwork, PlatformNetworkError, PlatformPolicyError,
};
use crate::network_authority::source_families::SourceFamilies;
use std::borrow::Cow;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use weneed_network_source::host_routes::HostRoutingSnapshot;
use weneed_routing_core::NetworkSelectionPlan;

/// A physical binding within an outbound and an address family.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct UdpEgressBinding {
    interface: Option<Arc<str>>,
    source: Option<IpAddr>,
}

impl UdpEgressBinding {
    fn from_selection(
        selection: &NetworkSelectionCandidates,
        source: Option<IpAddr>,
    ) -> Result<Self, PlatformNetworkError> {
        let interface = match selection {
            NetworkSelectionCandidates::NoneNeeded => None,
            candidate => Some(Arc::from(candidate.single_best_interface().ok_or(
                PlatformNetworkError::PolicyDenied {
                    reason: PlatformPolicyError::InterfaceUnavailable,
                },
            )?)),
        };
        Ok(Self { interface, source })
    }

    /// Apply the accepted choice without sampling the host a second time.
    #[must_use]
    pub fn platform<'a>(&self, base: &'a PlatformNetwork) -> Cow<'a, PlatformNetwork> {
        self.interface
            .as_deref()
            .map_or(Cow::Borrowed(base), |name| {
                Cow::Owned(base.with_interface_override(name))
            })
    }

    #[must_use]
    pub const fn source(&self) -> Option<IpAddr> {
        self.source
    }
}

/// Scoped to a single destination lookup, never retained by a UDP socket.
pub struct UdpEgressSelector<'a> {
    base: &'a PlatformNetwork,
    plan: Option<&'a NetworkSelectionPlan>,
    snapshot: Option<io::Result<HostRoutingSnapshot>>,
    needs_path: bool,
    families: Option<SourceFamilies>,
}

impl PlatformNetwork {
    #[must_use]
    pub fn udp_egress_selector<'a>(
        &'a self,
        plan: Option<&'a NetworkSelectionPlan>,
    ) -> UdpEgressSelector<'a> {
        UdpEgressSelector {
            base: self,
            plan,
            snapshot: None,
            needs_path: self.inner.policy.requires_network_path(),
            families: None,
        }
    }

    /// # Errors
    /// Returns a policy error if no interface is eligible for this address.
    pub fn select_udp_outbound_platform<'a>(
        &'a self,
        route: Option<&NetworkSelectionPlan>,
        target: IpAddr,
    ) -> Result<Cow<'a, Self>, PlatformNetworkError> {
        // A connected socket already holds its actual lease here.
        // A newer default path must not replace the admitted one.
        let choice = self.resolve_network_selection_interfaces(route, target);
        UdpEgressBinding::from_selection(&choice, None).map(|binding| binding.platform(self))
    }
}

impl UdpEgressSelector<'_> {
    /// Connected UDP always requires a source from an admitted path.
    /// Unconnected sockets follow the owning platform's lease policy.
    #[must_use]
    pub fn connected(mut self) -> Self {
        self.needs_path = true;
        self
    }

    /// # Errors
    /// A rejection here disqualifies this candidate only. No socket has been
    /// opened, and the next address may still be usable on the same network.
    pub fn select(
        &mut self,
        target: IpAddr,
        source: Option<IpAddr>,
    ) -> Result<UdpEgressBinding, PlatformNetworkError> {
        let target = target.to_canonical();
        let source = source.map(|ip| ip.to_canonical());
        if source.is_some_and(|ip| ip.is_ipv4() != target.is_ipv4()) {
            return Err(PlatformNetworkError::SourceFamilyMismatch);
        }
        if self.needs_path {
            let families = self
                .families
                .get_or_insert_with(|| self.base.network_authority().default_source_families());
            if !families.supports(target.is_ipv4()) {
                return Err(PlatformNetworkError::SourceFamilyMismatch);
            }
        }
        let selection = self.base.resolve_network_selection_interfaces_cached(
            self.plan,
            target,
            &mut self.snapshot,
        );
        UdpEgressBinding::from_selection(&selection, source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_routing_core::NetworkSelectionStrategy;

    fn selected(names: &[&str]) -> NetworkSelectionCandidates {
        NetworkSelectionCandidates::Ordered {
            primary: names.iter().copied().map(Box::from).collect(),
            fallback: Vec::new(),
            strategy: NetworkSelectionStrategy::Default,
            fallback_delay_ms: 250,
        }
    }

    #[test]
    fn udp_rejection_and_absence_of_selection_are_distinct() {
        for rejected in [
            NetworkSelectionCandidates::NoMatchingInterface,
            selected(&[]),
        ] {
            assert_eq!(
                UdpEgressBinding::from_selection(&rejected, None),
                Err(PlatformNetworkError::PolicyDenied {
                    reason: PlatformPolicyError::InterfaceUnavailable
                })
            );
        }
        let no_policy =
            UdpEgressBinding::from_selection(&NetworkSelectionCandidates::NoneNeeded, None)
                .expect("no interface selection");
        let base = PlatformNetwork::default();
        assert!(matches!(no_policy.platform(&base), Cow::Borrowed(_)));
        let one = UdpEgressBinding::from_selection(&selected(&["first"]), None).expect("first");
        let other = UdpEgressBinding::from_selection(&selected(&["second"]), None).expect("second");
        assert_ne!(one, other);
        assert_eq!(
            one.platform(&base)
                .outbound_dial()
                .and_then(|dial| dial.bind_interface.as_deref()),
            Some("first")
        );
    }

    #[test]
    fn connected_sockets_require_a_lease_even_when_unconnected_sockets_do_not() {
        use crate::{NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId};
        let v4 = IpAddr::from([127, 0, 0, 1]);
        let v6 = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        for (extra, supported) in [(Vec::new(), false), (vec![v6], true)] {
            let authority = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
                source_epoch: 8,
                accepted_sequence: 8,
                default_ipv4: Some(PathId(1)),
                paths: vec![
                    NetworkPath::new(PathId(1), Some(v4)).with_additional_local_addresses(extra),
                ],
                resolver_view: 0,
            })
            .expect("test source");
            let base = PlatformNetwork::new(
                Arc::new(crate::AllowAllSocketPolicy),
                crate::PlatformNetworkCoverage::all(),
            )
            .with_network_authority(authority);
            assert!(base.udp_egress_selector(None).select(v6, None).is_ok());
            let mut leased = base.udp_egress_selector(None).connected();
            assert_eq!(leased.select(v6, None).is_ok(), supported);
            assert_eq!(base.default_path_supports_family(false), supported);
            assert!(leased.select(v4, None).is_ok());
            assert_eq!(base.network_authority().snapshot().active_leases, 0);
        }
    }

    #[test]
    fn incompatible_source_only_rejects_the_affected_family() {
        let base = PlatformNetwork::default();
        let mut selector = base.udp_egress_selector(None);
        let source = IpAddr::from([192, 0, 2, 2]);
        assert_eq!(
            selector.select(IpAddr::from([0_u16; 8]), Some(source)),
            Err(PlatformNetworkError::SourceFamilyMismatch),
        );
        let accepted = selector
            .select(IpAddr::from([192, 0, 2, 1]), Some(source))
            .expect("same family");
        assert_eq!(accepted.source(), Some(source));
        assert_ne!(accepted, UdpEgressBinding::default());
        assert!(selector.snapshot.is_none());
    }
}
