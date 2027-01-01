// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Generation-local configuration projected onto the shared echo ledger.
use std::collections::HashMap;
use weneed_config_adapter::{CoreConfigPlan, IcmpEchoLimit};

/// Effective bounds for an endpoint and a peer without an explicit profile.
#[derive(Clone, Copy)]
pub(super) struct EndpointLimits {
    pub(super) endpoint: IcmpEchoLimit,
    pub(super) peer: Option<IcmpEchoLimit>,
}

/// A prepared generation cannot publish any limit until commit. Keep only
/// policy names and endpoint tags, never credentials or a copy of each peer.
#[derive(Default)]
pub struct IcmpLimits {
    pub(super) instance: IcmpEchoLimit,
    pub(super) endpoints: HashMap<Box<str>, EndpointLimits>,
    pub(super) profiles: HashMap<Box<str>, Option<IcmpEchoLimit>>,
}

impl IcmpLimits {
    #[must_use]
    pub fn from_config(config: &CoreConfigPlan) -> Self {
        let policy = config.connection_policy();
        let endpoints: HashMap<_, _> = config
            .wireguard_endpoints()
            .map(|plan| {
                let peer = policy.inbound_values(plan.policy.as_deref(), None);
                (
                    plan.tag.clone(),
                    EndpointLimits {
                        endpoint: plan.settings.max_icmp_echo_tasks,
                        peer: peer.max_icmp_echo_tasks,
                    },
                )
            })
            .collect();
        let profiles = if endpoints.is_empty() {
            HashMap::new()
        } else {
            policy
                .profiles
                .iter()
                .map(|(name, profile)| (name.clone(), profile.values.max_icmp_echo_tasks))
                .collect()
        };
        Self {
            instance: config.limits().max_icmp_echo_tasks,
            endpoints,
            profiles,
        }
    }

    pub(super) fn applicable(&self, scope: PeerScope<'_>) -> EndpointLimits {
        let Some(defaults) = self.endpoints.get(scope.endpoint) else {
            // Standalone endpoints and new tags during preparation have no
            // committed entry yet. Their local plan is still bounded.
            return EndpointLimits {
                endpoint: scope.endpoint_limit,
                peer: scope.peer_limit,
            };
        };
        let peer = scope
            .policy
            .and_then(|name| self.profiles.get(name))
            .copied()
            .unwrap_or(defaults.peer);
        EndpointLimits {
            endpoint: defaults.endpoint,
            peer,
        }
    }
}

/// A generation-local device ID is unsuitable for tracking old owners.
/// A runtime edit may change the current policy without changing the account.
#[derive(Clone, Copy)]
pub struct PeerScope<'a> {
    pub endpoint: &'a str,
    pub account: &'a str,
    pub policy: Option<&'a str>,
    pub endpoint_limit: IcmpEchoLimit,
    pub peer_limit: Option<IcmpEchoLimit>,
}
