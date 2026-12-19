// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Prepare every bridge before starting a supervisor or updating a live pool.

use std::io;
use std::sync::Arc;
use weneed_config_adapter::{InboundProtocolPlan, NativeVlessReverseInboundPlan};
use weneed_routing_core::{InboundIdentity, InboundProtocol};

use super::super::ledger::{bridge_pool_digest, map_bridge_inbound_identity};
use super::bridge::{BridgeDispatchTargets, BridgeGeneration, BridgePool};
use super::handoff::ActiveReversePools;
use super::runtime::ReverseIoRuntime;
use crate::inbound::InboundServices;
use crate::vless_raw_native::{RawEndpoint, RawEndpointPrepareContext, WsDomainResolutionMode};
use crate::vless_raw_state::RawCounters;
use crate::{CoreVlessClientConfig, PlatformNetwork, PolicyEnforcer, SocksSessionPolicy};

/// The bridge dials the configured outbound on its own network authority.
/// Its accepted substreams use the same generation services as regular inbounds.
pub struct BridgeStartup<'a> {
    pub services: &'a Arc<InboundServices>,
    pub platform: &'a PlatformNetwork,
    pub client: Option<&'a CoreVlessClientConfig>,
    pub enforcer: &'a Arc<PolicyEnforcer>,
    pub policy: SocksSessionPolicy,
}

pub(super) enum BridgeChange {
    Start(BridgePool),
    Replace(BridgePool, BridgeGeneration),
}

impl BridgeStartup<'_> {
    fn targets(
        &self,
        tag: &str,
        plan: &NativeVlessReverseInboundPlan,
        detour: Option<usize>,
    ) -> BridgeDispatchTargets {
        let root = self.services;
        let (services, identity) = match detour {
            Some(index) => (
                crate::inbound_detour::services_for_detour_target(root, index, self.policy),
                InboundIdentity::new(tag, InboundProtocol::VlessReverse),
            ),
            None => (
                Arc::clone(root),
                map_bridge_inbound_identity(root.table.config(), tag, plan),
            ),
        };
        BridgeDispatchTargets {
            dispatcher: Arc::clone(&services.tcp_dispatcher),
            registry: Arc::clone(&root.registry),
            #[cfg(feature = "udp-relay")]
            udp_dispatcher: services.udp_dispatcher.clone(),
            inbound: Arc::new(identity),
            stats: Arc::clone(&root.stats),
            policy_enforcer: Arc::clone(self.enforcer),
            outbound_tags: Arc::clone(&root.outbound_tags),
            establishment_timeout: root.establishment_timeout,
        }
    }

    pub(super) fn prepare(
        &self,
        previous: Option<&ActiveReversePools>,
    ) -> io::Result<Vec<BridgeChange>> {
        let config = self.services.table.config();
        let mut changes = Vec::new();
        for handler in config.inbounds() {
            let InboundProtocolPlan::VlessReverse(plan) = handler.protocol() else {
                continue;
            };
            let tag = handler.tag();
            let outbound = config
                .outbounds()
                .get(plan.outbound_index())
                .ok_or_else(|| io::Error::other("vlessReverse outbound missing"))?;
            let digest = bridge_pool_digest(tag, plan);
            let detour = plan
                .detour_inbound_index()
                .or_else(|| handler.detour().map(|d| d.inbound_index));
            let targets = self.targets(tag, plan, detour);
            let existing = previous.and_then(|p| p.bridge(&digest));
            let authority = existing
                .as_ref()
                .map_or_default(|p| p.0.pool_authority.clone());
            let endpoint = RawEndpoint::prepare(
                outbound,
                RawEndpointPrepareContext {
                    platform: self
                        .platform
                        .clone()
                        .with_network_authority(authority.clone()),
                    download_platform: None,
                    client: self.client,
                    counters: Arc::new(RawCounters::default()),
                    resolution_backend: Some(self.services.resolution_backend.clone()),
                    selector: Arc::clone(&self.services.selector),
                    #[cfg(feature = "udp-relay")]
                    ws_domain_mode: WsDomainResolutionMode::Scoped,
                    #[cfg(not(feature = "udp-relay"))]
                    ws_domain_mode: WsDomainResolutionMode::Startup,
                    quic_general: config.quic(),
                    quic_limits: config.quic_limits(),
                    resource_budgets: Some(Arc::clone(&self.services.resource_budgets)),
                    runtime: None,
                },
            )
            .map_err(|_| io::Error::other("vlessReverse outbound prepare failed"))?;
            let generation = BridgeGeneration::new(Arc::new(endpoint), targets);
            changes.push(match existing {
                Some(pool) => BridgeChange::Replace(pool, generation),
                None => BridgeChange::Start(BridgePool::new(
                    digest,
                    plan.clone(),
                    ReverseIoRuntime::new("weneed-reverse-bridge")?,
                    generation,
                    authority,
                )),
            });
        }
        Ok(changes)
    }
}
