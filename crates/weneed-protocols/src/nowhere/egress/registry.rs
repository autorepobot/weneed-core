// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Configuration-driven Portal Egress pool registry (`PortalEgressRegistry`),
//! `PreparedNowhereEgressInbound` slot metadata, and two-phase hot-reload staging
//! (`stage_nowhere_egress`) over [`crate::reverse`].

use std::io;
use std::sync::Arc;

#[cfg(feature = "udp-relay")]
use weneed_config_adapter::NativeTunUdpNatPlan;
use weneed_config_adapter::{
    CoreConfigPlan, InboundHandlerPlan, InboundProtocolPlan, NativeNowhereEgressInboundPlan,
    OutboundProtocolPlan,
};
use weneed_nowhere_wire::auth::{AuthKeys, SharedKey};
use weneed_nowhere_wire::morph::MorphKeys;
use weneed_routing_core::{InboundIdentity, InboundProtocol};

use super::client::{EgressCarrierClient, EgressGeneration, NowhereEgressSupervisor};
use super::portal_outbound::PortalEgressOutbound;
use super::portal_pool::{PortalEgressPool, PortalPoolConfig};
use super::super::vector::TlsVectorCarrier;
use crate::PolicyEnforcer;
use crate::inbound::InboundServices;
use crate::reverse::{
    ActiveReversePools, ReverseIoRuntime, ReverseStartupContext, ReverseTransaction,
};
use crate::vless_raw_native::{RawEndpointPrepareContext, WsDomainResolutionMode};
use crate::vless_raw_state::RawCounters;

/// Prepared `inbound[].protocol = "nowhereEgress"` slot stored in [`crate::inbound::PreparedInboundSlot`].
pub struct PreparedNowhereEgressInbound {
    tag: Box<str>,
    plan: NativeNowhereEgressInboundPlan,
    identity: Arc<InboundIdentity>,
}

impl PreparedNowhereEgressInbound {
    /// Prepares a `PreparedNowhereEgressInbound` from a validated [`InboundHandlerPlan`].
    ///
    /// # Errors
    /// Returns a static error message if `handler` does not carry a `NowhereEgress` plan.
    pub fn prepare(handler: &InboundHandlerPlan) -> Result<Self, &'static str> {
        let InboundProtocolPlan::NowhereEgress(plan) = handler.protocol() else {
            return Err("missing NowhereEgress inbound plan");
        };
        let tag: Box<str> = handler.tag().into();
        Ok(Self {
            identity: Arc::new(InboundIdentity::new(
                tag.clone(),
                InboundProtocol::NowhereEgress,
            )),
            tag,
            plan: plan.clone(),
        })
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn plan(&self) -> &NativeNowhereEgressInboundPlan {
        &self.plan
    }

    #[must_use]
    pub const fn identity(&self) -> &Arc<InboundIdentity> {
        &self.identity
    }
}

/// Generation-scoped dispatchers and identity captured atomically by Egress workers.
pub(in crate::nowhere) struct EgressDispatchContext {
    pub inbound_tag: Box<str>,
    pub services: Arc<InboundServices>,
    pub identity: Arc<InboundIdentity>,
    pub tcp_relay: bool,
    pub udp_relay: bool,
    #[cfg(feature = "udp-relay")]
    pub udp_nat: NativeTunUdpNatPlan,
    pub _policy_enforcer: Arc<PolicyEnforcer>,
}

struct PortalPoolBinding {
    inbound_tag: Box<str>,
    outbound_tag: Box<str>,
    pool: PortalEgressPool,
    staged_config: PortalPoolConfig,
    is_fresh: bool,
}

/// Registry of Portal-side `outbound[].protocol = "nowhereEgress"` unified FIFO pools
/// for one configuration generation.
///
/// Constructing this registry during candidate preparation has **zero** side effects on
/// any live reused `PortalEgressPool`; updated pool parameters and standby I/O counter
/// re-homing are staged into a [`ReverseTransaction`] and executed strictly on commit.
#[derive(Clone, Default)]
pub struct PortalEgressRegistry {
    bindings: Arc<Vec<PortalPoolBinding>>,
}

impl PortalEgressRegistry {
    /// Builds the candidate generation's `PortalEgressRegistry`, borrowing unchanged
    /// `PortalEgressPool` instances from `previous` when `handoff_identity()` matches
    /// without mutating their live state.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if initializing a fresh `ReverseIoRuntime` worker pool fails.
    pub fn from_config(
        config: &CoreConfigPlan,
        previous: Option<&ActiveReversePools>,
    ) -> io::Result<Self> {
        if let Some(source) = previous {
            source.check_source()?;
        }
        let mut bindings = Vec::new();
        let mut executor =
            previous.and_then(ActiveReversePools::portal_executor_of::<PortalEgressPool>);

        for outbound in config.outbounds() {
            let OutboundProtocolPlan::NowhereEgress(plan) = outbound.protocol() else {
                continue;
            };
            let Some(inbound) = config.inbounds().get(plan.inbound_index()) else {
                continue;
            };
            let digest = *plan.handoff_identity();
            let pool_cfg = PortalPoolConfig::from_plan(plan);

            let (pool, is_fresh) = if let Some(existing) =
                previous.and_then(|p| p.get::<PortalEgressPool>(&digest))
            {
                if executor.is_none() {
                    executor = Some(Arc::clone(existing.io_runtime()));
                }
                (existing.successor(), false)
            } else {
                let io_rt = if let Some(rt) = &executor {
                    rt.sibling()?
                } else {
                    let rt = ReverseIoRuntime::new("weneed-nowhere-portal")?;
                    executor = Some(Arc::clone(&rt));
                    rt
                };
                (PortalEgressPool::new(digest, pool_cfg, io_rt), true)
            };

            bindings.push(PortalPoolBinding {
                inbound_tag: inbound.tag().into(),
                outbound_tag: outbound.tag().into(),
                pool,
                staged_config: pool_cfg,
                is_fresh,
            });
        }

        Ok(Self {
            bindings: Arc::new(bindings),
        })
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// Links each prepared [`PortalEgressOutbound`] in `endpoints` to its generation's
    /// [`PortalEgressPool`].
    pub fn bind_endpoints(&self, endpoints: &[&PortalEgressOutbound]) {
        for endpoint in endpoints {
            if let Some(binding) = self
                .bindings
                .iter()
                .find(|b| b.outbound_tag.as_ref() == endpoint.tag())
            {
                endpoint.bind_pool(binding.pool.clone());
            }
        }
    }

    /// Looks up the active `PortalEgressPool` bound to `inbound_tag` in this generation.
    #[must_use]
    pub fn pool_for_inbound_tag(&self, inbound_tag: &str) -> Option<PortalEgressPool> {
        self.bindings
            .iter()
            .find(|b| b.inbound_tag.as_ref() == inbound_tag)
            .map(|b| b.pool.clone())
    }

    /// Selects the Portal `ReverseIoRuntime` reactor handle before accepting TCP
    /// sockets on a bound `nowhere` Portal inbound so registered TLS standbys survive
    /// across generation reloads.
    #[must_use]
    pub fn accept_driver(&self, handler: &InboundHandlerPlan) -> Option<tokio::runtime::Handle> {
        if !matches!(handler.protocol(), InboundProtocolPlan::Nowhere(_)) {
            return None;
        }
        self.bindings
            .iter()
            .find(|b| b.inbound_tag.as_ref() == handler.tag())?
            .pool
            .io_runtime()
            .handle()
    }

    fn stage_into(&self, io_counters: &Arc<RawCounters>, tx: &mut ReverseTransaction) {
        for binding in self.bindings.iter() {
            if binding.is_fresh {
                tx.stage_fresh_pool(binding.pool.clone());
            } else {
                let pool = binding.pool.clone();
                let next_cfg = binding.staged_config;
                let counters = Arc::clone(io_counters);
                tx.stage_reused_pool(binding.pool.clone());
                tx.stage_commit_action(
                    false,
                    Box::new(move || {
                        pool.commit_generation_metadata(next_cfg, &counters);
                        None
                    }),
                );
            }
        }
    }
}

/// Stages all Portal-side [`PortalEgressPool`] instances and Egress-side
/// [`NowhereEgressSupervisor`] instances for a candidate generation into `tx`
/// without mutating any live generation state before commit.
///
/// # Errors
/// Returns an [`io::Error`] if preparing any Nowhere Egress carrier or worker pool fails.
pub fn stage_nowhere_egress(
    startup: &ReverseStartupContext<'_>,
    previous: Option<&ActiveReversePools>,
    tx: &mut ReverseTransaction,
) -> io::Result<()> {
    startup
        .services
        .nowhere_egress_registry
        .stage_into(&startup.services.io_counters, tx);

    let config = startup.services.table.config();
    for handler in config.inbounds() {
        let InboundProtocolPlan::NowhereEgress(eg_plan) = handler.protocol() else {
            continue;
        };
        let tag = handler.tag();
        let outbound = config
            .outbounds()
            .get(eg_plan.outbound_index())
            .ok_or_else(|| io::Error::other("nowhereEgress referenced outbound missing"))?;
        let OutboundProtocolPlan::Nowhere(nw_plan) = outbound.protocol() else {
            return Err(io::Error::other(
                "nowhereEgress referenced outbound is not protocol nowhere",
            ));
        };

        let shared_key = SharedKey::from_ascii_bytes(nw_plan.key_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Nowhere SharedKey"))?;
        let auth_keys = AuthKeys::derive(&shared_key);
        let morph_keys = MorphKeys::derive(&shared_key);

        let digest = *eg_plan.handoff_identity();
        let detour_idx = eg_plan
            .detour_inbound_index()
            .or_else(|| handler.detour().map(|d| d.inbound_index));
        let effective_services = match detour_idx {
            Some(index) => crate::inbound_detour::services_for_detour_target(
                startup.services,
                index,
                startup.policy,
            ),
            None => Arc::clone(startup.services),
        };
        let dispatch_ctx = Arc::new(EgressDispatchContext {
            inbound_tag: tag.into(),
            services: effective_services,
            identity: Arc::new(InboundIdentity::new(tag, InboundProtocol::NowhereEgress)),
            tcp_relay: nw_plan.tcp_relay(),
            udp_relay: nw_plan.udp_relay(),
            #[cfg(feature = "udp-relay")]
            udp_nat: eg_plan.udp_nat(),
            _policy_enforcer: Arc::clone(startup.enforcer),
        });

        let existing = previous
            .and_then(|p| p.get::<NowhereEgressSupervisor>(&digest))
            .map(|pool| pool.successor());
        let authority = existing
            .as_ref()
            .map_or_else(crate::NetworkAuthority::default, NowhereEgressSupervisor::pool_authority);

        let detour_outbound_idx = outbound
            .dial_options()
            .detour
            .as_deref()
            .and_then(|dtag| config.outbounds().iter().position(|o| o.tag() == dtag));
        let mut dial_platform = startup
            .platform
            .clone()
            .with_network_authority(authority.clone())
            .with_outbound_tag(outbound.tag())
            .with_detour_index(detour_outbound_idx);
        if dial_platform.platform_detour_hub().is_none()
            && let Some(hub) = startup.services.platform.platform_detour_hub()
        {
            dial_platform = dial_platform.with_platform_detour_hub(Some(Arc::clone(hub)));
        }

        let prep_ctx = RawEndpointPrepareContext {
            platform: dial_platform,
            download_platform: None,
            client: startup.client,
            counters: Arc::new(RawCounters::default()),
            resolution_backend: Some(startup.services.resolution_backend.clone()),
            selector: Arc::clone(&startup.services.selector),
            #[cfg(feature = "udp-relay")]
            ws_domain_mode: WsDomainResolutionMode::Scoped,
            #[cfg(not(feature = "udp-relay"))]
            ws_domain_mode: WsDomainResolutionMode::Startup,
            quic_general: config.quic(),
            quic_limits: config.quic_limits(),
            resource_budgets: Some(Arc::clone(&startup.services.resource_budgets)),
            runtime: None,
        };

        let carrier = prepare_egress_carrier(
            outbound,
            nw_plan,
            &prep_ctx,
            auth_keys,
            morph_keys,
            startup.services.max_streams_per_connection,
        )?;
        let next_gen = Arc::new(EgressGeneration {
            plan: eg_plan.clone(),
            carrier,
            dispatch_ctx,
            activity: existing.as_ref().map_or_default(NowhereEgressSupervisor::flow_activity),
        });

        if let Some(supervisor) = existing {
            let sup_for_commit = supervisor.clone();
            tx.stage_reused_pool(supervisor);
            tx.stage_commit_action(
                false,
                Box::new(move || {
                    let prev: Box<dyn std::any::Any + Send> =
                        Box::new(sup_for_commit.commit_generation(next_gen));
                    Some(prev)
                }),
            );
        } else {
            let io_runtime = ReverseIoRuntime::new("weneed-nowhere-egress")?;
            let supervisor = NowhereEgressSupervisor::new(digest, authority, next_gen, io_runtime);
            let sup_for_start = supervisor.clone();
            tx.stage_fresh_pool(supervisor);
            tx.stage_commit_action(
                true,
                Box::new(move || {
                    sup_for_start.start_supervisor();
                    None
                }),
            );
        }
    }

    Ok(())
}

fn prepare_egress_carrier(
    outbound: &weneed_config_adapter::OutboundHandlerPlan,
    nw_plan: &weneed_config_adapter::NativeNowhereOutboundPlan,
    prep_ctx: &RawEndpointPrepareContext<'_>,
    auth_keys: AuthKeys,
    morph_keys: MorphKeys,
    #[cfg(feature = "quic")] max_streams_per_connection: u32,
    #[cfg(not(feature = "quic"))] _max_streams_per_connection: u32,
) -> io::Result<EgressCarrierClient> {
    match nw_plan.carrier() {
        weneed_config_adapter::NowhereCarrier::Tls => {
            let tls_carrier = TlsVectorCarrier::prepare_for_egress(
                outbound,
                nw_plan,
                prep_ctx,
                auth_keys,
                morph_keys,
            )
            .map_err(|e| io::Error::other(format!("nowhereEgress TLS prepare failed: {e}")))?;
            Ok(EgressCarrierClient::Tls(Arc::new(tls_carrier)))
        }
        #[cfg(feature = "quic")]
        weneed_config_adapter::NowhereCarrier::Quic => {
            let quic_client = super::super::quic::QuicEgressClient::prepare(
                outbound,
                nw_plan,
                prep_ctx,
                auth_keys,
                morph_keys,
                max_streams_per_connection,
            )
            .map_err(|e| io::Error::other(format!("nowhereEgress QUIC prepare failed: {e}")))?;
            Ok(EgressCarrierClient::Quic(quic_client))
        }
        #[cfg(not(feature = "quic"))]
        weneed_config_adapter::NowhereCarrier::Quic => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "nowhereEgress QUIC carrier requires feature quic",
        )),
    }
}
