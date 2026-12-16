// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use weneed_config_adapter::{CoreConfigPlan, InboundProtocolPlan, OutboundProtocolPlan};

use crate::PlatformNetwork;
use crate::native_socks_transport::NativeTcpDispatcher;
use crate::socks_raw_async_session::RawUploadReady;
#[cfg(feature = "tun-tcp")]
use crate::tun_udp_outbound::TunUdpDispatcher;
use crate::vless_raw_native::{RawEndpoint, WsDomainResolutionMode};
use crate::vless_raw_state::RawCounters;

use super::super::ledger::{
    DrainTrigger, bridge_pool_digest, map_bridge_inbound_identity, portal_pool_digest,
};
use super::bridge::{BridgeDispatchTargets, BridgePool};
use super::portal::PortalPool;
use super::streams::ReverseIoRuntime;

pub struct BridgeManager {
    pub(super) pools: Vec<BridgePool>,
}

impl BridgeManager {
    /// Starts or hands off all configured `vlessReverse` bridge worker pools.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if a referenced reverse outbound is missing, endpoint preparation fails, or the reverse IO runtime cannot be started.
    #[allow(
        clippy::too_many_arguments,
        reason = "Public bridge manager constructor threads config, platform, dispatchers, policy, stats, and reload handoff handles"
    )]
    pub fn start_from_config(
        config: &CoreConfigPlan,
        platform: &PlatformNetwork,
        client: Option<&crate::CoreVlessClientConfig>,
        resolution_backend: Option<&crate::server_resolution::ServerResolutionBackend>,
        selector: &Arc<dyn weneed_routing_core::AddressSelector>,
        dispatcher: &Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
        registry: &Arc<crate::vless_raw_state::RawRegistry>,
        #[cfg(feature = "tun-tcp")] udp_dispatcher: Option<&Arc<dyn TunUdpDispatcher>>,
        stats: &Arc<crate::stats_runtime::StatsCollector>,
        policy_enforcer: &Arc<crate::PolicyEnforcer>,
        outbound_tags: &Arc<[Box<str>]>,
        establishment_timeout: Duration,
        handoff: Option<&ActiveReversePools>,
        detour_ctx: Option<(&Arc<crate::sni_router::SniRouterServices>, crate::SocksSessionPolicy)>,
    ) -> io::Result<(Self, Vec<BridgePool>)> {
        let mut pools = Vec::new();
        let mut created = Vec::new();
        for handler in config.inbounds() {
            if let InboundProtocolPlan::VlessReverse(rev) = handler.protocol() {
                let out_handler = config
                    .outbounds()
                    .get(rev.outbound_index())
                    .ok_or_else(|| io::Error::other("vlessReverse outbound missing"))?;
                let digest = bridge_pool_digest(handler.tag(), config, rev);
                let detour_target = rev
                    .detour_inbound_index()
                    .or_else(|| handler.detour().map(|d| d.inbound_index));
                let targets = if let (Some(target_idx), Some((root_svcs, pol))) =
                    (detour_target, detour_ctx)
                {
                    let det = crate::inbound_detour::services_for_detour_target(
                        root_svcs, target_idx, pol,
                    );
                    BridgeDispatchTargets {
                        dispatcher: Arc::clone(&det.tcp_dispatcher),
                        registry: Arc::clone(registry),
                        #[cfg(feature = "tun-tcp")]
                        udp_dispatcher: det.udp_dispatcher.clone(),
                        inbound: Arc::new(weneed_routing_core::InboundIdentity::new(
                            handler.tag(),
                            weneed_routing_core::InboundProtocol::VlessReverse,
                        )),
                        stats: Arc::clone(stats),
                        policy_enforcer: Arc::clone(policy_enforcer),
                        outbound_tags: Arc::clone(outbound_tags),
                        establishment_timeout,
                    }
                } else {
                    BridgeDispatchTargets {
                        dispatcher: Arc::clone(dispatcher),
                        registry: Arc::clone(registry),
                        #[cfg(feature = "tun-tcp")]
                        udp_dispatcher: udp_dispatcher.cloned(),
                        inbound: Arc::new(map_bridge_inbound_identity(config, handler.tag(), rev)),
                        stats: Arc::clone(stats),
                        policy_enforcer: Arc::clone(policy_enforcer),
                        outbound_tags: Arc::clone(outbound_tags),
                        establishment_timeout,
                    }
                };
                #[cfg(feature = "tun-tcp")]
                let ws_resolution = WsDomainResolutionMode::Scoped;
                #[cfg(not(feature = "tun-tcp"))]
                let ws_resolution = WsDomainResolutionMode::Startup;
                let prepare_endpoint = |pool_authority: crate::NetworkAuthority| {
                    let pool_platform = platform.clone().with_network_authority(pool_authority);
                    RawEndpoint::prepare(
                        out_handler,
                        crate::vless_raw_native::RawEndpointPrepareContext {
                            platform: pool_platform,
                            download_platform: None,
                            client,
                            counters: Arc::new(RawCounters::default()),
                            resolution_backend: resolution_backend.cloned(),
                            selector: Arc::clone(selector),
                            ws_domain_mode: ws_resolution,
                            quic_general: config.quic(),
                            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
                            runtime: None,
                        },
                    )
                    .map_err(|_| io::Error::other("vlessReverse outbound prepare failed"))
                };
                let reused = handoff.and_then(|h| h.take_bridge(&digest));
                if let Some(pool) = reused {
                    let ep = prepare_endpoint(pool.0.pool_authority.clone())?;
                    pool.update_generation(Arc::new(ep), targets);
                    pools.push(pool);
                } else {
                    let pool_authority = crate::NetworkAuthority::default();
                    let ep = prepare_endpoint(pool_authority.clone())?;
                    let io_rt = ReverseIoRuntime::new("weneed-reverse-bridge")?;
                    let pool = BridgePool::new(
                        handler.tag(),
                        digest,
                        rev.clone(),
                        io_rt,
                        Arc::new(ep),
                        targets,
                        pool_authority,
                    );
                    pool.start_supervisor();
                    created.push(pool.clone());
                    pools.push(pool);
                }
            }
        }
        Ok((Self { pools }, created))
    }

    #[must_use]
    pub fn all_pools(&self) -> &[BridgePool] {
        &self.pools
    }
}

// -----------------------------------------------------------------------
// Reload Handoff (`CoreReloadHost::reload_with`)
// -----------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct ActiveReversePools {
    pub(super) inner: Arc<Mutex<ActiveReversePoolsInner>>,
}

impl ActiveReversePools {
    #[must_use]
    pub fn collect_config_digests(config: &CoreConfigPlan) -> Vec<[u8; 32]> {
        let mut digests = Vec::new();
        for outbound in config.outbounds() {
            if let OutboundProtocolPlan::VlessReverse(rev) = outbound.protocol() {
                digests.push(portal_pool_digest(outbound.tag(), rev));
            }
        }
        for inbound in config.inbounds() {
            if let InboundProtocolPlan::VlessReverse(rev) = inbound.protocol() {
                digests.push(bridge_pool_digest(inbound.tag(), config, rev));
            }
        }
        digests
    }
}

#[derive(Default)]
pub(super) struct ActiveReversePoolsInner {
    pub(super) portals: HashMap<[u8; 32], PortalPool>,
    pub(super) bridges: HashMap<[u8; 32], BridgePool>,
    pub(super) claimed_portals: HashSet<[u8; 32]>,
    pub(super) claimed_bridges: HashSet<[u8; 32]>,
    pub(super) reserved_digests: HashSet<[u8; 32]>,
    pub(super) reload_drain_secs: Option<u64>,
    pub(super) unclaimed_drained: bool,
}

impl ActiveReversePools {
    pub fn insert_portals(&self, portals: &[PortalPool]) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for p in portals {
            g.portals.insert(p.0.digest, p.clone());
        }
    }

    pub fn insert_bridges(&self, bridges: &[BridgePool]) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for b in bridges {
            g.bridges.insert(b.0.digest, b.clone());
        }
    }

    pub(super) fn take_portal(&self, digest: &[u8; 32]) -> Option<PortalPool> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let found = g.portals.get(digest).cloned()?;
        g.claimed_portals.insert(*digest);
        Some(found)
    }

    pub(super) fn take_bridge(&self, digest: &[u8; 32]) -> Option<BridgePool> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let found = g.bridges.get(digest).cloned()?;
        g.claimed_bridges.insert(*digest);
        Some(found)
    }

    pub fn drain_unclaimed(
        &self,
        owned_portals: &[PortalPool],
        owned_bridges: &[BridgePool],
        default_shutdown_secs: u64,
    ) {
        let (claimed_p, claimed_b, reserved, reload_secs) = {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.unclaimed_drained = true;
            (
                g.claimed_portals.clone(),
                g.claimed_bridges.clone(),
                g.reserved_digests.clone(),
                g.reload_drain_secs,
            )
        };
        let trigger = match reload_secs {
            Some(r) => DrainTrigger::Reload {
                reload_drain_secs: r,
            },
            None => DrainTrigger::Shutdown {
                shutdown_drain_secs: default_shutdown_secs,
            },
        };
        for p in owned_portals {
            if !claimed_p.contains(&p.0.digest) && !reserved.contains(&p.0.digest) {
                p.drain_and_shutdown(trigger);
            }
        }
        for b in owned_bridges {
            if !claimed_b.contains(&b.0.digest) && !reserved.contains(&b.0.digest) {
                b.drain_and_shutdown(trigger);
            }
        }
    }
}

#[derive(Clone)]
pub struct ReverseReloadHandoffHandle {
    pub pools: ActiveReversePools,
}

thread_local! {
    static REVERSE_HANDOFF_STACK: RefCell<Vec<ActiveReversePools>> = const { RefCell::new(Vec::new()) };
}

pub struct ReverseReloadHandoffGuard {
    pub(super) pushed: bool,
    pub(super) prev: Option<ActiveReversePools>,
    pub(super) adopted: bool,
}

impl ReverseReloadHandoffGuard {
    pub fn configure_candidate(
        &self,
        reload_drain_secs: u64,
        candidate_digests: &[[u8; 32]],
    ) {
        if let Some(prev) = &self.prev {
            let mut g = prev
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.reload_drain_secs = Some(reload_drain_secs);
            g.reserved_digests = candidate_digests.iter().copied().collect();
        }
    }

    pub fn mark_adopted(&mut self) {
        self.adopted = true;
    }
}

impl Drop for ReverseReloadHandoffGuard {
    fn drop(&mut self) {
        if !self.pushed {
            return;
        }
        let _ = REVERSE_HANDOFF_STACK.try_with(|s| {
            s.borrow_mut().pop();
        });
        if let Some(prev) = &self.prev {
            let (portals_to_drain, bridges_to_drain, reload_secs) = {
                let mut g = prev
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let r = g.reload_drain_secs;
                let mut pd = Vec::new();
                let mut bd = Vec::new();
                if self.adopted {
                    g.reserved_digests.clear();
                } else {
                    if g.unclaimed_drained {
                        for d in &g.reserved_digests {
                            if let Some(p) = g.portals.get(d) {
                                pd.push(p.clone());
                            }
                            if let Some(b) = g.bridges.get(d) {
                                bd.push(b.clone());
                            }
                        }
                    }
                    g.reload_drain_secs = None;
                    g.claimed_portals.clear();
                    g.claimed_bridges.clear();
                    g.reserved_digests.clear();
                }
                (pd, bd, r)
            };
            let trig = DrainTrigger::Reload {
                reload_drain_secs: reload_secs.unwrap_or(15),
            };
            for p in portals_to_drain {
                p.drain_and_shutdown(trig);
            }
            for b in bridges_to_drain {
                b.drain_and_shutdown(trig);
            }
        }
    }
}

pub fn enter_reverse_reload_handoff(
    handle: Option<&ReverseReloadHandoffHandle>,
) -> ReverseReloadHandoffGuard {
    if let Some(h) = handle {
        {
            let mut g = h
                .pools
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.reload_drain_secs = None;
            g.claimed_portals.clear();
            g.claimed_bridges.clear();
            g.reserved_digests.clear();
        }
        let pools = h.pools.clone();
        REVERSE_HANDOFF_STACK.with(|s| {
            s.borrow_mut().push(pools);
        });
        ReverseReloadHandoffGuard {
            pushed: true,
            prev: Some(h.pools.clone()),
            adopted: false,
        }
    } else {
        ReverseReloadHandoffGuard {
            pushed: false,
            prev: None,
            adopted: false,
        }
    }
}

#[must_use]
pub fn current_reverse_handoff() -> Option<ActiveReversePools> {
    REVERSE_HANDOFF_STACK
        .try_with(|s| s.borrow().last().cloned())
        .ok()
        .flatten()
}
