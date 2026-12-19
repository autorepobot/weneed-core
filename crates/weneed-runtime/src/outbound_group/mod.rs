// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Runtime execution engine for native `outbound[].group` policy routers
//! (`selector`, `urlTest`, `fallback`, `loadBalance`), `StateStore` selection
//! persistence, `interruptExisting` cancellation propagation, and `HealthCheckManager`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use weneed_config_adapter::{
    CoreConfigPlan, NativeOutboundGroupKind, NativeOutboundGroupPlan, NativeOutboundGroupVariant,
    RelayCapabilities,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, IngressContext, Network, RouteNetwork};

use crate::config_driven_dns::state_store::StateStore;
use crate::tcp_dispatcher::TcpDispatchError;

const STICKY_CACHE_CAPACITY: usize = 4096;
const UNHEALTHY_WAKE_COOLDOWN_MS: u64 = 2000;
const MAX_UNIFIED_DELAY_DRAIN_BYTES: usize = 64 * 1024;

pub use weneed_protocols::policy_types::GroupCancellation;

pub use weneed_api::api_hooks::{
    OutboundGroupMemberSnapshot, OutboundGroupSelectError, OutboundGroupSnapshot,
};

#[derive(Clone, Debug)]
struct OutboundMeta {
    is_group: bool,
    caps: RelayCapabilities,
}

#[derive(Clone, Copy, Debug)]
struct NetworkHealth {
    healthy: bool,
    consecutive_failures: u32,
}

impl Default for NetworkHealth {
    fn default() -> Self {
        Self {
            healthy: true,
            consecutive_failures: 0,
        }
    }
}

impl NetworkHealth {
    const fn reset_healthy(&mut self) {
        self.consecutive_failures = 0;
        self.healthy = true;
    }

    const fn record_failure(&mut self, max_failed_times: u32) -> bool {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= max_failed_times {
            self.healthy = false;
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct MemberHealth {
    tcp: NetworkHealth,
    udp: NetworkHealth,
    icmp: NetworkHealth,
    probed_once: bool,
    last_rtt_ms: Option<u64>,
}

#[derive(Clone, Debug)]
struct StickyEntry {
    member_pos: usize,
    started_at: Instant,
    is_idle: bool,
    ttl: Duration,
}

#[derive(Debug)]
struct StickyCache {
    map: HashMap<String, StickyEntry>,
    order: VecDeque<String>,
}

impl StickyCache {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get_valid(
        &mut self,
        key: &str,
        now: Instant,
        is_eligible: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        let entry = self.map.get_mut(key)?;
        if now.saturating_duration_since(entry.started_at) >= entry.ttl || !is_eligible(entry.member_pos) {
            self.map.remove(key);
            // Expiry and ineligibility also retire the key from FIFO eviction.
            self.order.retain(|ordered| ordered.as_str() != key);
            return None;
        }
        if entry.is_idle {
            entry.started_at = now;
        }
        Some(entry.member_pos)
    }

    fn insert(&mut self, key: String, entry: StickyEntry) {
        if self.map.len() >= STICKY_CACHE_CAPACITY && !self.map.contains_key(&key) {
            while let Some(front) = self.order.pop_front() {
                if self.map.remove(&front).is_some() {
                    break;
                }
            }
        }
        if !self.map.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        self.map.insert(key, entry);
    }
}

#[cfg(test)]
mod sticky_cache_tests {
    use super::*;

    #[test]
    fn expired_sticky_entries_do_not_leave_stale_fifo_keys() {
        let now = Instant::now();
        let ttl = Duration::from_secs(60);
        let mut cache = StickyCache::new();
        let entry = |member_pos, ttl| StickyEntry {
            member_pos,
            started_at: now,
            is_idle: false,
            ttl,
        };
        cache.insert("live".to_owned(), entry(0, Duration::MAX));
        for index in 0..512 {
            let key = format!("expired-{index}");
            cache.insert(key.clone(), entry(1, ttl));
            assert_eq!(cache.get_valid(&key, now + ttl, |_| true), None);
        }
        assert_eq!(cache.map.len(), 1);
        assert_eq!(cache.order.len(), 1, "expired sticky lookups left stale FIFO keys");
        assert_eq!(cache.order.front().map(String::as_str), Some("live"));
        assert_eq!(cache.get_valid("live", now + ttl, |_| true), Some(0));
    }

    #[test]
    fn idle_sticky_entries_refresh_without_adding_unbounded_durations() {
        let now = Instant::now();
        let mut cache = StickyCache::new();
        for ttl in [Duration::from_secs(60), Duration::MAX] {
            cache.insert("idle".to_owned(), StickyEntry {
                member_pos: 2,
                started_at: now,
                is_idle: true,
                ttl,
            });
            for seconds in [40, 80] {
                let tick = now + Duration::from_secs(seconds);
                assert_eq!(cache.get_valid("idle", tick, |_| true), Some(2));
            }
            let end = now + Duration::from_secs(140);
            let expected = (ttl == Duration::MAX).then_some(2);
            assert_eq!(cache.get_valid("idle", end, |_| true), expected);
        }
    }
}

struct GroupRuntimeState {
    active_pos: usize,
    using_fallback: bool,
    gen_cancel: CancellationToken,
    udp_gen_cancel: CancellationToken,
    health: Vec<MemberHealth>,
    swrr_current: Vec<i64>,
    sticky: StickyCache,
    last_traffic_at: Instant,
    idle_paused: bool,
    idle_wake_due: bool,
}

struct GroupSlot {
    tag: Box<str>,
    plan: NativeOutboundGroupPlan,
    member_caps: Box<[RelayCapabilities]>,
    state: Mutex<GroupRuntimeState>,
}

impl GroupSlot {
    fn is_member_eligible_l4(
        &self,
        pos: usize,
        network: RouteNetwork,
        health: &[MemberHealth],
    ) -> bool {
        let Some(&cap) = self.member_caps.get(pos) else {
            return false;
        };
        let Some(member_health) = health.get(pos) else {
            return false;
        };
        match network {
            RouteNetwork::Tcp => cap.tcp && member_health.tcp.healthy,
            RouteNetwork::Udp => {
                cap.udp && (!cap.tcp || member_health.tcp.healthy) && member_health.udp.healthy
            }
            RouteNetwork::Icmp => {
                cap.icmp && (!cap.tcp || member_health.tcp.healthy) && member_health.icmp.healthy
            }
        }
    }

    fn member_supports_l4(&self, pos: usize, network: RouteNetwork) -> bool {
        let Some(&cap) = self.member_caps.get(pos) else {
            return false;
        };
        match network {
            RouteNetwork::Tcp => cap.tcp,
            RouteNetwork::Udp => cap.udp,
            RouteNetwork::Icmp => cap.icmp,
        }
    }

    fn rotate_generation_if_interrupt(&self, state: &mut GroupRuntimeState) {
        if self.plan.interrupt_existing() {
            let old = std::mem::replace(&mut state.gen_cancel, CancellationToken::new());
            old.cancel();
            let old_udp = std::mem::replace(&mut state.udp_gen_cancel, CancellationToken::new());
            old_udp.cancel();
        }
    }

    fn rotate_udp_generation_if_interrupt(&self, state: &mut GroupRuntimeState) {
        if self.plan.interrupt_existing() {
            let old_udp = std::mem::replace(&mut state.udp_gen_cancel, CancellationToken::new());
            old_udp.cancel();
        }
    }

    fn selected_tag(&self, state: &GroupRuntimeState) -> String {
        if state.using_fallback
            && let Some(fb) = self.plan.fallback_outbound()
        {
            return fb.to_owned();
        }
        self.plan
            .members()
            .get(state.active_pos)
            .cloned()
            .unwrap_or_default()
    }

    fn compute_effective_udp_target(&self, state: &GroupRuntimeState) -> usize {
        match self.plan.kind() {
            NativeOutboundGroupKind::Selector => self
                .plan
                .member_indices()
                .get(state.active_pos)
                .copied()
                .unwrap_or(usize::MAX),
            NativeOutboundGroupKind::UrlTest => {
                let mut best: Option<(usize, u64)> = None;
                for (pos, h) in state.health.iter().enumerate() {
                    if !self.is_member_eligible_l4(pos, RouteNetwork::Udp, &state.health) {
                        continue;
                    }
                    if let Some(rtt) = h.last_rtt_ms
                        && best.is_none_or(|(_, br)| rtt < br)
                    {
                        best = Some((pos, rtt));
                    }
                }
                if let Some((best_pos, _)) = best {
                    self.plan
                        .member_indices()
                        .get(best_pos)
                        .copied()
                        .unwrap_or(usize::MAX)
                } else if let Some(first_healthy) = (0..self.plan.members().len())
                    .find(|&pos| self.is_member_eligible_l4(pos, RouteNetwork::Udp, &state.health))
                {
                    self.plan
                        .member_indices()
                        .get(first_healthy)
                        .copied()
                        .unwrap_or(usize::MAX)
                } else {
                    selection_and_psl::fallback_target_index(self, RouteNetwork::Udp)
                }
            }
            NativeOutboundGroupKind::Fallback => {
                if let Some(pos) = (0..self.plan.members().len())
                    .find(|&pos| self.is_member_eligible_l4(pos, RouteNetwork::Udp, &state.health))
                {
                    self.plan
                        .member_indices()
                        .get(pos)
                        .copied()
                        .unwrap_or(usize::MAX)
                } else {
                    selection_and_psl::fallback_target_index(self, RouteNetwork::Udp)
                }
            }
            NativeOutboundGroupKind::LoadBalance => usize::MAX,
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "recomputes active member across urlTest/fallback/selector including fallbackOutbound transition tracking"
    )]
    fn recompute_active_member(&self, state: &mut GroupRuntimeState) -> bool {
        let active_net = if self.plan.supports_tcp() {
            RouteNetwork::Tcp
        } else if self.plan.supports_udp() {
            RouteNetwork::Udp
        } else {
            RouteNetwork::Icmp
        };
        match self.plan.kind() {
            NativeOutboundGroupKind::Selector | NativeOutboundGroupKind::LoadBalance => false,
            NativeOutboundGroupKind::UrlTest => {
                let NativeOutboundGroupVariant::UrlTest { tolerance_ms, .. } = self.plan.variant()
                else {
                    return false;
                };
                // Pick fastest healthy member with RTT, or first healthy unprobed member,
                // or delegate to fallbackOutbound when all members are unhealthy.
                let mut best: Option<(usize, u64)> = None;
                for (pos, health) in state.health.iter().enumerate() {
                    if !self.is_member_eligible_l4(pos, active_net, &state.health) {
                        continue;
                    }
                    if let Some(rtt) = health.last_rtt_ms
                        && best.is_none_or(|(_, best_rtt)| rtt < best_rtt)
                    {
                        best = Some((pos, rtt));
                    }
                }
                if let Some((best_pos, best_rtt)) = best {
                    let cur = state.active_pos;
                    let keep_cur = !state.using_fallback
                        && self.is_member_eligible_l4(cur, active_net, &state.health)
                        && state
                            .health
                            .get(cur)
                            .and_then(|h| h.last_rtt_ms)
                            .is_some_and(|cur_rtt| {
                                best_rtt.saturating_add(*tolerance_ms) >= cur_rtt
                            });
                    let target_pos = if keep_cur { cur } else { best_pos };
                    let changed = state.using_fallback || state.active_pos != target_pos;
                    if changed {
                        state.using_fallback = false;
                        state.active_pos = target_pos;
                        self.rotate_generation_if_interrupt(state);
                    }
                    changed
                } else if let Some(first_healthy) = (0..self.plan.members().len())
                    .find(|&pos| self.is_member_eligible_l4(pos, active_net, &state.health))
                {
                    let keep_cur = !state.using_fallback
                        && self.is_member_eligible_l4(state.active_pos, active_net, &state.health);
                    let target_pos = if keep_cur {
                        state.active_pos
                    } else {
                        first_healthy
                    };
                    let changed = state.using_fallback || state.active_pos != target_pos;
                    if changed {
                        state.using_fallback = false;
                        state.active_pos = target_pos;
                        self.rotate_generation_if_interrupt(state);
                    }
                    changed
                } else if self.plan.fallback_outbound_index().is_some() {
                    let changed = !state.using_fallback;
                    if changed {
                        state.using_fallback = true;
                        self.rotate_generation_if_interrupt(state);
                    }
                    changed
                } else {
                    let fallback_pos = (0..self.plan.members().len())
                        .find(|&pos| self.member_supports_l4(pos, active_net))
                        .unwrap_or(0);
                    let changed = state.using_fallback || state.active_pos != fallback_pos;
                    if changed {
                        state.using_fallback = false;
                        state.active_pos = fallback_pos;
                        self.rotate_generation_if_interrupt(state);
                    }
                    changed
                }
            }
            NativeOutboundGroupKind::Fallback => {
                if let Some(first_healthy) = (0..self.plan.members().len())
                    .find(|&pos| self.is_member_eligible_l4(pos, active_net, &state.health))
                {
                    let changed = state.using_fallback || state.active_pos != first_healthy;
                    if changed {
                        state.using_fallback = false;
                        state.active_pos = first_healthy;
                        self.rotate_generation_if_interrupt(state);
                    }
                    changed
                } else if self.plan.fallback_outbound_index().is_some() {
                    let changed = !state.using_fallback;
                    if changed {
                        state.using_fallback = true;
                        self.rotate_generation_if_interrupt(state);
                    }
                    changed
                } else {
                    let fallback_pos = (0..self.plan.members().len())
                        .find(|&pos| self.member_supports_l4(pos, active_net))
                        .unwrap_or(0);
                    let changed = state.using_fallback || state.active_pos != fallback_pos;
                    if changed {
                        state.using_fallback = false;
                        state.active_pos = fallback_pos;
                        self.rotate_generation_if_interrupt(state);
                    }
                    changed
                }
            }
        }
    }
}

#[derive(Default)]
struct SelectorState {
    store: Option<Arc<StateStore>>,
    committed: BTreeMap<String, String>,
}

/// Runtime state and routing coordinator for all `outbound[].group` entries in a `CoreConfigPlan`.
pub struct OutboundGroupRegistry {
    outbounds: Box<[OutboundMeta]>,
    slots: Box<[Option<Arc<GroupSlot>>]>,
    tag_to_slot: HashMap<Box<str>, Arc<GroupSlot>>,
    store_selected: bool,
    selections: Mutex<SelectorState>,
    wake_tx: watch::Sender<u64>,
    force_all_wake: AtomicBool,
    last_unhealthy_wake_ms: AtomicU64,
    selection_epoch: AtomicU64,
    started_at: Instant,
    event_bus: Mutex<Option<Arc<crate::EventBus>>>,
}

pub(crate) fn detour_selector(
    registry: Option<&Arc<OutboundGroupRegistry>>,
) -> Option<Arc<dyn weneed_routing_core::DetourSelector>> {
    registry.map(|groups| Arc::clone(groups) as Arc<dyn weneed_routing_core::DetourSelector>)
}

impl weneed_routing_core::DetourSelector for OutboundGroupRegistry {
    fn select_leaf(&self, group: usize, destination: &Destination) -> Option<usize> {
        self.resolve_outbound(group, destination, &IngressContext::default())
            .ok()
            .map(|(leaf, _)| leaf)
    }

    fn selection_epoch(&self) -> u64 {
        Self::selection_epoch(self)
    }
}

impl OutboundGroupRegistry {
    pub(crate) fn set_event_bus(&self, bus: Arc<crate::EventBus>) {
        *self
            .event_bus
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(bus);
    }

    pub(crate) fn for_plan(config: &CoreConfigPlan) -> Option<Arc<Self>> {
        config.outbounds().iter().any(|node| node.group().is_some())
            .then(|| Arc::new(Self::from_config(config)))
    }

    #[must_use]
    pub fn from_config(config: &CoreConfigPlan) -> Self {
        let store_selected = config
            .state()
            .is_some_and(weneed_config_adapter::NativeStatePlan::store_selected);
        let plan_outbounds = config.outbounds();
        let outbounds: Box<[OutboundMeta]> = plan_outbounds
            .iter()
            .map(|outbound| OutboundMeta {
                is_group: outbound.group().is_some(),
                caps: outbound.protocol().relay_capabilities(),
            })
            .collect();

        let now = Instant::now();
        let mut slots = Vec::with_capacity(plan_outbounds.len());
        let mut tag_to_slot = HashMap::new();
        for outbound in plan_outbounds {
            if let Some(group) = outbound.group() {
                let member_caps: Box<[RelayCapabilities]> = group
                    .member_indices()
                    .iter()
                    .map(|&idx| outbounds.get(idx).map_or_default(|meta| meta.caps))
                    .collect();
                let initial_pos = match group.variant() {
                    NativeOutboundGroupVariant::Selector { default_member, .. } => group
                        .members()
                        .iter()
                        .position(|m| m == default_member)
                        .unwrap_or(0),
                    _ => 0,
                };
                let len = group.members().len();
                let slot = Arc::new(GroupSlot {
                    tag: outbound.tag().into(),
                    plan: group.clone(),
                    member_caps,
                    state: Mutex::new(GroupRuntimeState {
                        active_pos: initial_pos,
                        using_fallback: false,
                        gen_cancel: CancellationToken::new(),
                        udp_gen_cancel: CancellationToken::new(),
                        health: vec![MemberHealth::default(); len],
                        swrr_current: vec![0; len],
                        sticky: StickyCache::new(),
                        last_traffic_at: now,
                        idle_paused: false,
                        idle_wake_due: false,
                    }),
                });
                tag_to_slot.insert(Box::from(outbound.tag()), Arc::clone(&slot));
                slots.push(Some(slot));
            } else {
                slots.push(None);
            }
        }
        let (wake_tx, _) = watch::channel(0u64);
        Self {
            outbounds,
            slots: slots.into_boxed_slice(),
            tag_to_slot,
            store_selected,
            selections: Mutex::default(),
            wake_tx,
            force_all_wake: AtomicBool::new(false),
            last_unhealthy_wake_ms: AtomicU64::new(0),
            selection_epoch: AtomicU64::new(1),
            started_at: now,
            event_bus: Mutex::new(None),
        }
    }

    #[must_use]
    pub fn has_groups(&self) -> bool {
        !self.tag_to_slot.is_empty()
    }

    #[must_use]
    pub fn is_group(&self, index: usize) -> bool {
        self.outbounds.get(index).is_some_and(|meta| meta.is_group)
    }

    /// Monotonic generation bumped whenever a selector/group active member changes.
    #[must_use]
    pub fn selection_epoch(&self) -> u64 {
        self.selection_epoch.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn needs_health_check(&self) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|slot| slot.plan.health_check().is_some())
    }

    pub(crate) fn attach_state_store(&self, store: Arc<StateStore>) {
        let mut selections = self.selections.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.store_selected {
            let loaded = load_selected_groups(store.directory());
            let mut merged = BTreeMap::new();
            for slot in self.slots.iter().flatten() {
                if slot.plan.kind() != NativeOutboundGroupKind::Selector {
                    continue;
                }
                if let Some(member) = loaded.get(slot.tag.as_ref())
                    && let Some(pos) = slot.plan.members().iter().position(|m| m == member)
                {
                    let mut st = slot
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    st.active_pos = pos;
                    self.selection_epoch.fetch_add(1, Ordering::AcqRel);
                    merged.insert(slot.tag.to_string(), member.clone());
                }
            }
            selections.committed = merged;
        }
        selections.store = Some(store);
    }

    /// Manually switch a `selector` group's active member, enforcing `interruptExisting`
    /// and persisting to `StateStore` when `general.state.storeSelected` is enabled.
    ///
    /// # Errors
    /// Returns [`OutboundGroupSelectError`] if group/member does not exist, group is not a
    /// `selector`, or atomic state persistence fails.
    pub fn select_member(
        &self,
        group_tag: &str,
        member_tag: &str,
    ) -> Result<bool, OutboundGroupSelectError> {
        let Some(slot) = self.tag_to_slot.get(group_tag) else {
            return Err(OutboundGroupSelectError::GroupNotFound);
        };
        if slot.plan.kind() != NativeOutboundGroupKind::Selector {
            return Err(OutboundGroupSelectError::NotSelectable);
        }
        let Some(new_pos) = slot.plan.members().iter().position(|m| m == member_tag) else {
            return Err(OutboundGroupSelectError::MemberNotFound);
        };
        // Serialize the entire snapshot through event publication. Packet dispatch only
        // takes the slot lock, which must never cover filesystem I/O.
        let mut selections = self.selections.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let store = selections.store.clone();
        let _permit = store.as_deref().map(StateStore::begin_selection).transpose()
            .map_err(|_| OutboundGroupSelectError::GenerationInactive)?;
        if self.store_selected && let Some(store) = &store {
            let mut candidate = selections.committed.clone();
            candidate.insert(group_tag.to_owned(), member_tag.to_owned());
            save_selected_groups(store.directory(), &candidate)
                .map_err(|_| OutboundGroupSelectError::PersistenceFailed)?;
            selections.committed = candidate;
        }
        let changed = {
            let mut st = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let changed = st.active_pos != new_pos;
            if changed {
                st.active_pos = new_pos;
                self.selection_epoch.fetch_add(1, Ordering::AcqRel);
                slot.rotate_generation_if_interrupt(&mut st);
            }
            changed
        };
        let bus = self
            .event_bus
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(bus) = bus {
            bus.publish_group_select(group_tag, member_tag, changed);
        }
        Ok(changed)
    }

    /// Resolve a potentially nested `outbound[].group` index to a concrete leaf outbound index
    /// matching `target.network()`, returning any `interruptExisting` cancellation tokens.
    ///
    /// # Errors
    /// Returns [`TcpDispatchError::UnknownOutbound`] if `start_index` or a member index is out of
    /// bounds, [`TcpDispatchError::RouteRejected`] if the resolved outbound does not support
    /// `target.network()`, or [`TcpDispatchError::Internal`] if a group slot is missing or cycles.
    pub fn resolve_outbound(
        &self,
        start_index: usize,
        target: &Destination,
        ingress: &IngressContext<'_>,
    ) -> Result<(usize, Option<GroupCancellation>), TcpDispatchError> {
        let mut current = start_index;
        let mut cancels = Vec::new();
        let network = ingress.route_network.unwrap_or_else(|| match target.network() {
            Network::Tcp => RouteNetwork::Tcp,
            Network::Udp => RouteNetwork::Udp,
        });

        for _ in 0..=self.outbounds.len() {
            let Some(meta) = self.outbounds.get(current) else {
                return Err(TcpDispatchError::UnknownOutbound);
            };
            let l4_ok = match network {
                RouteNetwork::Tcp => meta.caps.tcp,
                RouteNetwork::Udp => meta.caps.udp,
                RouteNetwork::Icmp => meta.caps.icmp,
            };
            if !meta.is_group {
                if !l4_ok {
                    return Err(TcpDispatchError::RouteRejected);
                }
                return Ok((current, GroupCancellation::from_tokens(cancels)));
            }
            if !l4_ok {
                return Err(TcpDispatchError::RouteRejected);
            }
            let Some(slot) = self.slots.get(current).and_then(|s| s.as_ref()) else {
                return Err(TcpDispatchError::Internal);
            };
            let (next_idx, token_opt, all_unhealthy, resumed_from_idle) =
                select_step(slot, network, target, ingress);
            if let Some(tok) = token_opt {
                cancels.push(tok);
            }
            if resumed_from_idle {
                self.wake_idle_resumed_health_checks();
            } else if all_unhealthy {
                self.maybe_wake_health_checks();
            }
            current = next_idx;
        }
        Err(TcpDispatchError::Internal)
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) fn group_supports_unaddressed_udp_preopen(
        &self,
        start_index: usize,
        ingress: &IngressContext<'_>,
        leaf_supports: &impl Fn(usize) -> bool,
    ) -> bool {
        let len = self.outbounds.len();
        let mut memo = vec![None; len];
        let mut in_stack = vec![false; len];
        self.node_supports_unaddressed_udp_preopen(
            start_index,
            ingress,
            leaf_supports,
            &mut memo,
            &mut in_stack,
        )
    }

    #[cfg(feature = "udp-relay")]
    fn node_supports_unaddressed_udp_preopen(
        &self,
        index: usize,
        ingress: &IngressContext<'_>,
        leaf_supports: &impl Fn(usize) -> bool,
        memo: &mut [Option<bool>],
        in_stack: &mut [bool],
    ) -> bool {
        if let Some(Some(cached)) = memo.get(index) {
            return *cached;
        }
        let Some(meta) = self.outbounds.get(index) else {
            return false;
        };
        if !meta.caps.udp {
            if let Some(slot_memo) = memo.get_mut(index) {
                *slot_memo = Some(false);
            }
            return false;
        }
        if !meta.is_group {
            let ok = leaf_supports(index);
            if let Some(slot_memo) = memo.get_mut(index) {
                *slot_memo = Some(ok);
            }
            return ok;
        }
        if in_stack.get(index).copied().unwrap_or(true) {
            return false;
        }
        if let Some(flag) = in_stack.get_mut(index) {
            *flag = true;
        }
        let ok = self
            .slots
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|slot| {
                !selection_and_psl::slot_requires_destination(slot, ingress)
                    && !slot.plan.member_indices().is_empty()
                    && slot.plan.member_indices().iter().all(|&member_idx| {
                        self.node_supports_unaddressed_udp_preopen(
                            member_idx,
                            ingress,
                            leaf_supports,
                            memo,
                            in_stack,
                        )
                    })
                    && slot.plan.fallback_outbound_index().is_none_or(|fb_idx| {
                        self.node_supports_unaddressed_udp_preopen(
                            fb_idx,
                            ingress,
                            leaf_supports,
                            memo,
                            in_stack,
                        )
                    })
            });
        if let Some(flag) = in_stack.get_mut(index) {
            *flag = false;
        }
        if let Some(slot_memo) = memo.get_mut(index) {
            *slot_memo = Some(ok);
        }
        ok
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) fn resolve_unaddressed_udp_outbound(
        &self,
        start_index: usize,
        ingress: &IngressContext<'_>,
    ) -> Result<Option<(usize, Option<GroupCancellation>)>, TcpDispatchError> {
        let mut current = start_index;
        let mut cancels = Vec::new();
        let placeholder = Destination::new(
            Network::Udp,
            weneed_routing_core::Host::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            0,
        );
        for _ in 0..=self.outbounds.len() {
            let Some(meta) = self.outbounds.get(current) else {
                return Err(TcpDispatchError::UnknownOutbound);
            };
            if !meta.caps.udp {
                return Err(TcpDispatchError::RouteRejected);
            }
            if !meta.is_group {
                return Ok(Some((current, GroupCancellation::from_tokens(cancels))));
            }
            let Some(slot) = self.slots.get(current).and_then(|s| s.as_ref()) else {
                return Err(TcpDispatchError::Internal);
            };
            if selection_and_psl::slot_requires_destination(slot, ingress) {
                return Ok(None);
            }
            let (next_idx, token_opt, all_unhealthy, resumed_from_idle) =
                select_step(slot, RouteNetwork::Udp, &placeholder, ingress);
            if let Some(tok) = token_opt {
                cancels.push(tok);
            }
            if resumed_from_idle {
                self.wake_idle_resumed_health_checks();
            } else if all_unhealthy {
                self.maybe_wake_health_checks();
            }
            current = next_idx;
        }
        Err(TcpDispatchError::Internal)
    }

    /// Trigger an immediate health-check pass (e.g., on OS network change or cooldown recovery).
    pub fn wake_health_checks(&self) {
        self.force_all_wake.store(true, Ordering::Release);
        let next = self.wake_tx.borrow().wrapping_add(1);
        let _ = self.wake_tx.send(next);
    }

    fn wake_idle_resumed_health_checks(&self) {
        let next = self.wake_tx.borrow().wrapping_add(1);
        let _ = self.wake_tx.send(next);
    }

    fn maybe_wake_health_checks(&self) {
        let now_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let prev = self.last_unhealthy_wake_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(prev) >= UNHEALTHY_WAKE_COOLDOWN_MS
            && self
                .last_unhealthy_wake_ms
                .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.wake_health_checks();
        }
    }

    /// Return redacted read-only snapshots of every configured outbound group.
    #[must_use]
    pub fn snapshots(&self) -> Vec<OutboundGroupSnapshot> {
        let mut out = Vec::with_capacity(self.tag_to_slot.len());
        for slot in self.slots.iter().flatten() {
            let st = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let selected = slot.selected_tag(&st);
            let members = slot
                .plan
                .members()
                .iter()
                .enumerate()
                .map(|(i, tag)| {
                    let h = st.health.get(i).copied().unwrap_or_default();
                    let cap = slot.member_caps.get(i).copied().unwrap_or_default();
                    let net_health = if cap.tcp {
                        h.tcp
                    } else if cap.udp {
                        h.udp
                    } else {
                        h.icmp
                    };
                    OutboundGroupMemberSnapshot {
                        tag: tag.clone(),
                        healthy: net_health.healthy,
                        last_rtt_ms: h.last_rtt_ms,
                        consecutive_failures: net_health.consecutive_failures,
                    }
                })
                .collect();
            out.push(OutboundGroupSnapshot {
                tag: slot.tag.to_string(),
                kind: slot.plan.kind(),
                selected,
                supports_tcp: slot.plan.supports_tcp(),
                supports_udp: slot.plan.supports_udp(),
                ui_icon: slot.plan.ui().and_then(|ui| ui.icon.clone()),
                ui_hidden: slot.plan.ui().is_some_and(|ui| ui.hidden),
                members,
            });
        }
        out
    }

    pub(crate) fn record_probe_result(
        &self,
        group_tag: &str,
        member_pos: usize,
        outcome: Result<u64, ()>,
    ) {
        let Some(slot) = self.tag_to_slot.get(group_tag) else {
            return;
        };
        let Some(hc) = slot.plan.health_check() else {
            return;
        };
        let (changed, udp_changed, prev_selected, next_selected) = {
            let mut st = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let prev_selected = slot.selected_tag(&st);
            let prev_udp_target = slot.compute_effective_udp_target(&st);
            if slot
                .member_caps
                .get(member_pos)
                .is_some_and(|cap| !cap.tcp)
            {
                return;
            }
            let Some(h) = st.health.get_mut(member_pos) else {
                return;
            };
            let passed = match outcome {
                Ok(rtt_ms) if hc.max_latency_ms == 0 || rtt_ms <= hc.max_latency_ms => Ok(rtt_ms),
                _ => Err(()),
            };
            h.probed_once = true;
            if let Ok(rtt_ms) = passed {
                let was_tcp_unhealthy = !h.tcp.healthy;
                h.tcp.reset_healthy();
                h.last_rtt_ms = Some(rtt_ms);
                // Whole-node recovery after TCP outage clears prior UDP/ICMP degradation,
                // while steady-state TCP probes keep independent UDP/ICMP failure state intact.
                if was_tcp_unhealthy {
                    h.udp.reset_healthy();
                    h.icmp.reset_healthy();
                }
            } else if h.tcp.record_failure(hc.max_failed_times) {
                h.last_rtt_ms = None;
            }
            let changed = slot.recompute_active_member(&mut st);
            let next_udp_target = slot.compute_effective_udp_target(&st);
            let udp_changed = !changed
                && slot.plan.supports_udp()
                && slot.plan.kind() != NativeOutboundGroupKind::LoadBalance
                && next_udp_target != prev_udp_target;
            if udp_changed {
                slot.rotate_udp_generation_if_interrupt(&mut st);
            }
            let next_selected = slot.selected_tag(&st);
            (changed, udp_changed, prev_selected, next_selected)
        };
        if changed || udp_changed || prev_selected != next_selected {
            self.selection_epoch.fetch_add(1, Ordering::AcqRel);
        }
        if (changed || prev_selected != next_selected)
            && let Some(bus) = self
                .event_bus
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        {
            bus.publish_group_failover(group_tag, &prev_selected, &next_selected);
        }
    }

    #[cfg(any(test, feature = "udp-relay"))]
    pub(crate) fn record_udp_result(&self, leaf_outbound_index: usize, ok: bool) {
        for slot in self.slots.iter().flatten() {
            let max_failed_times = slot
                .plan
                .health_check()
                .map_or(1, |hc| hc.max_failed_times.max(1));
            let mut st = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let prev_udp_target = slot.compute_effective_udp_target(&st);
            let mut touched = false;
            let mut udp_health_flipped = false;
            for (pos, &member_idx) in slot.plan.member_indices().iter().enumerate() {
                if member_idx != leaf_outbound_index
                    || !slot.member_caps.get(pos).is_some_and(|caps| caps.udp)
                {
                    continue;
                }
                let Some(h) = st.health.get_mut(pos) else {
                    continue;
                };
                touched = true;
                let prev_healthy = h.udp.healthy;
                if ok {
                    h.udp.reset_healthy();
                } else {
                    h.udp.record_failure(max_failed_times);
                }
                if h.udp.healthy != prev_healthy {
                    udp_health_flipped = true;
                }
            }
            if !touched {
                continue;
            }
            if !slot.plan.supports_tcp() {
                let changed = slot.recompute_active_member(&mut st);
                if changed {
                    self.selection_epoch.fetch_add(1, Ordering::AcqRel);
                } else if slot.plan.kind() == NativeOutboundGroupKind::LoadBalance
                    && udp_health_flipped
                {
                    slot.rotate_udp_generation_if_interrupt(&mut st);
                    self.selection_epoch.fetch_add(1, Ordering::AcqRel);
                }
            } else if slot.plan.kind() == NativeOutboundGroupKind::LoadBalance {
                if udp_health_flipped {
                    slot.rotate_udp_generation_if_interrupt(&mut st);
                    self.selection_epoch.fetch_add(1, Ordering::AcqRel);
                }
            } else {
                let next_udp_target = slot.compute_effective_udp_target(&st);
                if next_udp_target != prev_udp_target {
                    slot.rotate_udp_generation_if_interrupt(&mut st);
                    self.selection_epoch.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
    }

    #[cfg(any(test, feature = "udp-relay"))]
    pub(crate) fn record_icmp_result(&self, leaf_outbound_index: usize, ok: bool) {
        for slot in self.slots.iter().flatten() {
            let max_failed_times = slot
                .plan
                .health_check()
                .map_or(1, |hc| hc.max_failed_times.max(1));
            let mut st = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut touched = false;
            for (pos, &member_idx) in slot.plan.member_indices().iter().enumerate() {
                if member_idx != leaf_outbound_index
                    || !slot.member_caps.get(pos).is_some_and(|caps| caps.icmp)
                {
                    continue;
                }
                let Some(h) = st.health.get_mut(pos) else {
                    continue;
                };
                touched = true;
                if ok {
                    h.icmp.reset_healthy();
                } else {
                    h.icmp.record_failure(max_failed_times);
                }
            }
            if touched
                && !slot.plan.supports_tcp()
                && !slot.plan.supports_udp()
                && slot.recompute_active_member(&mut st)
            {
                self.selection_epoch.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
}

pub(super) mod psl_table;
mod selection_and_psl;
mod health_check;
mod probe_io;

pub(crate) use health_check::dial_suppresses_tun_auto_detect;
pub(crate) use health_check::{
    HealthCheckConfigInputs, HealthCheckManager, PreparedHealthCheck, build_escape_platform,
    build_internal_escape_platform,
};
use selection_and_psl::{load_selected_groups, save_selected_groups, select_step};

#[cfg(test)]
use {
    crate::platform_network::PlatformNetwork,
    health_check::{
        GroupSchedule, build_probe_tls_config, connect_leaf_probe_stream, parse_probe_url,
        probe_group, resolve_direct_probe_addrs,
    },
    probe_io::{ProbeStream, run_http_probe},
    selection_and_psl::etld_plus_one,
    std::{io, net::IpAddr, sync::OnceLock},
    tokio::net::TcpStream,
    weneed_config_adapter::{DomainStrategyPlan, NativeHealthCheckPlan},
    weneed_routing_core::{DomainName, Host, ResolveQuery, Resolver},
};
#[cfg(test)]
use crate::server_resolution::ServerResolutionBackend;

#[cfg(test)]
#[path = "../unit_tests/inline/outbound_group_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "../unit_tests/inline/psl_table_tests.rs"]
mod psl_table_tests;
