// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::time::{Duration, Instant};

use weneed_config_adapter::{
    CoreConfigPlan, InboundProtocolPlan, NativeVlessReverseInboundPlan,
    NativeVlessReverseOutboundPlan, OutboundProtocolPlan,
};
use weneed_routing_core::InboundProtocol;

use super::wire::MAX_SUBSTREAMS_PER_WORKER;

/// 4-state reverse worker lifecycle (`Connecting` -> `Active` -> `DrainPending` -> `Draining`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerState {
    Connecting,
    Active,
    DrainPending,
    Draining,
}

/// Layered drain timeout trigger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DrainTrigger {
    Runtime,
    Reload { reload_drain_secs: u64 },
    Shutdown { shutdown_drain_secs: u64 },
}

/// Computes the effective drain timeout for a pool's `drainTimeoutSecs`.
///
/// `drainTimeoutSecs == 0` means `+∞` (no per-pool hard runtime
/// deadline), so reload and shutdown triggers use `reloadDrainSecs` /
/// `shutdownDrainSecs` directly instead of collapsing to `Duration::ZERO`.
#[must_use]
pub const fn effective_drain_timeout(drain_timeout_secs: u64, trigger: DrainTrigger) -> Duration {
    let secs = match trigger {
        DrainTrigger::Runtime => drain_timeout_secs,
        DrainTrigger::Reload { reload_drain_secs } => {
            if drain_timeout_secs == 0 || reload_drain_secs < drain_timeout_secs {
                reload_drain_secs
            } else {
                drain_timeout_secs
            }
        }
        DrainTrigger::Shutdown { shutdown_drain_secs } => {
            if drain_timeout_secs == 0 || shutdown_drain_secs < drain_timeout_secs {
                shutdown_drain_secs
            } else {
                drain_timeout_secs
            }
        }
    };
    Duration::from_secs(secs)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerLedgerEntry {
    pub id: u64,
    pub state: WorkerState,
    pub active_substreams: usize,
    pub cumulative_substreams: u32,
    pub drain_seq: u64,
    pub drain_started_at: Option<Instant>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DrainTransition {
    pub transitioned: bool,
    pub evicted_oldest: Vec<u64>,
}

/// Pure 4-state ledger governing capacity, 256-substream rotation, and
/// `maxDrainingWorkers` oldest-draining eviction.
#[derive(Clone, Debug)]
pub struct WorkerPoolLedger {
    pub(super) target_workers: usize,
    pub(super) max_draining_workers: usize,
    pub(super) scale_up_credits: usize,
    pub(super) next_id: u64,
    pub(super) next_drain_seq: u64,
    pub(super) rr_cursor: usize,
    pub(super) workers: Vec<WorkerLedgerEntry>,
}

impl WorkerPoolLedger {
    #[must_use]
    pub fn new(target_workers: usize, max_draining_workers: usize) -> Self {
        Self {
            target_workers,
            max_draining_workers,
            scale_up_credits: 0,
            next_id: 1,
            next_drain_seq: 1,
            rr_cursor: 0,
            workers: Vec::new(),
        }
    }

    pub fn register_connecting(&mut self) -> u64 {
        let (connecting, active, _, _) = self.counts();
        if connecting + active >= self.target_workers && self.scale_up_credits > 0 {
            self.scale_up_credits -= 1;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.workers.push(WorkerLedgerEntry {
            id,
            state: WorkerState::Connecting,
            active_substreams: 0,
            cumulative_substreams: 0,
            drain_seq: 0,
            drain_started_at: None,
        });
        id
    }

    pub fn register_active(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.workers.push(WorkerLedgerEntry {
            id,
            state: WorkerState::Active,
            active_substreams: 0,
            cumulative_substreams: 0,
            drain_seq: 0,
            drain_started_at: None,
        });
        id
    }

    /// Registers an already-active incoming Portal worker if `max_workers == 0`
    /// or non-draining workers (`connecting + active + drain_pending`) are below `max_workers`.
    /// Never evicts existing active workers.
    pub fn try_register_active(&mut self, max_workers: usize) -> Option<u64> {
        let (connecting, active, drain_pending, _) = self.counts();
        if max_workers > 0 && connecting + active + drain_pending >= max_workers {
            return None;
        }
        Some(self.register_active())
    }

    pub fn mark_active(&mut self, worker_id: u64) -> bool {
        if let Some(entry) = self.workers.iter_mut().find(|w| w.id == worker_id)
            && entry.state == WorkerState::Connecting
        {
            entry.state = WorkerState::Active;
            return true;
        }
        false
    }

    #[must_use]
    pub fn state_of(&self, worker_id: u64) -> Option<WorkerState> {
        self.workers
            .iter()
            .find(|w| w.id == worker_id)
            .map(|w| w.state)
    }

    /// Picks the least-loaded `Active` worker (`cumulative_substreams < 256`) and
    /// increments its active + cumulative substream counters.
    ///
    /// Returns `(worker_id, hit_256_limit)`. When `hit_256_limit` is `true`, the
    /// worker transitions immediately to `WorkerState::DrainPending`.
    pub fn select_active(&mut self) -> Option<(u64, bool)> {
        let len = self.workers.len();
        if len == 0 {
            return None;
        }
        let mut best_pos: Option<usize> = None;
        let mut best_load = usize::MAX;
        for offset in 0..len {
            let idx = (self.rr_cursor + offset) % len;
            let Some(w) = self.workers.get(idx) else {
                continue;
            };
            if w.state == WorkerState::Active
                && w.cumulative_substreams < MAX_SUBSTREAMS_PER_WORKER
                && w.active_substreams < best_load
            {
                best_load = w.active_substreams;
                best_pos = Some(idx);
            }
        }
        let idx = best_pos?;
        self.rr_cursor = (idx + 1) % len;
        let entry = self.workers.get_mut(idx)?;
        entry.active_substreams += 1;
        entry.cumulative_substreams += 1;
        let hit_limit = entry.cumulative_substreams >= MAX_SUBSTREAMS_PER_WORKER;
        if hit_limit {
            entry.state = WorkerState::DrainPending;
            entry.drain_seq = self.next_drain_seq;
            self.next_drain_seq += 1;
            entry.drain_started_at.get_or_insert_with(Instant::now);
        }
        Some((entry.id, hit_limit))
    }

    /// Transitions a worker into `Draining`, evicting oldest draining workers
    /// when total draining workers exceeds `max_draining_workers`.
    pub fn begin_drain(&mut self, worker_id: u64) -> DrainTransition {
        let mut transitioned = false;
        if let Some(entry) = self.workers.iter_mut().find(|w| w.id == worker_id)
            && entry.state != WorkerState::Draining
        {
            entry.state = WorkerState::Draining;
            if entry.drain_seq == 0 {
                entry.drain_seq = self.next_drain_seq;
                self.next_drain_seq += 1;
            }
            entry.drain_started_at.get_or_insert_with(Instant::now);
            transitioned = true;
        }

        let mut evicted_oldest = Vec::new();
        if self.max_draining_workers > 0 {
            loop {
                let draining_count = self
                    .workers
                    .iter()
                    .filter(|w| matches!(w.state, WorkerState::DrainPending | WorkerState::Draining))
                    .count();
                if draining_count <= self.max_draining_workers {
                    break;
                }
                // Evict only the oldest other draining worker (`max_draining_workers == 0`
                // means unlimited draining workers and never evicts).
                let victim_idx = self
                    .workers
                    .iter()
                    .enumerate()
                    .filter(|(_, w)| {
                        matches!(w.state, WorkerState::DrainPending | WorkerState::Draining)
                            && w.id != worker_id
                    })
                    .min_by_key(|(_, w)| w.drain_seq)
                    .map(|(i, _)| i);
                let Some(pos) = victim_idx else {
                    break;
                };
                let removed = self.workers.remove(pos);
                evicted_oldest.push(removed.id);
            }
        }

        DrainTransition {
            transitioned,
            evicted_oldest,
        }
    }

    pub fn record_incoming_substream(&mut self, worker_id: u64) -> bool {
        if let Some(entry) = self.workers.iter_mut().find(|w| w.id == worker_id) {
            entry.active_substreams += 1;
            entry.cumulative_substreams += 1;
            return true;
        }
        false
    }

    /// Decrements `active_substreams`; returns `true` when worker is `Draining` with `0` active substreams.
    pub fn substream_ended(&mut self, worker_id: u64) -> bool {
        if let Some(entry) = self.workers.iter_mut().find(|w| w.id == worker_id) {
            entry.active_substreams = entry.active_substreams.saturating_sub(1);
            return entry.state == WorkerState::Draining && entry.active_substreams == 0;
        }
        false
    }

    pub fn remove_worker(&mut self, worker_id: u64) -> Option<WorkerLedgerEntry> {
        let pos = self.workers.iter().position(|w| w.id == worker_id)?;
        Some(self.workers.remove(pos))
    }

    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let mut connecting = 0;
        let mut active = 0;
        let mut drain_pending = 0;
        let mut draining = 0;
        for w in &self.workers {
            match w.state {
                WorkerState::Connecting => connecting += 1,
                WorkerState::Active => active += 1,
                WorkerState::DrainPending => drain_pending += 1,
                WorkerState::Draining => draining += 1,
            }
        }
        (connecting, active, drain_pending, draining)
    }

    #[must_use]
    pub fn deficit(&self) -> usize {
        let (connecting, active, _, _) = self.counts();
        let base_deficit = self.target_workers.saturating_sub(connecting + active);
        base_deficit.max(if connecting == 0 {
            self.scale_up_credits
        } else {
            0
        })
    }

    #[must_use]
    pub fn should_scale_up(&self, max_workers: usize, scale_up_streams: u32) -> bool {
        let (connecting, active, drain_pending, draining) = self.counts();
        if active == 0 || (max_workers > 0 && connecting + active >= max_workers) {
            return false;
        }
        if self.max_draining_workers > 0 && (drain_pending + draining) >= self.max_draining_workers
        {
            return false;
        }
        let total_load: usize = self
            .workers
            .iter()
            .filter(|w| w.state == WorkerState::Active)
            .map(|w| w.active_substreams)
            .sum();
        total_load >= active.saturating_mul(usize::try_from(scale_up_streams).unwrap_or(16))
    }

    pub fn request_scale_up(&mut self, max_workers: usize, scale_up_streams: u32) -> bool {
        let (connecting, active, _, _) = self.counts();
        if connecting > 0 || self.scale_up_credits > 0 {
            return false;
        }
        if max_workers > 0 && connecting + active + self.scale_up_credits >= max_workers {
            return false;
        }
        if !self.should_scale_up(max_workers, scale_up_streams) {
            return false;
        }
        self.scale_up_credits = 1;
        true
    }

    #[must_use]
    pub fn draining_ids(&self) -> Vec<u64> {
        self.workers
            .iter()
            .filter(|w| matches!(w.state, WorkerState::DrainPending | WorkerState::Draining))
            .map(|w| w.id)
            .collect()
    }

    #[must_use]
    pub fn all_ids(&self) -> Vec<u64> {
        self.workers.iter().map(|w| w.id).collect()
    }

    #[must_use]
    pub fn has_any_draining_with_active(&self) -> bool {
        self.workers.iter().any(|w| {
            matches!(w.state, WorkerState::DrainPending | WorkerState::Draining)
                && w.active_substreams > 0
        })
    }

    #[must_use]
    pub fn is_draining_idle(&self, worker_id: u64) -> bool {
        self.workers
            .iter()
            .find(|w| w.id == worker_id)
            .is_some_and(|w| w.state == WorkerState::Draining && w.active_substreams == 0)
    }

    #[must_use]
    pub fn drain_started_at(&self, worker_id: u64) -> Option<Instant> {
        self.workers
            .iter()
            .find(|w| w.id == worker_id)
            .and_then(|w| w.drain_started_at)
    }
}

#[must_use]
pub fn map_bridge_inbound_identity(
    config: &CoreConfigPlan,
    bridge_tag: &str,
    rev: &NativeVlessReverseInboundPlan,
) -> weneed_routing_core::InboundIdentity {
    if let (Some(dtag), Some(idx)) = (rev.detour_tag(), rev.detour_inbound_index())
        && let Some(handler) = config.inbounds().get(idx)
    {
        let proto = match handler.protocol() {
            InboundProtocolPlan::Socks(_) => InboundProtocol::Socks,
            InboundProtocolPlan::Http(_) => InboundProtocol::Http,
            InboundProtocolPlan::Mixed(_) => InboundProtocol::Mixed,
            InboundProtocolPlan::Direct(_) => InboundProtocol::Direct,
            InboundProtocolPlan::Redirect(_) => InboundProtocol::Redirect,
            InboundProtocolPlan::Tproxy(_) => InboundProtocol::Tproxy,
            InboundProtocolPlan::Vless(_) | InboundProtocolPlan::SniRouter(_) => {
                InboundProtocol::Vless
            }
            InboundProtocolPlan::Vmess(_) => InboundProtocol::Vmess,
            InboundProtocolPlan::AnyTls(_) => InboundProtocol::AnyTls,
            InboundProtocolPlan::Hysteria2(_) => InboundProtocol::Hysteria2,
            InboundProtocolPlan::HysteriaRealm(_) => InboundProtocol::HysteriaRealm,
            InboundProtocolPlan::Tuic(_) => InboundProtocol::Tuic,
            InboundProtocolPlan::Trojan(_) => InboundProtocol::Trojan,
            InboundProtocolPlan::Shadowsocks(_) => InboundProtocol::Shadowsocks,
            InboundProtocolPlan::VlessReverse(_) => InboundProtocol::VlessReverse,
        };
        return weneed_routing_core::InboundIdentity::new(dtag, proto);
    }
    weneed_routing_core::InboundIdentity::new(bridge_tag, InboundProtocol::VlessReverse)
}

#[must_use]
pub fn outbound_config_digest(config: &CoreConfigPlan, outbound_idx: usize) -> [u8; 32] {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    if let Some(out) = config.outbounds().get(outbound_idx) {
        ctx.update(out.tag().as_bytes());
        if let OutboundProtocolPlan::Vless(v) = out.protocol() {
            match v.endpoint() {
                weneed_config_adapter::OutboundServerEndpointPlan::Tcp {
                    address, port, ..
                } => {
                    ctx.update(address.as_text().as_bytes());
                    ctx.update(&port.to_le_bytes());
                }
                weneed_config_adapter::OutboundServerEndpointPlan::Unix { path, is_abstract } => {
                    // A reverse pool must not follow a different Unix peer across reloads.
                    ctx.update(b"unix\0");
                    ctx.update(&[u8::from(*is_abstract)]);
                    ctx.update(path.as_bytes());
                }
            }
            ctx.update(&v.user().id());
            ctx.update(&[match v.user().flow() {
                weneed_config_adapter::VlessFlow::None => 0,
                weneed_config_adapter::VlessFlow::Vision => 1,
                weneed_config_adapter::VlessFlow::VisionUdp443 => 2,
            }]);
        }
        let sdbg = format!("{:?}", out.stream());
        ctx.update(sdbg.as_bytes());
    }
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

#[must_use]
pub fn portal_pool_digest(tag: &str, plan: &NativeVlessReverseOutboundPlan) -> [u8; 32] {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(b"portal:");
    ctx.update(tag.as_bytes());
    ctx.update(plan.inbound_tag().as_bytes());
    ctx.update(&[u8::from(plan.tcp_relay()), u8::from(plan.udp_relay())]);
    ctx.update(&plan.max_workers().to_le_bytes());
    ctx.update(&plan.max_draining_workers().to_le_bytes());
    ctx.update(&plan.drain_timeout_secs().to_le_bytes());
    for uk in plan.user_keys() {
        ctx.update(uk);
    }
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

#[must_use]
pub fn bridge_pool_digest(
    tag: &str,
    config: &CoreConfigPlan,
    plan: &NativeVlessReverseInboundPlan,
) -> [u8; 32] {
    let out_digest = outbound_config_digest(config, plan.outbound_index());
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(b"bridge:");
    ctx.update(tag.as_bytes());
    ctx.update(plan.outbound_tag().as_bytes());
    ctx.update(plan.detour_tag().unwrap_or("").as_bytes());
    ctx.update(&plan.min_workers().to_le_bytes());
    ctx.update(&plan.max_workers().to_le_bytes());
    ctx.update(&plan.max_draining_workers().to_le_bytes());
    ctx.update(&plan.drain_timeout_secs().to_le_bytes());
    ctx.update(&plan.scale_up_streams().to_le_bytes());
    ctx.update(&plan.reconnect_interval_secs().to_le_bytes());
    ctx.update(&out_digest);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_drain_timeout_treats_zero_pool_timeout_as_infinity() {
        // Runtime trigger: 0 stays Duration::ZERO (unlimited / no forced timer), >0 uses pool value.
        assert_eq!(
            effective_drain_timeout(0, DrainTrigger::Runtime),
            Duration::ZERO
        );
        assert_eq!(
            effective_drain_timeout(45, DrainTrigger::Runtime),
            Duration::from_secs(45)
        );

        // Reload trigger: drainTimeoutSecs == 0 is +∞, so reloadDrainSecs governs.
        assert_eq!(
            effective_drain_timeout(0, DrainTrigger::Reload { reload_drain_secs: 15 }),
            Duration::from_secs(15)
        );
        assert_eq!(
            effective_drain_timeout(0, DrainTrigger::Reload { reload_drain_secs: 0 }),
            Duration::ZERO
        );
        assert_eq!(
            effective_drain_timeout(30, DrainTrigger::Reload { reload_drain_secs: 0 }),
            Duration::ZERO
        );
        assert_eq!(
            effective_drain_timeout(30, DrainTrigger::Reload { reload_drain_secs: 5 }),
            Duration::from_secs(5)
        );
        assert_eq!(
            effective_drain_timeout(10, DrainTrigger::Reload { reload_drain_secs: 25 }),
            Duration::from_secs(10)
        );

        // Shutdown trigger: drainTimeoutSecs == 0 is +∞, so shutdownDrainSecs governs.
        assert_eq!(
            effective_drain_timeout(
                0,
                DrainTrigger::Shutdown {
                    shutdown_drain_secs: 12
                }
            ),
            Duration::from_secs(12)
        );
        assert_eq!(
            effective_drain_timeout(
                0,
                DrainTrigger::Shutdown {
                    shutdown_drain_secs: 0
                }
            ),
            Duration::ZERO
        );
        assert_eq!(
            effective_drain_timeout(
                30,
                DrainTrigger::Shutdown {
                    shutdown_drain_secs: 0
                }
            ),
            Duration::ZERO
        );
        assert_eq!(
            effective_drain_timeout(
                8,
                DrainTrigger::Shutdown {
                    shutdown_drain_secs: 20
                }
            ),
            Duration::from_secs(8)
        );
    }

    #[test]
    fn ledger_tracks_drain_started_at_without_reset_and_detects_draining_idle() {
        let mut ledger = WorkerPoolLedger::new(1, 2);
        let idle = ledger.register_active();
        assert!(!ledger.is_draining_idle(idle));
        assert_eq!(ledger.drain_started_at(idle), None);
        let _ = ledger.begin_drain(idle);
        assert!(ledger.is_draining_idle(idle));
        let first_ts = ledger.drain_started_at(idle).unwrap();
        // Calling begin_drain again does not reset drain_started_at.
        let _ = ledger.begin_drain(idle);
        assert_eq!(ledger.drain_started_at(idle), Some(first_ts));

        // 256th substream transitions to DrainPending and records drain_started_at once.
        let busy = ledger.register_active();
        for i in 0..MAX_SUBSTREAMS_PER_WORKER {
            let (picked, hit_limit) = ledger.select_active().unwrap();
            assert_eq!(picked, busy);
            if hit_limit {
                assert_eq!(i + 1, MAX_SUBSTREAMS_PER_WORKER);
            } else {
                assert!(!ledger.substream_ended(busy));
            }
        }
        assert_eq!(ledger.state_of(busy), Some(WorkerState::DrainPending));
        let pending_ts = ledger.drain_started_at(busy).unwrap();
        assert!(!ledger.is_draining_idle(busy));

        // Moving DrainPending -> Draining preserves the earlier DrainPending timestamp.
        let _ = ledger.begin_drain(busy);
        assert_eq!(ledger.drain_started_at(busy), Some(pending_ts));
        assert!(!ledger.is_draining_idle(busy));

        // Ending the last substream flips is_draining_idle to true.
        assert!(ledger.substream_ended(busy));
        assert!(ledger.is_draining_idle(busy));
    }
}

