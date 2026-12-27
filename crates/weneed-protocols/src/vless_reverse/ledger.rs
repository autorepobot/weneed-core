// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::time::Instant;

use weneed_config_adapter::{
    CoreConfigPlan, NativeVlessReverseInboundPlan, NativeVlessReverseOutboundPlan,
};
use weneed_routing_core::InboundProtocol;

pub use crate::reverse::{DrainTrigger, effective_drain_timeout};
use super::wire::MAX_SUBSTREAMS_PER_WORKER;

/// 4-state reverse worker lifecycle (`Connecting` -> `Active` -> `DrainPending` -> `Draining`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerState {
    Connecting,
    Active,
    DrainPending,
    Draining,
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

    fn next_active_index(&self) -> Option<usize> {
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
        best_pos
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn preferred_worker(&self) -> Option<u64> {
        self.workers.get(self.next_active_index()?).map(|w| w.id)
    }

    /// Commit after the worker writer has capacity for the opening and terminal frames.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn claim(&mut self, expected: u64) -> Option<(u16, bool)> {
        let index = self.next_active_index()?;
        let entry = self.workers.get(index)?;
        if entry.id != expected {
            return None;
        }
        // ID 1 is reserved for the control stream. A worker rotates after 256 opens.
        let id = u16::try_from(entry.cumulative_substreams)
            .ok()?
            .checked_add(2)?;
        let (_, rotate) = self.record_selection(index)?;
        Some((id, rotate))
    }

    /// Picks the least-loaded `Active` worker (`cumulative_substreams < 256`) and
    /// increments its active + cumulative substream counters.
    ///
    /// Returns `(worker_id, hit_256_limit)`. When `hit_256_limit` is `true`, the
    /// worker transitions immediately to `WorkerState::DrainPending`.
    pub fn select_active(&mut self) -> Option<(u64, bool)> {
        self.record_selection(self.next_active_index()?)
    }

    fn record_selection(&mut self, idx: usize) -> Option<(u64, bool)> {
        self.rr_cursor = (idx + 1) % self.workers.len();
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
                    .filter(|w| {
                        matches!(w.state, WorkerState::DrainPending | WorkerState::Draining)
                    })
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

    /// Closing the whole pool must not evict a busy worker just because
    /// the steady-state limit on retiring workers has been reached.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn retire_all(&mut self) {
        let now = Instant::now();
        for worker in &mut self.workers {
            worker.state = WorkerState::Draining;
            worker.drain_started_at.get_or_insert(now);
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn admit_bridge_stream(&mut self, worker_id: u64, limit: usize) -> bool {
        if !self.workers.iter().any(|worker| {
            worker.id == worker_id
                && matches!(worker.state, WorkerState::Active | WorkerState::Connecting)
                && worker.active_substreams < limit
        }) {
            return false;
        }
        self.mark_active(worker_id);
        self.record_incoming_substream(worker_id)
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
        if connecting > 0 || active < self.target_workers || self.scale_up_credits > 0 {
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

    /// Returns `true` while any worker in `DrainPending` or `Draining` remains in
    /// the ledger (either serving active substreams or flushing queued Mux frames
    /// before removing itself).
    #[must_use]
    pub fn has_any_draining(&self) -> bool {
        self.workers
            .iter()
            .any(|w| matches!(w.state, WorkerState::DrainPending | WorkerState::Draining))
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
        && let Some(proto) = handler.descriptor().protocol
    {
        return weneed_routing_core::InboundIdentity::new(dtag, proto);
    }
    weneed_routing_core::InboundIdentity::new(bridge_tag, InboundProtocol::VlessReverse)
}

fn label(ctx: &mut aws_lc_rs::digest::Context, text: &str) {
    ctx.update(&(text.len() as u64).to_be_bytes());
    ctx.update(text.as_bytes());
}

#[must_use]
pub fn portal_pool_digest(tag: &str, plan: &NativeVlessReverseOutboundPlan) -> [u8; 32] {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(b"portal-v2");
    label(&mut ctx, tag);
    label(&mut ctx, plan.inbound_tag());
    ctx.update(plan.handoff_identity());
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
pub fn bridge_pool_digest(tag: &str, plan: &NativeVlessReverseInboundPlan) -> [u8; 32] {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(b"bridge-v2");
    label(&mut ctx, tag);
    label(&mut ctx, plan.outbound_tag());
    label(&mut ctx, plan.detour_tag().unwrap_or(""));
    ctx.update(plan.handoff_identity());
    ctx.update(&plan.min_workers().to_le_bytes());
    ctx.update(&plan.max_workers().to_le_bytes());
    ctx.update(&plan.max_draining_workers().to_le_bytes());
    ctx.update(&plan.drain_timeout_secs().to_le_bytes());
    ctx.update(&plan.scale_up_streams().to_le_bytes());
    ctx.update(&plan.reconnect_interval_secs().to_le_bytes());
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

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
            effective_drain_timeout(
                0,
                DrainTrigger::Reload {
                    reload_drain_secs: 15
                }
            ),
            Duration::from_secs(15)
        );
        assert_eq!(
            effective_drain_timeout(
                0,
                DrainTrigger::Reload {
                    reload_drain_secs: 0
                }
            ),
            Duration::ZERO
        );
        assert_eq!(
            effective_drain_timeout(
                30,
                DrainTrigger::Reload {
                    reload_drain_secs: 0
                }
            ),
            Duration::ZERO
        );
        assert_eq!(
            effective_drain_timeout(
                30,
                DrainTrigger::Reload {
                    reload_drain_secs: 5
                }
            ),
            Duration::from_secs(5)
        );
        assert_eq!(
            effective_drain_timeout(
                10,
                DrainTrigger::Reload {
                    reload_drain_secs: 25
                }
            ),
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

#[cfg(test)]
mod reverse_below_min_scale_credit_tests {
    use super::*;

    #[test]
    fn below_min_replenishment_does_not_store_stale_scale_credit() {
        let mut ledger = WorkerPoolLedger::new(2, 4);
        let survivor = ledger.register_connecting();
        assert!(ledger.mark_active(survivor), "anchor worker activates");
        let departed = ledger.register_connecting();
        assert!(ledger.mark_active(departed), "second worker activates");
        assert_eq!(
            ledger.counts(),
            (0, 2, 0, 0),
            "two active workers reach minimum"
        );
        assert!(
            ledger.remove_worker(departed).is_some(),
            "disconnect removes second worker"
        );
        assert_eq!(
            ledger.counts(),
            (0, 1, 0, 0),
            "one active worker below minimum"
        );
        assert_eq!(ledger.deficit(), 1, "one base replacement owed before load");

        assert!(
            ledger.record_incoming_substream(survivor),
            "first substream load unit"
        );
        assert!(
            ledger.record_incoming_substream(survivor),
            "second substream load unit"
        );
        assert_eq!(
            ledger.deficit(),
            1,
            "base deficit unchanged before scale request"
        );

        let owed_before = ledger.deficit();
        let _ = ledger.request_scale_up(2, 2);
        let mut spawned = Vec::new();
        while ledger.deficit() > 0 {
            spawned.push(ledger.register_connecting());
        }
        assert_eq!(
            spawned.len(),
            owed_before,
            "supervisor reserves exact owed count"
        );
        for member in spawned {
            assert!(ledger.mark_active(member), "replacement worker activates");
        }

        assert_eq!(
            ledger.counts(),
            (0, 2, 0, 0),
            "pool back at configured minimum workers"
        );
        assert!(
            !ledger.should_scale_up(2, 2),
            "scale condition false at worker ceiling"
        );
        assert!(
            ledger.deficit() == 0,
            "below minimum scale credit lingers past worker minimum"
        );
    }

    #[test]
    fn staffed_minimum_and_ceiling_scale_guards_stay_unchanged() {
        let mut staffed = WorkerPoolLedger::new(1, 4);
        let primary = staffed.register_connecting();
        assert!(staffed.mark_active(primary), "staffed worker activates");
        assert!(
            staffed.record_incoming_substream(primary),
            "staffed first load unit"
        );
        assert!(
            staffed.record_incoming_substream(primary),
            "staffed second load unit"
        );
        assert!(
            staffed.should_scale_up(3, 2),
            "load above threshold at minimum"
        );
        assert!(
            staffed.request_scale_up(3, 2),
            "scale credit granted at staffed minimum"
        );
        assert_eq!(staffed.deficit(), 1, "one scale worker owed above minimum");
        let secondary = staffed.register_connecting();
        assert_eq!(
            staffed.deficit(),
            0,
            "scale credit consumed on registration"
        );
        assert!(staffed.mark_active(secondary), "extra worker activates");

        assert!(
            !staffed.should_scale_up(2, 1),
            "at maximum workers load check rejected"
        );
        assert!(
            !staffed.request_scale_up(2, 1),
            "at maximum workers scale request rejected"
        );
        assert_eq!(staffed.deficit(), 0, "at maximum workers no deficit owed");

        let mut quiet = WorkerPoolLedger::new(2, 4);
        let alpha = quiet.register_connecting();
        assert!(quiet.mark_active(alpha), "quiet first worker activates");
        let omega = quiet.register_connecting();
        assert!(quiet.mark_active(omega), "quiet second worker activates");
        assert!(
            quiet.record_incoming_substream(alpha),
            "quiet load recorded"
        );
        assert!(
            !quiet.should_scale_up(4, 4),
            "below scale stream threshold rejected"
        );
        assert!(
            !quiet.request_scale_up(4, 4),
            "below scale stream request rejected"
        );
        assert_eq!(quiet.deficit(), 0, "quiet pool at minimum owes no deficit");

        let mut dialing = WorkerPoolLedger::new(1, 4);
        let active_unit = dialing.register_connecting();
        assert!(
            dialing.mark_active(active_unit),
            "dialing pool active worker up"
        );
        for _ in 0..4 {
            assert!(
                dialing.record_incoming_substream(active_unit),
                "heavy load recorded"
            );
        }
        let waiter = dialing.register_connecting();
        assert!(dialing.state_of(waiter).is_some(), "pending worker tracked");
        assert!(
            !dialing.request_scale_up(4, 2),
            "in-flight connecting dial rejects scale credit"
        );
    }
}
