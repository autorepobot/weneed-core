// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Admission under the pool registry gate. A logical reservation is distinct
//! from a committed Mux.Cool ID and from a physical connection reservation.

use super::{
    AcquiredCarrier, Arc, CancellationToken, CarrierEntry, Instant, Kind,
    MUX_COOL_HARD_SESSION_CAP, MuxPoolState, Ordering, OutboundMuxPool, Phase, VlessRawFailure,
    WaiterSlot,
};
use tokio::sync::MutexGuard;

impl CarrierEntry {
    fn accepts(&self, cool: bool, limit: usize) -> bool {
        // Sample pending opens first. Publication increments the active count
        // and commits the SID before releasing its reservation. The reverse
        // read order could miss a stream in transit and exceed a hard limit.
        let pending = self.reserved_opening.load(Ordering::Acquire);
        if !self.is_usable(cool) {
            return false;
        }
        if cool {
            let left =
                MUX_COOL_HARD_SESSION_CAP.saturating_sub(self.opened_total.load(Ordering::Acquire));
            if pending >= usize::try_from(left).unwrap_or(0) {
                return false;
            }
        }
        limit == 0 || pending.saturating_add(self.backend.active_streams()) < limit
    }
}

impl OutboundMuxPool {
    pub(super) fn effective_hard_cap(&self) -> usize {
        let cfg = self.plan.max_streams_per_connection;
        let cap = if self.is_mux_cool() {
            if cfg == 0 {
                MUX_COOL_HARD_SESSION_CAP
            } else {
                cfg.min(MUX_COOL_HARD_SESSION_CAP)
            }
        } else {
            cfg
        };
        usize::try_from(cap).unwrap_or(usize::MAX)
    }

    pub(super) fn move_retired(&self, state: &mut MuxPoolState) {
        state.carriers.retain(|entry| {
            // A newly dialed carrier belongs to the flow that caused its
            // creation, even when that flow used the last HTTP request.
            // From publication onward both legs must still accept reuse.
            if entry.is_usable(self.is_mux_cool()) && entry.reuse.allows_new_child() {
                return true;
            }
            self.dials
                .retiring
                .push(Arc::clone(entry), &self.dials.changed);
            false
        });
    }

    pub(super) fn try_reserve_carrier(
        &self,
        carriers: &[Arc<CarrierEntry>],
        limit: usize,
    ) -> Option<AcquiredCarrier> {
        let entry = carriers
            .iter()
            .filter(|entry| entry.accepts(self.is_mux_cool(), limit))
            .min_by_key(|entry| entry.effective_load())?;
        if entry.reserved_opening.fetch_add(1, Ordering::AcqRel) == 0 {
            entry.reuse.set_idle(false);
        }
        // Invalidate an armed idle timer under the same admission gate as
        // removal. Even an open cancelled before it runs counts as activity.
        entry.activity.notify_waiters();
        Some(AcquiredCarrier {
            entry: Arc::clone(entry),
            changed: Arc::clone(&self.dials.changed),
        })
    }

    pub(super) fn has_connection_capacity(
        &self,
        published: usize,
        connecting: usize,
        retiring: usize,
    ) -> bool {
        let max = usize::try_from(self.plan.max_connections).unwrap_or(usize::MAX);
        max == 0
            || published
                .saturating_add(connecting)
                .saturating_add(retiring)
                < max
    }

    pub(super) async fn lock_for_admission(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<MutexGuard<'_, MuxPoolState>, VlessRawFailure> {
        let cancelled = || VlessRawFailure::new(Phase::Connect, Kind::Cancelled);
        let expired = || VlessRawFailure::new(Phase::Connect, Kind::Deadline);
        let guard = tokio::select! {
            biased;
            () = self.pool_cancel.cancelled() => return Err(cancelled()),
            () = cancel.cancelled() => return Err(cancelled()),
            () = tokio::time::sleep_until(deadline.into()) => return Err(expired()),
            guard = self.state.lock() => guard,
        };
        if guard.closed || self.pool_cancel.is_cancelled() || cancel.is_cancelled() {
            return Err(cancelled());
        }
        if Instant::now() >= deadline {
            return Err(expired());
        }
        Ok(guard)
    }

    pub(in crate::outbound_mux_pool) async fn acquire_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<AcquiredCarrier, VlessRawFailure> {
        let hard_cap = self.effective_hard_cap();
        let scale_up = if self.is_mux_cool() {
            hard_cap
        } else {
            usize::try_from(self.plan.scale_up_streams.max(1)).unwrap_or(8)
        };
        let watermark = if hard_cap == 0 {
            scale_up
        } else {
            scale_up.min(hard_cap)
        };
        loop {
            let notified = self.dials.changed.notified();
            tokio::pin!(notified);
            let mut guard = self.lock_for_admission(deadline, cancel).await?;
            notified.as_mut().enable();
            // Only releases can race this sample. A pending open which
            // disappears during selection must trigger a retry, not an
            // immediate capacity error based on the now-empty slot.
            let pending = guard
                .carriers
                .iter()
                .any(|entry| entry.reserved_opening.load(Ordering::Acquire) != 0);
            self.move_retired(&mut guard);
            let connecting = self.dials.count();
            let retiring = self.dials.retiring.occupied(&self.dials.changed);
            if let Some(carrier) = self.try_reserve_carrier(&guard.carriers, watermark) {
                return Ok(carrier);
            }
            let demand = connecting.saturating_add(self.connecting_waiters.load(Ordering::Acquire));
            let can_wait = connecting > 0 && demand < connecting.saturating_mul(watermark);
            if !can_wait && self.has_connection_capacity(guard.carriers.len(), connecting, retiring)
            {
                let mut slot = self.dials.reserve();
                drop(guard);
                let result = tokio::select! {
                    biased;
                    () = self.pool_cancel.cancelled() => return Err(VlessRawFailure::new(Phase::Connect,Kind::Cancelled)),
                    () = cancel.cancelled() => return Err(VlessRawFailure::new(Phase::Connect,Kind::Cancelled)),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(VlessRawFailure::new(Phase::Connect,Kind::Deadline)),
                    result = Box::pin(self.dial_new_carrier(&mut slot,deadline,cancel,expected_scope)) => result,
                };
                return self.register_dial(slot, result, deadline, cancel).await;
            }
            if !can_wait && let Some(carrier) = self.try_reserve_carrier(&guard.carriers, hard_cap)
            {
                return Ok(carrier);
            }
            if connecting == 0 && retiring == 0 && !pending {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Internal));
            }
            let waiter = WaiterSlot::enter(&self.connecting_waiters);
            drop(guard);
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled)),
                () = self.pool_cancel.cancelled() => return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled)),
                () = tokio::time::sleep_until(deadline.into()) => return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline)),
                () = &mut notified => {}
            }
            drop(waiter);
        }
    }
}
