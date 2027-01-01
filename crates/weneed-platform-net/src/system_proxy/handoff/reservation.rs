// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A candidate pins its predecessor only between the first snapshot and
//! adoption or full rollback. A concurrent stop never waits for OS callbacks.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{HandoffSlotKind, Journal, LogRuntime, PendingTakeover, Refresh};

pub(super) type SharedSlot = Arc<HandoffSlotState>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Active,
    Reserved,
    Restoring,
    ReleaseFailed,
    RollbackFailed,
    Restored,
    Adopted,
}

pub struct HandoffSlotState {
    // Install compensation can observe retirement while holding a platform
    // lock, without calling back into the reload owner or taking its mutex.
    stopped: AtomicBool,
    owner: Mutex<Owner>,
}

struct Owner {
    phase: Phase,
    receipt: Receipt,
    log: Option<Arc<LogRuntime>>,
    takeover: Option<PendingTakeover>,
    unfinished: Option<Box<Journal>>,
}

// The installed snapshot is consumed exactly once. A release retry can
// only access its previous residual, never the complete installed state.
#[derive(Default)]
enum Receipt {
    Installed(HandoffSlotKind),
    Remaining(Journal),
    #[default]
    Empty,
}

impl Receipt {
    fn into_terminal(self) -> Option<Journal> {
        match self {
            Self::Installed(kind) => Some(kind.into_terminal()),
            Self::Remaining(journal) => Some(journal),
            Self::Empty => None,
        }
    }
}

fn lock(slot: &SharedSlot) -> MutexGuard<'_, Owner> {
    slot.owner.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn installed(
    kind: HandoffSlotKind,
    log: Option<Arc<LogRuntime>>,
    takeover: Option<PendingTakeover>,
) -> SharedSlot {
    Arc::new(HandoffSlotState {
        stopped: AtomicBool::new(false),
        owner: Mutex::new(Owner {
            phase: Phase::Active,
            receipt: Receipt::Installed(kind),
            log,
            takeover,
            unfinished: None,
        }),
    })
}

pub(super) struct Reservation {
    previous: SharedSlot,
    frame: Arc<()>,
}

pub(super) fn mark_stopped(previous: &SharedSlot) {
    previous.stopped.store(true, Ordering::Release);
}

impl Reservation {
    pub(super) fn stopped(&self) -> &AtomicBool {
        &self.previous.stopped
    }

    pub(super) fn claim(
        previous: &SharedSlot,
        frame: &Arc<()>,
    ) -> io::Result<Option<(Self, HandoffSlotKind)>> {
        let mut slot = lock(previous);
        // An explicitly restored predecessor contributes no ownership. Read
        // a fresh baseline in this case, including after exclusive cutover.
        if slot.phase == Phase::Restored {
            return Ok(None);
        }
        if slot.takeover.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if slot.phase == Phase::ReleaseFailed
            || (slot.phase == Phase::Active && previous.stopped.load(Ordering::Acquire))
        {
            // Clear a known stop before taking even the first snapshot.
            // Otherwise a partial installation can publish a retired port
            // during its own rollback, before a candidate guard exists.
            // A failed cleanup remains retryable, never a fresh baseline.
            slot.phase = Phase::Restoring;
            drop(slot);
            finish_restore(previous)?;
            return Ok(None);
        }
        if slot.phase != Phase::Active {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let Receipt::Installed(kind) = &slot.receipt else {
            return Err(io::Error::other("active proxy receipt missing"));
        };
        let snapshot = kind.clone();
        slot.phase = Phase::Reserved;
        let reservation = Self {
            previous: Arc::clone(previous),
            frame: Arc::clone(frame),
        };
        let unfinished = slot.unfinished.take();
        let log = slot.log.clone();
        drop(slot);
        if let Some(mut undo) = unfinished {
            if let Err(error) = undo.revert(
                Some(reservation.stopped()),
                log.as_deref(),
                Refresh::IfChanged,
            ) {
                reservation.remember(*undo);
                return Err(error);
            }
            if reservation.stopped().load(Ordering::Acquire) {
                lock(previous).phase = Phase::Restoring;
                finish_restore(previous)?;
                return Ok(None);
            }
        }
        Ok(Some((reservation, snapshot)))
    }

    pub(super) fn remember(&self, writes: Journal) {
        if !writes.is_empty() {
            // Each slot has at most one reservation. The next claim must
            // resolve this journal before taking a fresh observation.
            lock(&self.previous).unfinished = Some(Box::new(writes));
        }
    }

    fn discard(
        self,
        candidate: Receipt,
        mut writes: Journal,
        log: Option<&LogRuntime>,
    ) -> io::Result<()> {
        let mut previous = lock(&self.previous);
        if self.stopped().load(Ordering::Acquire) {
            // Transfer the terminal journal to the frame before any OS call.
            // A stopped owner must never be the target of candidate undo.
            previous.phase = Phase::Restoring;
            let retired = std::mem::take(&mut previous.receipt);
            drop(previous);
            drop(retired);
            return finish_release(&self.previous, candidate, None, log);
        }
        drop(previous);
        let result = writes.revert(Some(self.stopped()), log, Refresh::IfChanged);
        self.remember(writes);
        // Dropping the reservation now either reopens the previous owner or
        // completes a stop that raced with the inverse writes.
        result
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        {
            let mut previous = lock(&self.previous);
            if previous.phase != Phase::Reserved {
                return;
            }
            if !self.stopped().load(Ordering::Acquire) {
                previous.phase = Phase::Active;
                return;
            }
            previous.phase = Phase::Restoring;
        }
        release_and_report(&self.previous);
    }
}

pub(super) fn adopt(candidate: &SharedSlot, frame: &Arc<()>) {
    let mut slot = lock(candidate);
    let Some(pending) = &slot.takeover else {
        return;
    };
    if slot.phase != Phase::Active
        || candidate.stopped.load(Ordering::Acquire)
        || !Arc::ptr_eq(&pending.predecessor.frame, frame)
    {
        return;
    }
    // The only nested lock order is candidate then strictly older owner.
    lock(&pending.predecessor.previous).phase = Phase::Adopted;
    let committed = slot.takeover.take();
    drop(slot);
    drop(committed);
}

// A supervisor may be the only source of the stop. Keep the frame and
// the inverse journal on that same signal, including a failed first release.
pub(super) fn finish_stopped(slot: &SharedSlot) {
    if slot.stopped.load(Ordering::Acquire) {
        restore(slot);
    }
}

pub(super) fn restore(slot: &SharedSlot) {
    {
        let mut owner = lock(slot);
        match owner.phase {
            Phase::Active | Phase::ReleaseFailed => {
                mark_stopped(slot);
                owner.phase = Phase::Restoring;
            }
            Phase::Reserved => {
                mark_stopped(slot);
                return;
            }
            _ => return,
        }
    }
    release_and_report(slot);
}

fn release_and_report(slot: &SharedSlot) {
    if let Err(error) = finish_restore(slot) {
        let log = lock(slot).log.clone();
        super::cleanup_warning(
            log.as_deref(),
            &format!("systemProxy release incomplete: {error}"),
        );
    }
}

fn finish_restore(slot: &SharedSlot) -> io::Result<()> {
    let (receipt, log, pending, unfinished) = {
        let mut owner = lock(slot);
        (
            std::mem::take(&mut owner.receipt),
            owner.log.clone(),
            owner.takeover.take(),
            owner.unfinished.take(),
        )
    };
    // Never hold the slot mutex while invoking a backend or a log callback.
    if let Some(pending) = pending {
        let result = pending
            .predecessor
            .discard(receipt, pending.writes, log.as_deref());
        lock(slot).phase = if result.is_ok() {
            Phase::Restored
        } else {
            Phase::RollbackFailed
        };
        result
    } else {
        finish_release(slot, receipt, unfinished, log.as_deref())
    }
}

fn finish_release(
    slot: &SharedSlot,
    receipt: Receipt,
    mut unfinished: Option<Box<Journal>>,
    log: Option<&LogRuntime>,
) -> io::Result<()> {
    let mut terminal = receipt.into_terminal();
    if let (Some(older), Some(newer)) = (&mut terminal, &unfinished) {
        older.cede_to(newer);
    }
    // Both receipts refer to the same logical destination. Collect any
    // notification from the first one until the second one is settled.
    let mut dirty = false;
    let remaining = unfinished.as_mut().map_or(Ok(()), |undo| {
        let first = if terminal.is_some() {
            Refresh::Collect(&mut dirty)
        } else {
            Refresh::IfChanged
        };
        undo.revert(None, log, first)
    });
    let refresh = if unfinished.as_ref().is_some_and(|undo| undo.blocked()) {
        // Successful independent fields must not publish an unconfirmed
        // live-target write from the same store.
        Refresh::Withhold
    } else if dirty {
        Refresh::Required
    } else {
        Refresh::IfChanged
    };
    let original = terminal
        .as_mut()
        .map_or(Ok(()), |undo| undo.revert(None, log, refresh));
    let pending = unfinished.filter(|journal| !journal.is_empty());
    let work = terminal.filter(|journal| !journal.is_empty());
    let phase = if pending.is_some() || work.is_some() {
        Phase::ReleaseFailed
    } else {
        Phase::Restored
    };
    {
        let mut owner = lock(slot);
        owner.phase = phase;
        owner.unfinished = pending;
        owner.receipt = work.map_or(Receipt::Empty, Receipt::Remaining);
    }
    match (remaining, original) {
        (Err(undo), Err(release)) => Err(io::Error::other(format!("{undo}; {release}"))),
        (undo, release) => undo.and(release),
    }
}
