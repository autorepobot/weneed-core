// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Track admissions on an inbound multiplexed connection, including stream
//! headers in progress. Control frames never acquire a lease.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

enum Phase {
    Empty(Instant),
    InUse(usize),
    Retired,
}

struct Activity {
    phase: Mutex<Phase>,
    changed: Notify,
}

impl Activity {
    fn lock(&self) -> MutexGuard<'_, Phase> {
        self.phase
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The admission gate and the clock share a single ordering point.
#[derive(Clone)]
pub struct MuxActivity(Arc<Activity>);

impl Default for MuxActivity {
    fn default() -> Self {
        Self(Arc::new(Activity {
            phase: Mutex::new(Phase::Empty(Instant::now())),
            changed: Notify::new(),
        }))
    }
}

impl MuxActivity {
    #[must_use]
    pub fn retired(&self) -> bool {
        matches!(*self.0.lock(), Phase::Retired)
    }

    /// The peer supplied a complete framing end. Never treat loss of a
    /// carrier with a live child or a pending opening as an idle close.
    pub(crate) fn retire_if_empty(&self) -> bool {
        let mut phase = self.0.lock();
        match *phase {
            Phase::InUse(_) => false,
            Phase::Retired => true,
            Phase::Empty(_) => {
                *phase = Phase::Retired;
                drop(phase);
                self.0.changed.notify_waiters();
                true
            }
        }
    }

    /// A queued opening owns a lease until it is rejected or its handler exits.
    #[must_use]
    pub fn acquire(&self) -> Option<MuxLease> {
        let mut phase = self.0.lock();
        match &mut *phase {
            Phase::Retired => return None,
            Phase::Empty(_) => {
                *phase = Phase::InUse(1);
                drop(phase);
                self.0.changed.notify_waiters();
            }
            Phase::InUse(count) => *count = count.checked_add(1)?,
        }
        Some(MuxLease(Arc::clone(&self.0)))
    }

    /// Polling may be interrupted by control traffic or completed child tasks.
    /// The last release, not the next poll, starts a new empty interval.
    pub async fn retire_when_idle(&self, timeout: Option<Duration>) {
        let timeout = timeout.filter(|d| !d.is_zero());
        loop {
            let changed = self.0.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let deadline = {
                let mut phase = self.0.lock();
                match *phase {
                    Phase::Retired => return,
                    Phase::InUse(_) => None,
                    Phase::Empty(start) => {
                        let deadline = timeout.and_then(|span| start.checked_add(span));
                        if deadline.is_some_and(|limit| limit <= Instant::now()) {
                            *phase = Phase::Retired;
                            return;
                        }
                        deadline
                    }
                }
            };
            if let Some(limit) = deadline {
                tokio::select! {
                    () = &mut changed => {}
                    () = tokio::time::sleep_until(limit) => {}
                }
            } else {
                changed.await;
            }
        }
    }
}

/// Moving a session to another carrier releases the old carrier's lease.
pub struct MuxLease(Arc<Activity>);

impl Drop for MuxLease {
    fn drop(&mut self) {
        let mut phase = self.0.lock();
        if let Phase::InUse(count) = &mut *phase {
            if *count > 1 {
                *count -= 1;
                return;
            }
            *phase = Phase::Empty(Instant::now());
            drop(phase);
            self.0.changed.notify_waiters();
        }
    }
}
