// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An accepted, unclaimed standby owns physical I/O but no user flow.
//! Keep that subset consistent with the total without adding work to
//! reads, writes or ordinary stream creation.

use super::{LiveGuard, RawCounters};
use std::sync::{Arc, MutexGuard};

impl RawCounters {
    fn standby_count(&self) -> MutexGuard<'_, usize> {
        self.standby_io
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Only for natural generation retirement. Ordinary shutdown and
    /// diagnostics still require all physical I/O to be accounted for.
    #[must_use]
    pub fn has_non_standby_io(&self) -> bool {
        let idle = self.standby_count();
        self.io.values().0 != *idle
    }
}

pub(crate) struct StandbyIo {
    owner: Arc<RawCounters>,
    _physical: LiveGuard,
    waiting: bool,
}

impl StandbyIo {
    pub(crate) fn registering(owner: &Arc<RawCounters>) -> Self {
        Self {
            owner: Arc::clone(owner),
            _physical: LiveGuard::new(&owner.io),
            waiting: false,
        }
    }

    pub(crate) fn park(&mut self) {
        if !self.waiting {
            *self.owner.standby_count() += 1;
            self.waiting = true;
        }
    }

    pub(crate) fn claim(&mut self) {
        if self.waiting {
            *self.owner.standby_count() -= 1;
            self.waiting = false;
        }
    }

    pub(crate) fn transfer(&mut self, owner: &Arc<RawCounters>) {
        let mut next = Self::registering(owner);
        if self.waiting {
            next.park();
        }
        *self = next;
    }
}

impl Drop for StandbyIo {
    fn drop(&mut self) {
        // Withdraw the exemption before releasing the physical guard. The
        // retirement observer may temporarily see extra work, never less.
        self.claim();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepted_unclaimed_io_can_retire_without_a_deadline() {
        let old = Arc::new(RawCounters::default());
        let new = Arc::new(RawCounters::default());
        let mut registration = StandbyIo::registering(&old);
        assert!(old.has_non_standby_io());
        registration.park();
        assert!(!old.has_non_standby_io());
        assert_eq!(old.io.values(), (1, 1));
        let active = LiveGuard::new(&old.io);
        assert!(old.has_non_standby_io());
        registration.transfer(&new);
        assert!(old.has_non_standby_io());
        assert!(!new.has_non_standby_io());
        assert_eq!(old.io.values(), (1, 2));
        assert_eq!(new.io.values(), (1, 1));
        registration.claim();
        assert!(new.has_non_standby_io());
        drop((registration, active));
        assert_eq!(old.io.values(), (0, 2));
        assert_eq!(new.io.values(), (0, 1));
        assert!(!old.has_non_standby_io());
        assert!(!new.has_non_standby_io());
    }
}
