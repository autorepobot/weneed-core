// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The client session already owns its first permit. Additional mappings
//! each require another permit. Permits of one ingress are interchangeable:
//! if the first worker exits before a sibling, release an extra permit then.

use std::sync::{Arc, Mutex};

pub(crate) struct AssociationSlots<P> {
    active: Mutex<Vec<Option<P>>>,
}

pub(crate) struct AssociationSlot<P>(Arc<AssociationSlots<P>>);

impl<P> AssociationSlots<P> {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn acquire<E>(
        self: &Arc<Self>,
        reserve: impl FnOnce(usize) -> Result<P, E>,
    ) -> Result<AssociationSlot<P>, E> {
        let mut slots = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let extra = if slots.is_empty() {
            None
        } else {
            Some(reserve(slots.len())?)
        };
        slots.push(extra);
        Ok(AssociationSlot(Arc::clone(self)))
    }
}

impl<P> Drop for AssociationSlot<P> {
    fn drop(&mut self) {
        let released = self
            .0
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop();
        drop(released);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_platform_net::connection_budget::ConnectionBudget;

    #[test]
    fn dropping_any_owner_releases_one_extra_slot() {
        let capacity = ConnectionBudget::new(2);
        let primary = capacity.reserve().expect("client session");
        let slots = AssociationSlots::new();
        let claim = || slots.acquire(|_| capacity.reserve().ok_or(()));
        let first = claim().expect("already admitted");
        let second = claim().expect("additional mapping");
        assert!(claim().is_err());
        assert_eq!(capacity.occupied(), 2);
        drop(first);
        assert_eq!(capacity.occupied(), 1);
        let third = claim().expect("released slot is reusable");
        drop(second);
        assert_eq!(capacity.occupied(), 1);
        drop(third);
        drop(primary);
        assert_eq!(capacity.occupied(), 0);
    }
}
