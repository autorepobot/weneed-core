// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The reload driver owns a thread-local scope. Only its reserved pool
//! reference may cross into the device or proxy worker during activation.
use std::cell::RefCell;
use std::rc::Rc;

use super::{ActiveReversePools, ReverseReloadHandoffHandle};

thread_local! {
    static SCOPES: RefCell<Vec<Rc<ActiveReversePools>>> = const { RefCell::new(Vec::new()) };
}

/// Keeps a reverse pool transfer available to the candidate and its recovery
/// plan. Dropping an uncommitted scope releases the predecessor's ownership.
pub struct ReverseReloadHandoffGuard {
    previous: Rc<ActiveReversePools>,
    adopted: bool,
}

impl ReverseReloadHandoffGuard {
    pub fn configure_candidate(&self, reload_drain_secs: u64) {
        self.previous.configure_transfer(reload_drain_secs);
    }

    pub fn mark_adopted(&mut self) {
        self.previous.complete_transfer(true);
        self.adopted = true;
    }
}

impl Drop for ReverseReloadHandoffGuard {
    fn drop(&mut self) {
        SCOPES.with(|stack| {
            stack
                .borrow_mut()
                .retain(|entry| !Rc::ptr_eq(entry, &self.previous));
        });
        if !self.adopted {
            self.previous.complete_transfer(false);
        }
    }
}

#[must_use]
pub fn enter_reverse_reload_handoff(
    handle: Option<&ReverseReloadHandoffHandle>,
) -> ReverseReloadHandoffGuard {
    let owner = handle.map_or_default(|h| h.pools.clone());
    // A refused scope must shadow its parent instead of falling back to
    // initial startup or accidentally borrowing another host's handoff.
    let previous = Rc::new(owner.reserve_transfer());
    SCOPES.with(|stack| stack.borrow_mut().push(Rc::clone(&previous)));
    ReverseReloadHandoffGuard {
        previous,
        adopted: false,
    }
}

#[must_use]
pub fn current_reverse_handoff() -> Option<ActiveReversePools> {
    SCOPES.with(|stack| stack.borrow().last().map(|source| source.as_ref().clone()))
}
