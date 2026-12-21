// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A read may have to drive the last submitted handshake write before
//! the peer can send anything. Preserve a concurrent flush waiter's wake.
use std::sync::{Arc, Mutex};
use std::task::{Wake, Waker};

#[derive(Default)]
struct Waiters {
    read: Option<Waker>,
    write: Option<Waker>,
}

#[derive(Default)]
pub(super) struct WriteWake(Mutex<Waiters>);

impl WriteWake {
    pub(super) fn register(&self, read: bool, waker: &Waker) {
        let mut waiters = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let target = if read {
            &mut waiters.read
        } else {
            &mut waiters.write
        };
        *target = Some(waker.clone());
    }

    pub(super) fn notify(&self, completed_read: Option<bool>) {
        let waiters = std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        // A join can poll both branches with the same task waker.
        // Skip only the branch which observed completion.
        for (reading, waiter) in [(true, waiters.read), (false, waiters.write)] {
            if completed_read != Some(reading)
                && let Some(waker) = waiter
            {
                waker.wake();
            }
        }
    }
}

impl Wake for WriteWake {
    fn wake(self: Arc<Self>) {
        self.notify(None);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.notify(None);
    }
}
