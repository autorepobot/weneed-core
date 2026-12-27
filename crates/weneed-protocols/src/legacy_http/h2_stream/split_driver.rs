// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read, write and retirement all poll the same HTTP/2 connection. The
//! transport only retains one reader waker, even when the two application
//! halves live in independent tasks. Register both before polling the driver.

use super::ClientIo;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker};

#[derive(Clone, Copy)]
pub(super) enum Half {
    Read,
    Write,
}

#[derive(Default)]
struct Waiting {
    read: Option<Waker>,
    write: Option<Waker>,
}

impl Waiting {
    fn slot(&mut self, side: Half) -> &mut Option<Waker> {
        match side {
            Half::Read => &mut self.read,
            Half::Write => &mut self.write,
        }
    }
}

struct Signal(Weak<Mutex<Waiting>>);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let Some(owner) = self.0.upgrade() else {
            return;
        };
        let Waiting { read, write } = std::mem::take(
            &mut *owner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        // Application wakers can run arbitrary code. Never wake or drop a
        // task while holding the registration lock.
        if let Some(reader) = read
            && !write.as_ref().is_some_and(|other| reader.will_wake(other))
        {
            reader.wake();
        }
        if let Some(writer) = write {
            writer.wake();
        }
    }
}

pub(super) struct DriverWake {
    waiting: Arc<Mutex<Waiting>>,
    signal: Waker,
}

impl Default for DriverWake {
    fn default() -> Self {
        let waiting = Arc::new(Mutex::new(Waiting::default()));
        let signal = Waker::from(Arc::new(Signal(Arc::downgrade(&waiting))));
        Self { waiting, signal }
    }
}

impl DriverWake {
    fn set(&self, side: Half, waker: Option<Waker>) {
        let previous = {
            let mut waiting = self
                .waiting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::replace(waiting.slot(side), waker)
        };
        drop(previous);
    }
}

#[test]
fn a_saved_transport_waker_cannot_keep_a_retired_caller_alive() {
    let owner = DriverWake::default();
    let handle = Arc::downgrade(&owner.waiting);
    let signal = owner.signal.clone();
    owner.set(Half::Read, Some(Waker::noop().clone()));
    owner.set(Half::Write, Some(Waker::noop().clone()));
    drop(owner);
    assert!(handle.upgrade().is_none());
    signal.wake_by_ref();
}

impl ClientIo {
    pub(super) fn poll_with_driver<T>(
        &mut self,
        side: Half,
        cx: &Context<'_>,
        operation: impl FnOnce(&mut Self, &mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        self.schedule.set(side, Some(cx.waker().clone()));
        let signal = self.schedule.signal.clone();
        let result = operation(self, &mut Context::from_waker(&signal));
        if result.is_ready() {
            self.schedule.set(side, None);
        }
        result
    }
}
