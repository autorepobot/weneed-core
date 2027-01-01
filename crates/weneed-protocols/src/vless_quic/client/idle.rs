// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A device host fences network access before its final stop signal. Only a
//! parent which has actually served a stream can join the optional idle drain.
//! The registry never owns a transport or a supervisor through this directory.

use super::{Activity, ClientRegistry, Parent};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Instant;
use tokio::sync::watch;

type Entries<T> = Mutex<HashMap<usize, Weak<T>>>;
pub(super) type Directory = Entries<Parent>;

pub(super) struct Entry<T> {
    directory: Weak<Entries<T>>,
    id: usize,
}

impl<T> Entry<T> {
    fn attach(directory: &Arc<Entries<T>>, item: &Arc<T>) -> Self {
        // The allocation is alive for the entire registration. Its address
        // is an internal identity, never transmitted or used for access.
        let id = Arc::as_ptr(item).addr();
        directory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, Arc::downgrade(item));
        Self {
            directory: Arc::downgrade(directory),
            id,
        }
    }
}

impl<T> Drop for Entry<T> {
    fn drop(&mut self) {
        if let Some(items) = self.directory.upgrade() {
            items
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.id);
        }
    }
}

/// Weak access to the stream transports of one generation.
pub struct IdleClientMonitor(Weak<Directory>);

impl ClientRegistry {
    /// Install before publishing the host. Ordinary hosts keep their current
    /// shutdown path and do not allocate a second index.
    #[must_use]
    pub fn idle_monitor(&self) -> IdleClientMonitor {
        IdleClientMonitor(Arc::downgrade(self.idle_clients.get_or_init(Arc::default)))
    }

    pub(super) fn record_client(&self, parent: &Arc<Parent>) {
        if let Some(directory) = self.idle_clients.get() {
            parent
                .idle_entry
                .get_or_init(|| Entry::attach(directory, parent));
        }
    }
}

impl Activity {
    fn retire_unused(&mut self) -> bool {
        if self.retired || !self.idle() {
            return false;
        }
        #[cfg(feature = "transport-xhttp-h3")]
        if self.h3_posts != 0 || self.h3_packet_writers != 0 {
            return false;
        }
        // Admission and the timer consult this same watch value. New
        // reservations must reselect; retirement stays with the supervisor.
        self.retired = true;
        self.idle_until = Instant::now();
        true
    }
}

impl IdleClientMonitor {
    /// Only observe supervisors retired in this pass. Later dials cannot
    /// extend it and a concurrent grant cannot be taken away.
    #[must_use]
    pub fn begin(&self) -> RetiringClients {
        let Some(directory) = self.0.upgrade() else {
            return RetiringClients::default();
        };
        // Releasing the last reference can unregister the parent. Never
        // upgrade, inspect or drop a parent under the directory lock.
        let clients: Vec<_> = directory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        let mut done = Vec::new();
        for parent in clients.iter().filter_map(Weak::upgrade) {
            if !parent.aborted.is_cancelled()
                && !parent.lease.is_revoked()
                && parent.activity.send_if_modified(Activity::retire_unused)
            {
                done.push(parent.supervisor_done.clone());
            }
        }
        RetiringClients(done)
    }
}

#[derive(Default)]
pub struct RetiringClients(Vec<watch::Receiver<bool>>);

impl RetiringClients {
    /// The outer host always bounds this observation by its original deadline.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.0
            .iter()
            .any(|done| done.has_changed().is_ok() && !*done.borrow())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Activity {
        Activity {
            streams: 1,
            retired: false,
            idle_until: Instant::now() + std::time::Duration::from_secs(90),
            #[cfg(feature = "transport-xhttp-h3")]
            admitted: 1,
            #[cfg(feature = "transport-xhttp-h3")]
            h3_requests: 0,
            #[cfg(feature = "transport-xhttp-h3")]
            h3_packet_writers: 0,
            #[cfg(feature = "transport-xhttp-h3")]
            h3_posts: 0,
            #[cfg(feature = "transport-xhttp-h3")]
            parked: super::super::parked_carriers::Parked::default(),
        }
    }

    #[test]
    fn grant_and_idle_retirement_use_the_same_gate() {
        let state = watch::Sender::new(state());
        let mut signal = state.subscribe();
        let deadline = state.borrow().idle_until;
        assert!(!state.send_if_modified(Activity::retire_unused));
        assert_eq!(state.borrow().idle_until, deadline);
        state.send_modify(|state| state.streams -= 1);
        signal.mark_unchanged();
        assert!(state.send_if_modified(Activity::retire_unused));
        assert!(signal.has_changed().expect("parent still alive"));
        assert!(signal.borrow().retired);
        assert!(signal.borrow().idle_until <= Instant::now());
        assert!(!state.send_if_modified(Activity::retire_unused));
    }

    #[cfg(feature = "transport-xhttp-h3")]
    #[test]
    fn an_outstanding_http_exchange_cannot_be_retired() {
        let mut state = state();
        state.streams = 0;
        state.h3_requests = 1;
        assert!(!state.retire_unused());
        state.h3_requests = 0;
        state.h3_packet_writers = 1;
        assert!(!state.retire_unused());
        state.h3_packet_writers = 0;
        state.h3_posts = 1;
        assert!(!state.retire_unused());
        state.h3_posts = 0;
        assert!(state.retire_unused());
    }

    #[test]
    fn registrations_are_weak_and_leave_no_retired_slots() {
        let items = Arc::new(Entries::default());
        let first = Arc::new(1);
        let last = Arc::new(2);
        let old = Entry::attach(&items, &first);
        let new = Entry::attach(&items, &last);
        assert_eq!(Arc::strong_count(&first), 1);
        assert_eq!(items.lock().expect("registered").len(), 2);
        drop(old);
        assert_eq!(items.lock().expect("survivor").len(), 1);
        drop(new);
        assert!(items.lock().expect("empty directory").is_empty());
    }

    #[test]
    fn only_the_captured_supervisors_can_hold_up_completion() {
        let (send, receive) = watch::channel(false);
        let (aborted, other) = watch::channel(false);
        let retained = RetiringClients(vec![receive, other]);
        send.send(true).expect("completed");
        assert!(retained.pending());
        drop(aborted);
        assert!(!retained.pending());
    }
}
