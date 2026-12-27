// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Retired logical requests must not allocate a replacement slot when a
//! delayed GET or an already in-flight POST reaches the listener. Authentication
//! rotation has its own independent policy and status codes.

use super::policy_types::RegistryInner;
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::time::{Instant, sleep_until};

const RETENTION: Duration = Duration::from_secs(30);
const MAX_IDS: usize = 16_384;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Id {
    generation: u64,
    digest: [u8; 32],
}

impl Id {
    fn new(text: &str, generation: u64) -> Self {
        Self {
            generation,
            digest: weneed_stream_transport::hooks::sha256_bytes(text.as_bytes()),
        }
    }
}

/// A bounded window, independent of active and pending session quotas. Keys
/// contain no raw session IDs, references to a session or client credentials.
#[derive(Default)]
pub(super) struct Recent {
    ids: HashSet<Id>,
    expiry: VecDeque<(Instant, Id)>,
    sweeping: bool,
}

impl Recent {
    pub(super) fn contains(&mut self, text: &str, generation: u64) -> bool {
        self.purge(Instant::now());
        !self.ids.is_empty() && self.ids.contains(&Id::new(text, generation))
    }

    fn purge(&mut self, now: Instant) {
        while self.expiry.front().is_some_and(|(until, _)| *until <= now) {
            self.pop();
        }
    }

    fn pop(&mut self) {
        if let Some((_, id)) = self.expiry.pop_front() {
            self.ids.remove(&id);
        }
    }

    fn insert(&mut self, id: Id, now: Instant) {
        self.purge(now);
        if self.ids.contains(&id) {
            return;
        }
        if self.ids.len() >= MAX_IDS {
            self.pop();
        }
        self.ids.insert(id);
        self.expiry.push_back((now + RETENTION, id));
    }

    pub(super) fn record(&mut self, registry: &Arc<RegistryInner>, text: &str, generation: u64) {
        self.insert(Id::new(text, generation), Instant::now());
        if !self.sweeping {
            self.sweeping = true;
            registry
                .runtime
                .spawn(sweep(Arc::downgrade(registry), registry.stop.clone()));
        }
    }
}

async fn sweep(registry: Weak<RegistryInner>, stop: super::CancellationToken) {
    loop {
        let deadline = {
            let Some(inner) = registry.upgrade() else {
                return;
            };
            let mut state = inner.lock_registry();
            state.recent.purge(Instant::now());
            let Some(&(next, _)) = state.recent.expiry.front() else {
                state.recent = Recent::default();
                return;
            };
            next
        };
        tokio::select! {
            () = stop.cancelled() => return,
            () = sleep_until(deadline) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_expires_and_cannot_grow_or_renew_on_duplicates() {
        let mut history = Recent::default();
        let now = Instant::now();
        for n in 0..=MAX_IDS {
            history.insert(Id::new(&n.to_string(), 7), now);
        }
        let last = Id::new(&MAX_IDS.to_string(), 7);
        history.insert(last, now + Duration::from_secs(1));
        assert_eq!(history.ids.len(), MAX_IDS);
        assert_eq!(history.expiry.len(), MAX_IDS);
        assert!(!history.ids.contains(&Id::new("0", 7)));
        assert!(!history.ids.contains(&Id::new("1", 8)));
        assert!(history.ids.contains(&last));
        history.purge(now + RETENTION);
        assert!(history.ids.is_empty() && history.expiry.is_empty());
    }
}
