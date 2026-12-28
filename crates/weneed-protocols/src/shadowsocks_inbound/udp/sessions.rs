// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep the fallback FIFO and the live NAT table under the same owner.
//! An explicit session budget already limits admission and needs no FIFO.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

pub(super) struct Sessions<K, V> {
    entries: HashMap<K, V>,
    order: VecDeque<K>,
    limit: Option<usize>,
}

impl<K: Eq + Hash + Clone, V> Sessions<K, V> {
    pub(super) fn new(limit: Option<usize>) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            limit,
        }
    }

    pub(super) fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        let removed = self.entries.remove(key)?;
        self.order.retain(|entry| entry != key);
        Some(removed)
    }

    pub(super) fn retain(&mut self, keep: impl FnMut(&K, &mut V) -> bool) {
        self.entries.retain(keep);
        if self.order.len() > self.entries.len() {
            self.order.retain(|key| self.entries.contains_key(key));
        }
    }

    /// Return the displaced owner so the listener can cancel its worker.
    pub(super) fn insert(&mut self, key: K, value: V) -> Option<V> {
        let Some(limit) = self.limit else {
            return self.entries.insert(key, value);
        };
        if limit == 0 {
            return Some(value);
        }
        let displaced = if let Some(previous) = self.remove(&key) {
            Some(previous)
        } else if self.entries.len() >= limit {
            self.order
                .pop_front()
                .and_then(|old| self.entries.remove(&old))
        } else {
            None
        };
        self.order.push_back(key.clone());
        self.entries.insert(key, value);
        displaced
    }

    pub(super) fn into_values(self) -> impl Iterator<Item = V> {
        self.entries.into_values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_an_expired_session_cannot_hide_the_oldest_live_entry() {
        let mut sessions = Sessions::new(Some(2));
        assert_eq!(sessions.insert(1, "expired"), None);
        assert_eq!(sessions.insert(2, "oldest"), None);
        sessions.retain(|_, value| *value != "expired");
        assert_eq!(sessions.insert(3, "newer"), None);
        let evicted = sessions.insert(4, "newest");
        assert_eq!(
            sessions.entries.len(),
            2,
            "the FIFO cap applies to live entries"
        );
        assert_eq!(evicted, Some("oldest"));
        assert_eq!(sessions.get(&3), Some(&"newer"));
        assert_eq!(sessions.get(&4), Some(&"newest"));
        assert_eq!(sessions.into_values().count(), 2);
    }

    #[test]
    fn reusing_a_key_does_not_evict_its_replacement() {
        let mut sessions = Sessions::new(Some(2));
        assert_eq!(sessions.insert(1, "original"), None);
        assert_eq!(sessions.insert(2, "survivor"), None);
        assert_eq!(sessions.remove(&1), Some("original"));
        assert_eq!(sessions.insert(1, "replacement"), None);
        assert_eq!(sessions.insert(3, "latest"), Some("survivor"));
        assert_eq!(sessions.get(&1), Some(&"replacement"));
    }

    #[test]
    fn a_replaced_owner_goes_to_the_back_of_the_live_fifo() {
        let mut sessions = Sessions::new(Some(2));
        assert_eq!(sessions.insert(1, "first"), None);
        assert_eq!(sessions.insert(2, "second"), None);
        assert_eq!(sessions.insert(1, "replacement"), Some("first"));
        assert_eq!(sessions.insert(3, "third"), Some("second"));
        assert_eq!(sessions.order.len(), 2);
        assert_eq!(sessions.get(&1), Some(&"replacement"));
    }

    #[test]
    fn permit_limited_churn_keeps_no_fifo_history() {
        let mut sessions = Sessions::new(None);
        for key in 0..4096 {
            assert_eq!(sessions.insert(key, key), None);
            assert_eq!(sessions.remove(&key), Some(key));
        }
        assert!(sessions.entries.is_empty());
        assert!(
            sessions.order.is_empty(),
            "orphan FIFO entries: {}",
            sessions.order.len()
        );
    }
}
