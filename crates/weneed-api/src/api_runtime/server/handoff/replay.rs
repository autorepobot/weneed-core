// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Replay can survive a listener rebuild only when its authorization is
//! unchanged. Keep policy snapshots and live counters, never socket owners.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use crate::api_runtime::{AuthFingerprint, PhysicalEndpointKey, WsTicketStore};
use crate::event_bus::EventBus;

use super::{ApiEndpointState, ApiHandoffHandle, ApiPhysicalListener, Replacement};

fn rotated(fingerprint: &AuthFingerprint, current: Option<&AtomicU64>) -> bool {
    current.is_some_and(|gen_handle| {
        gen_handle.load(Ordering::Acquire) != fingerprint.server_client_auth_gen
    })
}

fn stale(state: &ApiEndpointState) -> bool {
    state.acl_revoked
        || rotated(
            &state.auth_fingerprint,
            state.server_client_auth_gen_handle.as_deref(),
        )
}

struct Entry {
    fingerprint: AuthFingerprint,
    generation: Option<Arc<AtomicU64>>,
    denied: bool,
}

impl Entry {
    fn matches(&self, state: &ApiEndpointState) -> bool {
        !self.denied
            && !rotated(&self.fingerprint, self.generation.as_deref())
            && !stale(state)
            && self.fingerprint == state.auth_fingerprint
    }
}

pub(super) struct ReplayScope {
    entries: HashMap<PhysicalEndpointKey, Entry>,
    bus: Weak<EventBus>,
}

impl ReplayScope {
    pub(super) fn capture(previous: &[Arc<ApiPhysicalListener>]) -> Self {
        let mut entries = HashMap::with_capacity(previous.len());
        let mut bus = Weak::new();
        for listener in previous {
            let state = listener.current_state();
            entries.insert(
                listener.key.clone(),
                Entry {
                    fingerprint: state.auth_fingerprint.clone(),
                    generation: state.server_client_auth_gen_handle.clone(),
                    denied: state.acl_revoked,
                },
            );
            bus = Arc::downgrade(&state.bridge.event_bus);
        }
        Self { entries, bus }
    }

    pub(super) fn differs(&self, next: &ApiHandoffHandle) -> bool {
        self.entries.len() != next.listeners.len()
            || next.listeners.iter().any(|handle| {
                // A pending publication must not own a socket or keep it alive
                // on rollback. Missing authority cannot establish continuity.
                let Some(listener) = handle.upgrade() else {
                    return true;
                };
                !self
                    .entries
                    .get(&listener.key)
                    .is_some_and(|prior| prior.matches(&listener.current_state()))
            })
    }

    pub(super) fn disable(&self) {
        if let Some(bus) = self.bus.upgrade() {
            bus.advance_auth_boundary();
        }
    }
}

impl Replacement {
    fn stale_owner(&self, live: &Arc<ApiEndpointState>) -> bool {
        !Arc::ptr_eq(live, &self.previous)
            || live.auth_revoke.is_cancelled()
            || stale(live)
            || stale(&self.next)
    }

    /// A trust rotation or ACL transition can race staged listener reuse.
    pub(super) fn revoke_changed_owner(&mut self) {
        let live = self.physical.current_state();
        self.auth_changed |= self.stale_owner(&live);
        if self.auth_changed {
            self.previous.auth_revoke.cancel();
            if !Arc::ptr_eq(&live, &self.previous) {
                live.auth_revoke.cancel();
            }
        }
    }

    /// Revalidate under the same listener lock used for ACL transitions.
    /// The host callback can take time after the initial revocation pass.
    pub(super) fn install(self) {
        let mut active = self
            .physical
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let late = !self.auth_changed && self.stale_owner(&active);
        let mut next = self.next;
        if self.auth_changed || late {
            let state = Arc::make_mut(&mut next);
            state.auth_gen = active.auth_gen.saturating_add(1);
            state.acl_revoked |= active.acl_revoked;
            if state.auth_revoke.is_cancelled()
                || Arc::ptr_eq(&self.previous.ws_tickets, &state.ws_tickets)
            {
                state.renew_revocation();
                state.ws_tickets = Arc::new(WsTicketStore::new());
            }
            if late {
                state.bridge.event_bus.advance_auth_boundary();
            }
        }
        let retired = std::mem::replace(&mut *active, next);
        drop(active);
        if self.auth_changed || late {
            retired.auth_revoke.cancel();
        }
        #[cfg(unix)]
        if let Some(change) = self.acl_change {
            change.commit();
        }
    }
}
