// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A physical listener may be borrowed during a reload. State and permission
//! changes become visible only when the host commits the whole generation.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use crate::api_runtime::bridge::PublishedView;
use crate::api_runtime::capabilities::Entry;
use crate::event_bus::CapabilityRefresh;

use super::{
    ApiControlBridge, ApiEndpointState, ApiHandoffHandle, ApiHandoffSet, ApiPhysicalListener,
    ApiStartError,
};

pub(super) struct Replacement {
    pub(super) physical: Arc<ApiPhysicalListener>,
    pub(super) previous: Arc<ApiEndpointState>,
    pub(super) next: Arc<ApiEndpointState>,
    pub(super) auth_changed: bool,
    #[cfg(unix)]
    pub(super) acl_change: Option<crate::listener_socket::UnixAclChange>,
}

pub(super) struct Publication {
    pub(super) replacements: Vec<Replacement>,
    pub(super) bridge: Arc<ApiControlBridge>,
    pub(super) capability_owner: Weak<CapabilityRefresh>,
    pub(super) activate: tokio::sync::watch::Sender<bool>,
}

impl Publication {
    fn revoke_superseded_authority(&self) {
        for swap in &self.replacements {
            if swap.auth_changed {
                swap.previous.auth_revoke.cancel();
            }
        }
    }

    fn publish(self, previous: Option<PublishedView>) {
        let previous = previous.unwrap_or_else(|| PublishedView::Announced(self.bridge.availability()));
        let mut changed = false;
        let mut policy_changed = false;
        for swap in self.replacements {
            let before = Entry::of(&swap.previous);
            let after = Entry::of(&swap.next);
            policy_changed |= (before.native() || after.native()) && before != after;
            swap.physical.swap_state(swap.next);
            #[cfg(unix)]
            if let Some(change) = swap.acl_change {
                change.commit();
            }
            changed |= swap.auth_changed;
        }
        if changed {
            self.bridge.event_bus.advance_auth_boundary();
        }
        self.activate.send_replace(true);
        self.bridge.publish_capabilities(self.capability_owner, previous, policy_changed);
    }
}

struct Transition {
    previous: RefCell<ApiHandoffSet>,
    pending: RefCell<Option<Publication>>,
}

thread_local! {
    static HANDOFF: RefCell<Vec<Rc<Transition>>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn with_previous<T>(f: impl FnOnce(Option<&ApiHandoffSet>) -> T) -> T {
    let current = HANDOFF.with(|stack| stack.borrow().last().cloned());
    let previous = current.as_ref().map(|transition| transition.previous.borrow());
    f(previous.as_deref())
}

pub(super) fn stage(publication: Publication) -> Result<(), ApiStartError> {
    let current = HANDOFF.with(|stack| stack.borrow().last().cloned());
    if let Some(transition) = current {
        if transition.pending.borrow().is_some() {
            return Err(ApiStartError::Cancelled);
        }
        transition.pending.replace(Some(publication));
    } else {
        publication.revoke_superseded_authority();
        publication.publish(None);
    }
    Ok(())
}

/// Thread-local handoff lease. Dropping without commit preserves the old authority.
pub struct ApiHandoffGuard {
    transition: Rc<Transition>,
}

impl ApiHandoffGuard {
    /// Discard a failed binding before a single recovery attempt.
    pub fn discard(&self) {
        drop(self.transition.pending.take());
    }

    /// Disarm the old listening sockets before an incompatible rebind, while
    /// handing the old response workers back to the host for deferred joining.
    #[must_use]
    pub fn release_for_rebind(&self, timeout: Duration) -> (ApiHandoffSet, bool) {
        let retiring = self.transition.previous.take();
        let started = Instant::now();
        for old in &retiring.listeners {
            old.current_state().bridge.retire_capabilities();
            old.stop_accepting();
            old.current_state().auth_revoke.cancel();
            old.cancel_sessions();
        }
        let released = retiring.listeners.iter().all(|old| {
            old.wait_accept_released(timeout.saturating_sub(started.elapsed()))
        });
        (retiring, released)
    }

    /// End access on removed listeners before exposing any replacement state.
    #[must_use]
    pub fn commit(self) -> ApiHandoffSet {
        self.commit_with(|| ()).0
    }

    /// Revoke superseded authority before publishing shared host state, then enable
    /// replacement listeners. The host publication callback must not fail.
    #[must_use]
    pub fn commit_with<T>(self, publish_host: impl FnOnce() -> T) -> (ApiHandoffSet, T) {
        let pending = self.transition.pending.take();
        let mut previous = self.transition.previous.take();
        let mut retiring = ApiHandoffSet::default();
        // Read the old projection before publish_host forwards backend handles.
        // Only the committed listener set may then announce a change.
        let mut capabilities = None;
        previous.listeners.retain(|old| {
            let state = old.current_state();
            if capabilities.is_none() && Entry::of(&state).native() {
                capabilities = Some(state.bridge.retire_capabilities());
            }
            let retained = pending.as_ref().is_some_and(|publication| {
                publication
                    .replacements
                    .iter()
                    .any(|swap| Arc::ptr_eq(old, &swap.physical))
            });
            if !retained {
                old.stop_accepting();
                old.current_state().auth_revoke.cancel();
                old.cancel_sessions();
                retiring.listeners.push(Arc::clone(old));
            }
            retained
        });
        if let Some(publication) = &pending {
            publication.revoke_superseded_authority();
        }
        let result = publish_host();
        if let Some(publication) = pending {
            publication.publish(capabilities);
        }
        // Every retained physical listener also has a candidate ownership share.
        drop(previous);
        (retiring, result)
    }
}

impl Drop for ApiHandoffGuard {
    fn drop(&mut self) {
        HANDOFF.with(|stack| {
            // Keep nested host scopes independent even during unwinding.
            stack
                .borrow_mut()
                .retain(|entry| !Rc::ptr_eq(entry, &self.transition));
        });
    }
}

#[must_use]
pub fn enter_api_handoff(handle: Option<&ApiHandoffHandle>) -> ApiHandoffGuard {
    let listeners = handle
        .into_iter()
        .flat_map(|h| h.listeners.iter())
        .filter_map(Weak::upgrade)
        .filter(|physical| physical.try_retain())
        .collect();
    let transition = Rc::new(Transition {
        previous: RefCell::new(ApiHandoffSet { listeners }),
        pending: RefCell::new(None),
    });
    HANDOFF.with(|stack| stack.borrow_mut().push(Rc::clone(&transition)));
    ApiHandoffGuard { transition }
}
