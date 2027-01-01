// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A physical listener may be borrowed during a reload. State and permission
//! changes become visible only when the host commits the whole generation.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use crate::api_runtime::bridge::PublishedView;
use crate::api_runtime::capabilities::Entry;
use crate::api_runtime::tcp_diagnostics::TcpListenerDiagnostics;
use crate::event_bus::CapabilityRefresh;

mod replay;
use replay::ReplayScope;

use super::{
    ApiControlBridge, ApiEndpointState, ApiHandoffHandle, ApiHandoffSet, ApiPhysicalListener,
    ApiStartError,
};

#[cfg(test)]
mod event_history;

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
    pub(super) operation_limits: weneed_config_adapter::ManagementOperationLimits,
    pub(super) listeners: ApiHandoffHandle,
    pub(super) tcp_diagnostics: Weak<TcpListenerDiagnostics>,
    pub(super) capability_owner: Weak<CapabilityRefresh>,
    pub(super) activate: tokio::sync::watch::Sender<bool>,
}

impl Publication {
    fn retire_previous(previous: &ApiHandoffSet) -> Option<PublishedView> {
        // Every entry of this owner shares its bridge. Metrics-only and
        // compatibility listeners have diagnostics but no native projection.
        let source = previous
            .listeners
            .iter()
            .map(|old| old.current_state())
            .find(|state| Entry::of(state).native())
            .or_else(|| previous.listeners.first().map(|old| old.current_state()))?;
        let view = source.bridge.retire_listeners();
        Entry::of(&source).native().then_some(view)
    }

    fn begin_publication(&mut self, replacing: bool) {
        for swap in &mut self.replacements {
            swap.revoke_changed_owner();
        }
        // The host callback installs the new generation and releases blocked
        // writers. Set admission first, after all fallible preparation ended.
        self.bridge.operations.publish_limits(self.operation_limits, replacing);
    }

    fn publish(self, previous: Option<PublishedView>, prior: Option<&ReplayScope>) {
        let previous = previous.unwrap_or_else(|| PublishedView::Announced(self.bridge.availability()));
        // Rebind can finish before the staged registry rotates its trust.
        // Compare live authorities after host publication, before dispatch.
        if prior.is_some_and(|scope| scope.differs(&self.listeners))
            || self.replacements.iter().any(|swap| swap.auth_changed)
        {
            self.bridge.event_bus.advance_auth_boundary();
        }
        let mut policy_changed = false;
        for swap in self.replacements {
            let before = Entry::of(&swap.previous);
            let after = Entry::of(&swap.next);
            policy_changed |= (before.native() || after.native()) && before != after;
            swap.install();
        }
        self.activate.send_replace(true);
        self.bridge.publish_listeners(
            self.capability_owner, previous, policy_changed, self.tcp_diagnostics,
        );
    }
}

struct Transition {
    replay: ReplayScope,
    recovering: Cell<bool>,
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

#[cfg(test)]
fn changed_listeners(next: &ApiHandoffSet) -> bool {
    let handle = next.handoff_handle();
    HANDOFF.with(|stack| {
        stack.borrow().last().is_some_and(|handoff| handoff.replay.differs(&handle))
    })
}

pub(super) fn stage(mut publication: Publication) -> Result<(), ApiStartError> {
    let current = HANDOFF.with(|stack| stack.borrow().last().cloned());
    if let Some(transition) = current {
        if transition.pending.borrow().is_some() {
            return Err(ApiStartError::Cancelled);
        }
        transition.pending.replace(Some(publication));
    } else {
        publication.begin_publication(false);
        publication.publish(None, None);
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
        self.transition.recovering.set(true);
    }

    /// Disarm the old listening sockets before an incompatible rebind, while
    /// handing the old response workers back to the host for deferred joining.
    #[must_use]
    pub fn release_for_rebind(&self, timeout: Duration) -> (ApiHandoffSet, bool) {
        let retiring = self.transition.previous.take();
        let started = Instant::now();
        for old in &retiring.listeners {
            old.current_state().bridge.retire_listeners();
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
        let mut pending = self.transition.pending.take();
        let mut previous = self.transition.previous.take();
        let mut retiring = ApiHandoffSet::default();
        // Read the old projection before publish_host forwards backend handles.
        // Only the committed listener set may then announce a change.
        let capabilities = Publication::retire_previous(&previous);
        previous.listeners.retain(|old| {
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
        if let Some(publication) = &mut pending {
            // A recovery reconstructs the previous owner, not a new limit set.
            publication.begin_publication(!self.transition.recovering.get());
        }
        let result = publish_host();
        if let Some(publication) = pending {
            publication.publish(capabilities, Some(&self.transition.replay));
        } else {
            self.transition.replay.disable();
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
    let listeners: Vec<_> = handle
        .into_iter()
        .flat_map(|h| h.listeners.iter())
        .filter_map(Weak::upgrade)
        .filter(|physical| physical.try_retain())
        .collect();
    let transition = Rc::new(Transition {
        replay: ReplayScope::capture(&listeners),
        recovering: Cell::new(false),
        previous: RefCell::new(ApiHandoffSet { listeners }),
        pending: RefCell::new(None),
    });
    HANDOFF.with(|stack| stack.borrow_mut().push(Rc::clone(&transition)));
    ApiHandoffGuard { transition }
}

#[cfg(test)]
#[path = "api_publication.rs"]
mod api_publication;
