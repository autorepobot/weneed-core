// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Physical ownership is independent of logical stream and diagnostic handles.

use std::sync::{Arc, Mutex};

use tokio::sync::watch;

use super::{AnyTlsSessionInner, AnyTlsSessionNetwork, CancellationToken};

enum NetworkState {
    Unscoped,
    Active(AnyTlsSessionNetwork),
    Released,
}

pub(super) struct SessionNetwork {
    #[cfg(feature = "tun-tcp")]
    scope: Option<crate::ResolverScope>,
    state: Mutex<NetworkState>,
}

impl SessionNetwork {
    pub(super) fn new(network: Option<AnyTlsSessionNetwork>) -> Self {
        Self {
            #[cfg(feature = "tun-tcp")]
            scope: network.as_ref().map(|active| active.lease.scope()),
            state: Mutex::new(network.map_or(NetworkState::Unscoped, NetworkState::Active)),
        }
    }

    // Snapshot callers hold session state. Never acquire the network lock here.
    #[cfg(feature = "tun-tcp")]
    pub(super) const fn scope(&self) -> Option<crate::ResolverScope> {
        self.scope
    }

    pub(super) fn with_scope<T>(
        &self,
        expected: Option<crate::ResolverScope>,
        operation: impl FnOnce() -> T,
    ) -> Result<T, crate::NetworkAdmissionError> {
        // The synchronous operation may lock session state after network admission.
        let state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*state {
            NetworkState::Unscoped => Ok(operation()),
            NetworkState::Active(network) => network.authority.with_establishment_admission(
                Some(&network.lease),
                expected,
                operation,
            ),
            NetworkState::Released => Err(crate::NetworkAdmissionError::Stopped),
        }
    }

    fn release(&self) {
        let previous = {
            let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::replace(&mut *state, NetworkState::Released)
        };
        drop(previous);
    }

    #[cfg(test)]
    pub(super) fn test_lease(&self) -> Option<crate::PathLease> {
        let state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*state {
            NetworkState::Active(active) => Some(active.lease.clone()),
            NetworkState::Unscoped | NetworkState::Released => None,
        }
    }
}

// Only the supervisor and its two I/O tasks share this owner. A dropped join
// handle must not let a detached worker escape the shutdown barrier.
pub(super) struct PhysicalOwner {
    session: Arc<AnyTlsSessionInner>,
    _ticket: watch::Receiver<()>,
}

impl PhysicalOwner {
    pub(super) fn new(session: Arc<AnyTlsSessionInner>, ticket: watch::Receiver<()>) -> Arc<Self> {
        Arc::new(Self { session, _ticket: ticket })
    }

    pub(super) fn session(&self) -> &Arc<AnyTlsSessionInner> {
        &self.session
    }

    pub(super) async fn run(self: Arc<Self>, worker: impl Future<Output = ()>) {
        worker.await;
        drop(self);
    }
}

impl Drop for PhysicalOwner {
    fn drop(&mut self) {
        // Release before the ticket field drops and wakes shutdown waiters.
        self.session.network.release();
    }
}

pub(super) struct StopWorkers(pub(super) CancellationToken);

impl Drop for StopWorkers {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
