// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bind peer execution to both the original listener and its management owner.
use super::{ApiControlBridge, Arc, RuntimeMutationError};
use crate::api_runtime::CancellationToken;
use crate::inbound_accounts::{EndpointPeerCommand, InboundAccountError, InboundAccountManager};
use std::sync::Weak;

#[cfg(test)]
mod tests;

struct QueuedPeerClaim {
    bridge: Weak<ApiControlBridge>,
    accounts: Weak<InboundAccountManager>,
    revoked: CancellationToken,
    expected: Option<u64>,
    changes_config: bool,
}

impl QueuedPeerClaim {
    fn claim(self) -> Option<crate::api_runtime::generation::PeerCommit> {
        let bridge = self.bridge.upgrade()?;
        let accounts = self.accounts.upgrade()?;
        bridge
            .gen_state
            .claim_peer(self.expected, self.changes_config, || {
                bridge.peer_owner_is_current(&accounts, &self.revoked)
            })
    }
}

impl ApiControlBridge {
    /// A read captured before recovery must not use a retired account manager,
    /// even when the replacement preserved the numeric configuration version.
    pub(in crate::api_runtime) fn read_endpoint_view<T>(
        &self,
        accounts: &Arc<InboundAccountManager>,
        revoked: &CancellationToken,
        read: impl FnOnce(&InboundAccountManager) -> Result<T, InboundAccountError>,
    ) -> Result<(u64, bool, T), RuntimeMutationError<InboundAccountError>> {
        self.gen_state.read_endpoints(|| {
            let binding = self
                .bindings
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let current = binding
                .handles
                .inbound_accounts
                .as_ref()
                .filter(|current| !revoked.is_cancelled() && Arc::ptr_eq(current, accounts))
                .ok_or(InboundAccountError::PeerOwnerChanged)?;
            read(current)
        })
    }

    fn peer_owner_is_current(
        &self,
        accounts: &Arc<InboundAccountManager>,
        revoked: &CancellationToken,
    ) -> bool {
        !revoked.is_cancelled()
            && self
                .bindings
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .handles
                .inbound_accounts
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, accounts))
    }

    fn peer_conflict(&self) -> RuntimeMutationError<InboundAccountError> {
        let (config_gen, has_runtime_mutations) = self.gen_state.snapshot();
        RuntimeMutationError::Conflict {
            config_gen,
            has_runtime_mutations,
        }
    }

    pub(in crate::api_runtime) fn submit_peer<T, F, R>(
        self: &Arc<Self>,
        expected: Option<u64>,
        accounts: &Arc<InboundAccountManager>,
        revoked: &CancellationToken,
        changes_config: bool,
        prepare: impl FnOnce() -> Result<EndpointPeerCommand<T>, InboundAccountError>,
        accepted: impl FnOnce() -> F,
    ) -> Result<
        impl Future<Output = Result<R, InboundAccountError>> + Send,
        RuntimeMutationError<InboundAccountError>,
    >
    where
        T: Send + 'static,
        F: FnOnce(Result<(u64, bool, T), InboundAccountError>) -> R + Send + 'static,
        R: Send + 'static,
    {
        self.gen_state.try_checked(expected, |_, _| Ok(()))?;
        if !self.peer_owner_is_current(accounts, revoked) {
            return Err(self.peer_conflict());
        }
        let command = prepare().map_err(RuntimeMutationError::Inner)?;
        let queued = QueuedPeerClaim {
            bridge: Arc::downgrade(self),
            accounts: Arc::downgrade(accounts),
            revoked: revoked.clone(),
            expected,
            changes_config,
        };
        let result = command.queue_with(move || queued.claim(), accepted);
        match result {
            Err(InboundAccountError::PeerOwnerChanged) => Err(self.peer_conflict()),
            other => other.map_err(RuntimeMutationError::Inner),
        }
    }
}
