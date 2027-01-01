// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reserve the current owner only while the device executes a peer operation.
use super::{Arc, Mutations, Reservation, RuntimeGenerationState, RuntimeMutationError};

struct PeerReservation(Arc<RuntimeGenerationState>);

impl Drop for PeerReservation {
    fn drop(&mut self) {
        self.0.lock().reservation = Reservation::Open;
    }
}

impl PeerReservation {
    fn confirm(&self, changes_config: bool) -> (u64, bool) {
        let mut version = self.0.lock();
        if version.reservation == Reservation::PeerApplying {
            if changes_config {
                version.record(Mutations::Accounts);
            }
            // Event observers can now read the committed table. A competing
            // writer still has to wait until this reservation is dropped.
            version.reservation = Reservation::PeerPublished;
        }
        version.snapshot()
    }
}

impl RuntimeGenerationState {
    /// Dequeue is the execution gate. A queued request does not reserve a
    /// generation or delay reload while it waits for the device.
    pub(in crate::api_runtime) fn claim_peer(
        self: &Arc<Self>,
        expected: Option<u64>,
        changes_config: bool,
        current: impl FnOnce() -> bool,
    ) -> Option<super::PeerCommit> {
        let mut version = self.lock();
        version.check::<()>(expected).ok()?;
        if !current() {
            return None;
        }
        version.reservation = Reservation::PeerApplying;
        let reservation = PeerReservation(Arc::clone(self));
        Some(Box::new(move || reservation.confirm(changes_config)))
    }

    /// Only copy owned endpoint views here. Serialization, notifications and
    /// device I/O happen outside both the version and account-owner guards.
    pub(in crate::api_runtime) fn read_endpoints<T, E>(
        &self,
        read: impl FnOnce() -> Result<T, E>,
    ) -> Result<(u64, bool, T), RuntimeMutationError<E>> {
        let version = self.lock();
        let (config_gen, has_runtime_mutations) = version.snapshot();
        if matches!(
            version.reservation,
            Reservation::Reload | Reservation::PeerApplying
        ) {
            return Err(RuntimeMutationError::Conflict {
                config_gen,
                has_runtime_mutations,
            });
        }
        let data = read().map_err(RuntimeMutationError::Inner)?;
        Ok((config_gen, has_runtime_mutations, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_claim_and_reload_cannot_commit_over_each_other() {
        let state = Arc::new(RuntimeGenerationState::new());
        let claimed = state
            .claim_peer(Some(1), true, || true)
            .expect("device admitted");
        assert!(state.reserve_reload(None, true).is_err());
        assert!(state.mark_manual_mutation().is_err());
        assert_eq!(state.snapshot(), (1, false));
        drop(claimed);
        assert_eq!(state.snapshot(), (1, false), "device rejection");
        let reload = state.reserve_reload(None, true).expect("reload admitted");
        assert!(state.claim_peer(None, true, || true).is_none());
        assert_eq!(reload.commit(), 2);
        assert!(
            state.claim_peer(Some(1), true, || true).is_none(),
            "queued stale change"
        );
        assert!(
            state.claim_peer(None, true, || false).is_none(),
            "old manager"
        );
        let account = state
            .claim_peer(Some(2), true, || true)
            .expect("current owner");
        assert_eq!(account(), (3, true));
        assert_eq!(account(), (3, true), "commit is idempotent");
        assert!(state.reserve_reload(None, true).is_err());
        drop(account);
        let kick = state.claim_peer(Some(3), false, || true).expect("kick");
        assert_eq!(kick(), (3, true), "kicking does not change config");
        drop(kick);
        assert!(
            state
                .reserve_reload(None, false)
                .expect("compare accounts")
                .requires_account_match()
        );
    }

    #[test]
    fn peer_claim_does_not_clear_unknown_mutations() {
        let state = Arc::new(RuntimeGenerationState::new());
        let version = state.mark_manual_mutation().expect("unknown mutation");
        let apply = state
            .claim_peer(Some(version), true, || true)
            .expect("admitted");
        assert_eq!(apply(), (version + 1, true));
        drop(apply);
        assert!(state.reserve_reload(None, false).is_err());
    }

    #[test]
    fn endpoint_views_exclude_partial_edits_and_open_before_success_notification() {
        let state = Arc::new(RuntimeGenerationState::new());
        let read = || state.read_endpoints(|| Ok::<_, ()>("contents"));
        let claim = state.claim_peer(None, true, || true).expect("execution");
        assert!(matches!(
            read(),
            Err(RuntimeMutationError::Conflict {
                config_gen: 1,
                has_runtime_mutations: false
            })
        ));
        assert_eq!(claim(), (2, true));
        assert_eq!(read(), Ok((2, true, "contents")));
        assert!(state.claim_peer(None, false, || true).is_none());
        assert!(state.mark_manual_mutation().is_err());
        assert!(!state.sync(3, false));
        drop(claim);
        let reload = state.reserve_reload(Some(2), true).expect("reload");
        assert!(matches!(
            read(),
            Err(RuntimeMutationError::Conflict {
                config_gen: 2,
                has_runtime_mutations: true
            })
        ));
        drop(reload);
        assert_eq!(read(), Ok((2, true, "contents")));
        let kick = state.claim_peer(None, false, || true).expect("kick");
        assert!(read().is_err());
        assert_eq!(kick(), (2, true));
        assert_eq!(read(), Ok((2, true, "contents")));
        drop(kick);
        assert_eq!(read(), Ok((2, true, "contents")));
    }
}
