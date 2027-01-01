// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A reload reserves the current version across preparation and cutover.
//! No mutex guard is held while performing I/O, waiting for a host, or publishing.

use std::sync::{Arc, Mutex, MutexGuard};

mod peer_change;

pub(super) type PeerCommit = Box<dyn Fn() -> (u64, bool) + Send>;

/// Result of an optimistic-concurrency control transaction under [`RuntimeGenerationState`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeMutationError<E> {
    Conflict {
        config_gen: u64,
        has_runtime_mutations: bool,
    },
    Inner(E),
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Mutations {
    #[default]
    Clean,
    Accounts,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reservation {
    Open,
    Reload,
    PeerApplying,
    PeerPublished,
}

struct Version {
    number: u64,
    mutations: Mutations,
    reservation: Reservation,
}

impl Version {
    fn record(&mut self, kind: Mutations) {
        self.number = self.number.saturating_add(1);
        if self.mutations != Mutations::Unknown {
            self.mutations = kind;
        }
    }

    fn snapshot(&self) -> (u64, bool) {
        (self.number, self.mutations != Mutations::Clean)
    }

    fn check<E>(&self, expected: Option<u64>) -> Result<(), RuntimeMutationError<E>> {
        if self.reservation != Reservation::Open
            || expected.is_some_and(|version| version != self.number)
        {
            return Err(RuntimeMutationError::Conflict {
                config_gen: self.number,
                has_runtime_mutations: self.mutations != Mutations::Clean,
            });
        }
        Ok(())
    }
}

/// Process-local version state shared only by generations of one host.
pub struct RuntimeGenerationState {
    state: Mutex<Version>,
}

impl Default for RuntimeGenerationState {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeGenerationState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(Version {
                number: 1,
                mutations: Mutations::Clean,
                reservation: Reservation::Open,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Version> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[must_use]
    pub fn config_gen(&self) -> u64 {
        self.lock().number
    }

    #[must_use]
    pub fn has_runtime_mutations(&self) -> bool {
        self.lock().mutations != Mutations::Clean
    }

    #[must_use]
    pub fn snapshot(&self) -> (u64, bool) {
        self.lock().snapshot()
    }

    /// # Errors
    /// Refuses a stale or reserved version. Unknown changes cannot be reconciled automatically.
    pub fn try_mutate<T, E>(
        &self,
        expected: Option<u64>,
        f: impl FnOnce(u64) -> Result<T, E>,
    ) -> Result<(u64, T), RuntimeMutationError<E>> {
        self.mutate(expected, Mutations::Unknown, || true, f)
    }

    pub(super) fn try_account_mutation<T, E>(
        &self,
        expected: Option<u64>,
        current: impl FnOnce() -> bool,
        f: impl FnOnce(u64) -> Result<T, E>,
    ) -> Result<(u64, T), RuntimeMutationError<E>> {
        self.mutate(expected, Mutations::Accounts, current, f)
    }

    fn mutate<T, E>(
        &self,
        expected: Option<u64>,
        kind: Mutations,
        current: impl FnOnce() -> bool,
        f: impl FnOnce(u64) -> Result<T, E>,
    ) -> Result<(u64, T), RuntimeMutationError<E>> {
        let mut version = self.lock();
        version.check(expected)?;
        if !current() {
            return Err(RuntimeMutationError::Conflict {
                config_gen: version.number,
                has_runtime_mutations: version.mutations != Mutations::Clean,
            });
        }
        let val = f(version.number).map_err(RuntimeMutationError::Inner)?;
        version.record(kind);
        Ok((version.number, val))
    }

    /// # Errors
    /// Returns a conflict while switching generations or if the version is stale.
    pub fn try_checked<T, E>(
        &self,
        expected: Option<u64>,
        f: impl FnOnce(u64, bool) -> Result<T, E>,
    ) -> Result<(u64, bool, T), RuntimeMutationError<E>> {
        let version = self.lock();
        version.check(expected)?;
        let (number, dirty) = version.snapshot();
        let val = f(number, dirty).map_err(RuntimeMutationError::Inner)?;
        Ok((number, dirty, val))
    }

    /// # Errors
    /// Returns the reserved generation if a cutover is already in progress.
    pub fn mark_manual_mutation(&self) -> Result<u64, (u64, bool)> {
        let mut version = self.lock();
        if version.reservation != Reservation::Open {
            return Err(version.snapshot());
        }
        version.number = version.number.saturating_add(1);
        version.mutations = Mutations::Unknown;
        Ok(version.number)
    }

    #[must_use]
    pub fn sync(&self, config_gen: u64, has_runtime_mutations: bool) -> bool {
        let mut version = self.lock();
        if version.reservation != Reservation::Open {
            return false;
        }
        version.number = config_gen;
        version.mutations = if has_runtime_mutations {
            Mutations::Unknown
        } else {
            Mutations::Clean
        };
        true
    }

    /// # Errors
    /// Version matching and permission to discard changes are independent.
    /// A caller must compare known account changes against its prepared candidate.
    pub fn reserve_reload(
        self: &Arc<Self>,
        expected: Option<u64>,
        discard: bool,
    ) -> Result<ReloadReservation, (u64, bool)> {
        let mut version = self.lock();
        if version.reservation != Reservation::Open
            || expected.is_some_and(|n| n != version.number)
            || (!discard && version.mutations == Mutations::Unknown)
        {
            return Err(version.snapshot());
        }
        version.reservation = Reservation::Reload;
        Ok(ReloadReservation {
            owner: Arc::clone(self),
            mutations: version.mutations,
            discard,
        })
    }
}

#[must_use]
pub struct ReloadReservation {
    owner: Arc<RuntimeGenerationState>,
    mutations: Mutations,
    discard: bool,
}

impl ReloadReservation {
    #[must_use]
    pub fn has_untracked_changes(&self) -> bool {
        self.mutations == Mutations::Unknown
    }

    #[must_use]
    pub fn requires_account_match(&self) -> bool {
        self.mutations == Mutations::Accounts && !self.discard
    }

    #[must_use]
    pub fn had_mutations(&self) -> bool {
        self.mutations != Mutations::Clean
    }

    #[must_use]
    pub fn commit(self) -> u64 {
        let mut version = self.owner.lock();
        version.number = version.number.saturating_add(1);
        version.mutations = Mutations::Clean;
        version.number
    }
}

impl Drop for ReloadReservation {
    fn drop(&mut self) {
        self.owner.lock().reservation = Reservation::Open;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservation_blocks_concurrent_writes_and_releases_on_rollback() {
        let state = Arc::new(RuntimeGenerationState::new());
        let original = state.reserve_reload(None, false).expect("reserve");
        assert!(state.mark_manual_mutation().is_err());
        assert!(state.reserve_reload(Some(1), true).is_err());
        assert!(!state.sync(2, false));
        assert!(matches!(
            state.try_mutate(Some(1), |_| Ok::<_, ()>(())),
            Err(RuntimeMutationError::Conflict { .. })
        ));
        drop(original);
        assert_eq!(state.snapshot(), (1, false));
        let current = state.mark_manual_mutation().expect("manual change");
        assert!(state.reserve_reload(Some(current), false).is_err());
        let reserved = state
            .reserve_reload(Some(current), true)
            .expect("explicit discard");
        assert_eq!(reserved.commit(), 3);
        assert_eq!(state.snapshot(), (3, false));
    }
}
