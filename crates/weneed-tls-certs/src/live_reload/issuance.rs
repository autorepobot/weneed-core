// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A host can bind its listeners and still lose a reload. Never publish
//! storage changes on behalf of an uncommitted or retired host.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard};
use weneed_reality_server_flight::CancellationToken;

/// The same provider identity as its durable renewal ledger. Never carry
/// provider credentials, certificate material or publishing authority.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ReplacementScope {
    directory: PathBuf,
    fingerprint: String,
}

impl ReplacementScope {
    pub(crate) fn new(directory: &Path, fingerprint: &str) -> Self {
        Self {
            directory: directory.to_path_buf(),
            fingerprint: fingerprint.to_owned(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct Replaced {
    pub id: String,
    pub expires: u64,
}

type Pending = BTreeMap<ReplacementScope, BTreeMap<String, u64>>;

pub(crate) struct IssuanceLifecycle {
    #[cfg(test)]
    pub(crate) waiting: CancellationToken,
    committed: CancellationToken,
    retired: CancellationToken,
    access: RwLock<()>,
    replacements: Mutex<Pending>,
}

impl IssuanceLifecycle {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(test)]
            waiting: CancellationToken::new(),
            committed: CancellationToken::new(),
            retired: CancellationToken::new(),
            access: RwLock::new(()),
            replacements: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn commit(&self) {
        let _exclusive = self
            .access
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.committed.cancel();
    }

    fn ledger(&self) -> MutexGuard<'_, Pending> {
        self.replacements
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn register(&self, scope: ReplacementScope) {
        self.ledger().entry(scope).or_default();
    }

    pub(crate) fn observe(&self, scope: &ReplacementScope, fact: &Replaced) -> bool {
        let Some(_grant) = self.permission() else {
            return false;
        };
        self.ledger()
            .entry(scope.clone())
            .or_default()
            .insert(fact.id.clone(), fact.expires);
        true
    }

    pub(crate) fn pending(&self, scope: &ReplacementScope) -> Option<Replaced> {
        let _grant = self.permission()?;
        let ledger = self.ledger();
        let (id, expires) = ledger.get(scope)?.first_key_value()?;
        Some(Replaced {
            id: id.clone(),
            expires: *expires,
        })
    }

    pub(crate) fn persisted(&self, scope: &ReplacementScope, id: &str) {
        if let Some(entries) = self.ledger().get_mut(scope) {
            entries.remove(id);
        }
    }

    pub(super) fn retire_into(&self, successor: &Self) {
        if std::ptr::eq(self, successor) {
            return;
        }
        self.retire();
        if !self.committed.is_cancelled() {
            return;
        }
        // Interlock with activation only on the target. Never hold two host
        // access locks together. The old grant has already been revoked.
        let _exclusive = successor
            .access
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if successor.committed.is_cancelled() || successor.retired.is_cancelled() {
            return;
        }
        let pending = std::mem::take(&mut *self.ledger());
        let mut recipients = successor.ledger();
        for (scope, entries) in pending {
            if let Some(recipient) = recipients.get_mut(&scope) {
                recipient.extend(entries);
            }
        }
    }

    pub(super) fn retire(&self) {
        // A local commit already inside its critical section must finish
        // before handoff. Issuers awaiting a CA response hold no read guard.
        let _exclusive = self
            .access
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.retired.cancel();
    }

    /// Keep activation and retirement excluded even for a staged generation
    /// whose local counters can still be updated without publishing events.
    pub(super) fn publication_state(&self) -> (RwLockReadGuard<'_, ()>, bool) {
        let guard = self
            .access
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let published = self.committed.is_cancelled() && !self.retired.is_cancelled();
        (guard, published)
    }

    pub(crate) fn permission(&self) -> Option<RwLockReadGuard<'_, ()>> {
        let (guard, published) = self.publication_state();
        published.then_some(guard)
    }

    pub(crate) async fn wait(&self, stop: &CancellationToken) -> bool {
        #[cfg(test)]
        self.waiting.cancel();
        tokio::select! {
            biased;
            ()=stop.cancelled()=>false,
            ()=self.retired.cancelled()=>false,
            ()=self.committed.cancelled()=>self.permission().is_some(),
        }
    }

    pub(crate) async fn retired(&self) {
        self.retired.cancelled().await;
    }
}

#[cfg(test)]
#[path = "publication_wake.rs"]
mod publication_wake;
