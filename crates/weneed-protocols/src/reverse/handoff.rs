// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Protocol-neutral two-phase hot-reload handoff container for reverse pools and supervisors.
//!
//! During candidate preparation, protocol modules stage new pools, borrowed unchanged pools,
//! and deferred [`ReverseCommitAction`] callbacks into a [`ReverseTransaction`] without
//! mutating any live generation state. Only host commit (`ReverseReloadHandoffGuard::mark_adopted`
//! or initial generation commit when `previous` is `None`) executes staged commit actions and
//! transfers ownership of borrowed handles, leaving untransferred pools in the retiring
//! generation to drain cleanly.

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;

use super::runtime::{CloseBudget, DrainTrigger, ReverseIoRuntime, ReverseShutdown};
use crate::inbound::InboundServices;
use crate::{CoreVlessClientConfig, PlatformNetwork, PolicyEnforcer, SocksSessionPolicy};

mod scope;
mod traffic;
pub use traffic::{ClaimFence, PoolActivity, PoolLease};
#[cfg(test)]
mod tests;
pub use scope::{ReverseReloadHandoffGuard, current_reverse_handoff, enter_reverse_reload_handoff};

pub type ReversePoolDigest = [u8; 32];
type PoolKey = (TypeId, ReversePoolDigest);

/// Shared host startup context passed to reverse protocol staging hooks.
pub struct ReverseStartupContext<'a> {
    pub services: &'a Arc<InboundServices>,
    pub platform: &'a PlatformNetwork,
    pub client: Option<&'a CoreVlessClientConfig>,
    pub enforcer: &'a Arc<PolicyEnforcer>,
    pub policy: SocksSessionPolicy,
}

/// Object-safe lifecycle handle implemented by each reverse Portal pool or responder supervisor.
pub trait ReversePoolHandle: Send + Sync + 'static {
    /// Short protocol/component label used for diagnostic warnings on non-clean deferred shutdown.
    fn kind_label(&self) -> &'static str;

    /// Returns the 32-byte `handoff_identity` digest identifying this pool within its concrete type.
    fn digest(&self) -> ReversePoolDigest;

    /// Returns an underlying Portal `ReverseIoRuntime` when this handle participates in sibling
    /// Portal reactor sharing.
    fn portal_io_runtime(&self) -> Option<Arc<ReverseIoRuntime>> {
        None
    }

    /// Work admitted through this generation's view of a reusable pool.
    fn activity(&self) -> Option<&PoolActivity> {
        None
    }

    /// Initiates non-blocking cancellation/shutdown before blocking `finish_shutdown` joins run.
    fn begin_shutdown(&self);

    /// Completes bounded drain and worker join under `budget`.
    fn finish_shutdown(&self, budget: CloseBudget) -> ReverseShutdown;

    fn as_any(&self) -> &(dyn Any + Send + Sync);
}

/// Deferred commit callback staged during candidate `prepare` and executed strictly on host commit.
///
/// Any returned boxed value (such as a replaced previous-generation dispatch context) is dropped
/// only after all `ActiveReversePools` internal mutexes are released.
pub trait ReverseCommitAction: Send + 'static {
    fn commit(self: Box<Self>) -> Option<Box<dyn Any + Send>>;
}

impl<F> ReverseCommitAction for F
where
    F: FnOnce() -> Option<Box<dyn Any + Send>> + Send + 'static,
{
    fn commit(self: Box<Self>) -> Option<Box<dyn Any + Send>> {
        (*self)()
    }
}

struct StagedAction {
    run_on_initial_without_previous: bool,
    action: Box<dyn ReverseCommitAction>,
}

/// Staged reverse pool transaction assembled during candidate preparation with zero side effects
/// on live generation pools.
#[derive(Default)]
pub struct ReverseTransaction {
    fresh: HashMap<PoolKey, Arc<dyn ReversePoolHandle>>,
    reused: Vec<(PoolKey, Arc<dyn ReversePoolHandle>)>,
    actions: Vec<StagedAction>,
    release_signals: Vec<CancellationToken>,
}

impl ReverseTransaction {
    /// Stages a newly created pool or supervisor owned immediately by the candidate generation
    /// (and drained automatically if the candidate fails before adoption).
    pub fn stage_fresh_pool<T: ReversePoolHandle>(&mut self, pool: T) {
        let key = (TypeId::of::<T>(), pool.digest());
        self.fresh.insert(key, Arc::new(pool));
    }

    /// Stages an unchanged pool or supervisor borrowed from `previous` whose ownership transfers
    /// to the candidate generation **only** when `mark_adopted` commits.
    pub fn stage_reused_pool<T: ReversePoolHandle>(&mut self, pool: T) {
        let key = (TypeId::of::<T>(), pool.digest());
        self.reused.push((key, Arc::new(pool)));
    }

    /// Stages a deferred commit callback.
    ///
    /// When `run_on_initial_without_previous` is `true` (e.g. starting a brand-new supervisor),
    /// [`ActiveReversePools::commit_transaction`] runs the action immediately if `previous` is
    /// `None`, or defers it until `mark_adopted` if `previous` is `Some`.
    /// When `run_on_initial_without_previous` is `false` (e.g. updating a reused pool's
    /// generation metadata), it runs strictly inside `adopt()` on reload commit.
    pub fn stage_commit_action(
        &mut self,
        run_on_initial_without_previous: bool,
        action: Box<dyn ReverseCommitAction>,
    ) {
        self.actions.push(StagedAction {
            run_on_initial_without_previous,
            action,
        });
    }

    /// Registers a cancellation token to be fired when **this** generation is later replaced
    /// by a committed successor reload.
    pub fn add_release_signal(&mut self, token: CancellationToken) {
        self.release_signals.push(token);
    }
}

#[derive(Default)]
struct OwnedPools {
    entries: HashMap<PoolKey, Arc<dyn ReversePoolHandle>>,
    // A transfer moves physical ownership, never responsibility for the
    // originating generation's already accepted requests.
    transferred: Vec<PoolActivity>,
}

impl OwnedPools {
    fn activities(&self) -> impl Iterator<Item = &PoolActivity> {
        self.entries.values().filter_map(|handle| handle.activity())
    }

    fn busy(&self) -> bool {
        self.activities().any(PoolActivity::busy)
            || self.transferred.iter().any(PoolActivity::local_busy)
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn drain(self, budget: CloseBudget) -> Vec<(&'static str, ReverseShutdown)> {
        for handle in self.entries.values() {
            handle.begin_shutdown();
        }
        let mut reports = Vec::with_capacity(self.entries.len());
        for handle in self.entries.into_values() {
            let label = handle.kind_label();
            let rep = handle.finish_shutdown(budget);
            reports.push((label, rep));
        }
        reports
    }

    fn drain_aggregated(self, budget: CloseBudget) -> ReverseShutdown {
        let mut total = ReverseShutdown::default();
        for (_label, rep) in self.drain(budget) {
            total.record(rep);
        }
        total
    }
}

#[derive(Default)]
struct PendingCommit {
    // A registration ends when the target is adopted or retired. An error
    // observer may keep the failed target itself alive during recovery.
    registration: Option<Arc<PendingTarget>>,
    reused: Vec<(PoolKey, Arc<dyn ReversePoolHandle>)>,
    actions: Vec<Box<dyn ReverseCommitAction>>,
}

struct PendingTarget {
    state: Weak<Mutex<State>>,
}

struct Transfer {
    reservation: Arc<()>,
    candidate: Weak<PendingTarget>,
    grace: Option<u64>,
}

#[derive(Default)]
struct State {
    owned: OwnedPools,
    release_signals: Vec<CancellationToken>,
    pending: PendingCommit,
    transfer: Option<Transfer>,
    reload_secs: Option<u64>,
    retired: Option<(u64, Duration)>,
}

impl State {
    fn available(&self) -> bool {
        self.retired.is_none() && self.transfer.is_none() && self.pending.registration.is_none()
    }

    fn take_retired(&mut self) -> Option<(OwnedPools, CloseBudget)> {
        let (shutdown_drain_secs, limit) = self.retired?;
        let trigger = self.reload_secs.map_or(
            DrainTrigger::Shutdown {
                shutdown_drain_secs,
            },
            |reload_drain_secs| DrainTrigger::Reload { reload_drain_secs },
        );
        Some((
            std::mem::take(&mut self.owned),
            CloseBudget {
                trigger,
                start: Instant::now(),
                limit,
            },
        ))
    }

    fn adopt(&mut self, previous: &mut OwnedPools) -> Vec<Box<dyn Any + Send>> {
        let pending = std::mem::take(&mut self.pending);
        for (key, handle) in pending.reused {
            if let Some(prior) = previous.entries.remove(&key)
                && let Some(activity) = prior.activity()
            {
                activity.transfer();
                previous.transferred.push(activity.clone());
            }
            self.owned.entries.insert(key, handle);
        }
        let mut obsolete = Vec::new();
        for action in pending.actions {
            if let Some(dropped) = action.commit() {
                obsolete.push(dropped);
            }
        }
        obsolete
    }
}

/// Active reverse pools and supervisors owned by one Core generation.
#[derive(Clone, Default)]
pub struct ActiveReversePools {
    state: Arc<Mutex<State>>,
    // Only the scoped view of the source carries a reservation.
    reservation: Option<Arc<()>>,
}

impl ActiveReversePools {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[must_use]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }

    /// Includes local claims on transferred pools and all users of pools still owned.
    #[must_use]
    pub fn has_work(&self) -> bool {
        self.lock().owned.busy()
    }

    /// An interrupt grant is local to the current generation. At capacity
    /// also prevent new work from racing an idle check.
    #[must_use]
    pub fn fence_claims(&self, require_idle: bool) -> Option<ClaimFence> {
        let state = self.lock();
        ClaimFence::acquire(state.owned.activities(), require_idle)
    }

    /// A later generation's grant cannot interrupt a previous claimant.
    #[must_use]
    pub fn has_inherited_work(&self) -> bool {
        self.lock().owned.activities().any(PoolActivity::inherited)
    }

    /// Atomically fence further claims once a retired generation can release
    /// all its pools. Explicit whole-host shutdown uses the normal stop path.
    #[must_use]
    pub fn try_finish_reload(&self, interrupt_local: bool) -> bool {
        let state = self.lock();
        let owned = &state.owned;
        if !interrupt_local && owned.busy() {
            return false;
        }
        PoolActivity::try_seal(owned.activities(), &owned.transferred, interrupt_local)
    }

    /// Returns `true` once [`Self::retire`] has marked this generation as retiring or shut down.
    #[must_use]
    pub fn is_retired(&self) -> bool {
        self.lock().retired.is_some()
    }

    fn reserve_transfer(&self) -> Self {
        let reservation = Arc::new(());
        let mut state = self.lock();
        if self.reservation.is_none() && state.available() {
            state.transfer = Some(Transfer {
                reservation: Arc::clone(&reservation),
                candidate: Weak::new(),
                grace: None,
            });
        }
        Self {
            state: Arc::clone(&self.state),
            reservation: Some(reservation),
        }
    }

    fn owns_transfer(&self, transfer: &Transfer) -> bool {
        self.reservation
            .as_ref()
            .is_some_and(|id| Arc::ptr_eq(id, &transfer.reservation))
    }

    fn eligible(&self, state: &State) -> bool {
        if self.reservation.is_some() {
            state
                .transfer
                .as_ref()
                .is_some_and(|t| self.owns_transfer(t))
        } else {
            state.retired.is_none()
        }
    }

    /// A full cutover stops the previous instance before the platform can
    /// prepare a live device. Only the already reserved transfer can still
    /// supply pools at this point. An ordinary retired handle stays closed.
    pub(crate) fn check_source(&self) -> io::Result<()> {
        if self.eligible(&self.lock()) {
            Ok(())
        } else {
            Err(io::ErrorKind::Interrupted.into())
        }
    }

    fn configure_transfer(&self, reload_drain_secs: u64) {
        if let Some(transfer) = self
            .lock()
            .transfer
            .as_mut()
            .filter(|t| self.owns_transfer(t))
        {
            transfer.grace = Some(reload_drain_secs);
        }
    }

    /// Looks up an active pool or supervisor of concrete type `T` by its 32-byte `handoff_identity`.
    #[must_use]
    pub fn get<T: ReversePoolHandle + Clone>(&self, digest: &ReversePoolDigest) -> Option<T> {
        let key = (TypeId::of::<T>(), *digest);
        let state = self.lock();
        if !self.eligible(&state) {
            return None;
        }
        state
            .owned
            .entries
            .get(&key)
            .and_then(|h| h.as_any().downcast_ref::<T>())
            .cloned()
    }

    /// Finds an active Portal `ReverseIoRuntime` belonging to concrete Portal pool type `T`
    /// so newly created sibling Portal pools of the same protocol share one reactor.
    ///
    /// Prefers handles whose admission slot is still open (`is_open() == true`), falling back to
    /// any matching handle if all handles in `owned` have begun closing so `sibling()` still
    /// surfaces [`io::ErrorKind::Interrupted`].
    #[must_use]
    pub fn portal_executor_of<T: ReversePoolHandle>(&self) -> Option<Arc<ReverseIoRuntime>> {
        let wanted = TypeId::of::<T>();
        let state = self.lock();
        if !self.eligible(&state) {
            return None;
        }
        let mut fallback = None;
        for ((tid, _), handle) in &state.owned.entries {
            if *tid == wanted
                && let Some(rt) = handle.portal_io_runtime()
            {
                if rt.is_open() {
                    return Some(rt);
                }
                if fallback.is_none() {
                    fallback = Some(rt);
                }
            }
        }
        fallback
    }

    /// Installs a prepared [`ReverseTransaction`] onto this generation, running initial startup
    /// actions immediately only when `previous` is `None` and deferring all hot-reload ownership
    /// transfers and updates until [`ReverseReloadHandoffGuard::mark_adopted`].
    ///
    /// # Errors
    /// For a reload, capture `previous` with [`current_reverse_handoff`] before
    /// starting a worker. A plain generation handle cannot register a target.
    /// Rejects stale, competing and self-referential registrations.
    pub fn commit_transaction(
        &self,
        tx: ReverseTransaction,
        previous: Option<&Self>,
    ) -> io::Result<()> {
        if previous.is_some_and(|old| self.ptr_eq(old)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot hand reverse pools to the same generation",
            ));
        }

        // A source cannot be a target. Check before taking the source lock
        // so even reciprocal registrations cannot form a lock cycle. Recheck
        // eligibility at publication in case the target has since changed.
        if self.reservation.is_some() || (previous.is_some() && !self.lock().available()) {
            return Err(io::ErrorKind::Interrupted.into());
        }

        let mut immediate_actions = Vec::new();
        let mut deferred_actions = Vec::new();
        for staged in tx.actions {
            if previous.is_none() && staged.run_on_initial_without_previous {
                immediate_actions.push(staged.action);
            } else {
                deferred_actions.push(staged.action);
            }
        }

        // Lock order throughout the transaction is strictly `previous` then `candidate`.
        let mut obsolete = Vec::new();
        {
            let mut source = previous.map(Self::lock);
            let transfer = match (previous, source.as_mut()) {
                (Some(owner), Some(parent)) => {
                    // Recheck identity under the same lock as publication.
                    let transfer = parent
                        .transfer
                        .as_mut()
                        .filter(|t| owner.owns_transfer(t))
                        .ok_or(io::ErrorKind::Interrupted)?;
                    if transfer.candidate.upgrade().is_some() {
                        return Err(io::ErrorKind::AlreadyExists.into());
                    }
                    Some(transfer)
                }
                _ => None,
            };
            let mut state = self.lock();
            if !state.available() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if let Some(transfer) = transfer {
                let target = Arc::new(PendingTarget {
                    state: Arc::downgrade(&self.state),
                });
                transfer.candidate = Arc::downgrade(&target);
                state.pending.registration = Some(target);
            } else {
                for action in immediate_actions {
                    if let Some(dropped) = action.commit() {
                        obsolete.push(dropped);
                    }
                }
            }
            for (key, handle) in tx.fresh {
                state.owned.entries.insert(key, handle);
            }
            state.pending.reused.extend(tx.reused);
            state.pending.actions.extend(deferred_actions);
            state.release_signals.extend(tx.release_signals);
        }
        drop(obsolete);
        Ok(())
    }

    /// Retires this generation's owned pools. During a live reload cutover, pools remain
    /// available until either adoption transfers unchanged pools or rollback restores this generation.
    #[must_use]
    pub fn retire(&self, shutdown_secs: u64, limit: Duration) -> ReverseShutdown {
        let (discard, drain) = {
            let mut state = self.lock();
            state.retired = Some((shutdown_secs, limit));
            let pending = std::mem::take(&mut state.pending);
            let drain = if state.transfer.is_some() && !state.owned.is_empty() {
                None
            } else {
                state.take_retired()
            };
            (pending, drain)
        };
        drop(discard);
        match drain {
            Some((pools, budget)) => pools.drain_aggregated(budget),
            None => ReverseShutdown {
                deferred: true,
                ..ReverseShutdown::default()
            },
        }
    }

    fn complete_transfer(&self, commit: bool) {
        let mut obsolete = Vec::new();
        let mut release_signals = Vec::new();
        let drain = {
            let mut previous = self.lock();
            if !previous
                .transfer
                .as_ref()
                .is_some_and(|t| self.owns_transfer(t))
            {
                return;
            }
            let Some(transfer) = previous.transfer.take() else {
                return;
            };
            if commit {
                previous.reload_secs = transfer.grace;
                release_signals = std::mem::take(&mut previous.release_signals);
                if let Some(candidate) =
                    transfer.candidate.upgrade().and_then(|t| t.state.upgrade())
                {
                    let mut current = candidate
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if current.retired.is_none() {
                        obsolete = current.adopt(&mut previous.owned);
                    }
                }
            }
            previous.take_retired()
        };

        for signal in release_signals {
            signal.cancel();
        }
        drop(obsolete);
        if let Some((pools, budget)) = drain {
            for (label, report) in pools.drain(budget) {
                if !report.clean() {
                    weneed_platform_net::log_runtime::emit_global_runtime_warn(
                        label,
                        &format!("deferred reverse pool cleanup failed: {report:?}"),
                    );
                }
            }
        }
    }
}

/// Handle stored by the Core reload host to pass the running generation's reverse pools into a candidate.
#[derive(Clone, Default)]
pub struct ReverseReloadHandoffHandle {
    pub pools: ActiveReversePools,
}
