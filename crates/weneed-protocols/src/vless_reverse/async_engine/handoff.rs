// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A candidate can borrow working reverse transports while the old generation
//! still owns them. Only adoption transfers ownership and changes dispatchers.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use super::super::ledger::DrainTrigger;
use super::activation::{BridgeChange, BridgeStartup};
use super::bridge::{BridgeGeneration, BridgePool};
use super::portal::PortalPool;
use super::runtime::{CloseBudget, ReverseShutdown};

type Digest = [u8; 32];

#[derive(Default)]
struct Pools {
    portals: HashMap<Digest, PortalPool>,
    bridges: HashMap<Digest, BridgePool>,
}

impl Pools {
    fn drain(self, budget: CloseBudget) -> ReverseShutdown {
        for pool in self.portals.values() {
            pool.begin_shutdown();
        }
        for pool in self.bridges.values() {
            pool.begin_shutdown();
        }
        let mut report = ReverseShutdown::default();
        for pool in self.portals.into_values() {
            report.record(pool.finish_shutdown(budget));
        }
        for pool in self.bridges.into_values() {
            report.record(pool.finish_shutdown(budget));
        }
        report
    }
}

#[derive(Default)]
struct Pending {
    portals: Vec<PortalPool>,
    replacements: Vec<(BridgePool, BridgeGeneration)>,
    supervisors: Vec<BridgePool>,
}

#[derive(Default)]
struct State {
    owned: Pools,
    release_parents: Option<weneed_reality_server_flight::CancellationToken>,
    pending: Pending,
    transfer: Option<Transfer>,
    reload_secs: Option<u64>,
    retired: Option<(u64, Duration)>,
}

#[derive(Default)]
struct Transfer {
    // A failed candidate may be followed by a recovery attempt. Only the
    // generation that actually started can adopt its staged changes.
    candidate: Weak<Mutex<State>>,
    grace: Option<u64>,
}

impl State {
    fn take_retired(&mut self) -> Option<(Pools, CloseBudget)> {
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

    fn adopt(&mut self, previous: &mut Pools) -> Vec<BridgeGeneration> {
        let pending = std::mem::take(&mut self.pending);
        let mut retired = Vec::with_capacity(pending.replacements.len());
        for pool in pending.portals {
            let digest = pool.0.digest;
            previous.portals.remove(&digest);
            self.owned.portals.insert(digest, pool);
        }
        for (pool, generation) in pending.replacements {
            let digest = pool.0.digest;
            previous.bridges.remove(&digest);
            retired.push(pool.update_generation(generation));
            self.owned.bridges.insert(digest, pool);
        }
        for pool in pending.supervisors {
            pool.start_supervisor();
        }
        retired
    }
}

#[derive(Clone, Default)]
pub struct ActiveReversePools {
    state: Arc<Mutex<State>>,
}

impl ActiveReversePools {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn portal(&self, digest: &Digest) -> Option<PortalPool> {
        self.lock().owned.portals.get(digest).cloned()
    }

    pub(super) fn portal_executor(&self) -> Option<Arc<super::runtime::ReverseIoRuntime>> {
        self.lock()
            .owned
            .portals
            .values()
            .next()
            .map(|pool| Arc::clone(&pool.0.io_runtime))
    }

    pub(super) fn bridge(&self, digest: &Digest) -> Option<BridgePool> {
        self.lock().owned.bridges.get(digest).cloned()
    }

    /// Collect the generation's owned and borrowed resources separately.
    ///
    /// # Errors
    /// Rejects invalid bridge endpoints or a cancelled handoff. No supervisor
    /// is started and no live dispatcher is modified on preparation failure.
    pub fn prepare(&self, startup: &BridgeStartup<'_>, previous: Option<&Self>) -> io::Result<()> {
        if previous.is_some_and(|old| Arc::ptr_eq(&old.state, &self.state)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot hand a pool to the same generation",
            ));
        }
        let mut owned = Pools::default();
        let mut pending = Pending::default();
        for pool in startup.services.portal_registry.all_pools() {
            let digest = pool.0.digest;
            if previous
                .and_then(|p| p.portal(&digest))
                .is_some_and(|p| Arc::ptr_eq(&p.0, &pool.0))
            {
                pending.portals.push(pool.clone());
            } else {
                owned.portals.insert(digest, pool.clone());
            }
        }
        for change in startup.prepare(previous)? {
            match change {
                BridgeChange::Replace(pool, generation) => {
                    pending.replacements.push((pool, generation));
                }
                BridgeChange::Start(pool) => {
                    owned.bridges.insert(pool.0.digest, pool.clone());
                    pending.supervisors.push(pool);
                }
            }
        }
        // Lock order throughout the transaction is previous then candidate.
        let mut source = previous.map(Self::lock);
        let mut state = self.lock();
        if let Some(parent) = source.as_mut() {
            let transfer = parent.transfer.as_mut().ok_or(io::ErrorKind::Interrupted)?;
            transfer.candidate = Arc::downgrade(&self.state);
        } else {
            for pool in pending.supervisors.drain(..) {
                pool.start_supervisor();
            }
        }
        if !startup.services.portal_registry.all_pools().is_empty() {
            state.release_parents = Some(startup.services.portal_registry.replaced.clone());
        }
        state.owned = owned;
        state.pending = pending;
        Ok(())
    }

    /// Close this generation's pools. During a full cutover, the transaction
    /// keeps the old pools available until either adoption or rollback.
    #[must_use]
    pub fn retire(&self, shutdown_secs: u64, limit: Duration) -> ReverseShutdown {
        let (discard, drain) = {
            let mut state = self.lock();
            state.retired = Some((shutdown_secs, limit));
            let pending = std::mem::take(&mut state.pending);
            let drain = if state.transfer.is_some()
                && (!state.owned.portals.is_empty() || !state.owned.bridges.is_empty())
            {
                None
            } else {
                state.take_retired()
            };
            (pending, drain)
        };
        drop(discard);
        match drain {
            Some((pools, budget)) => pools.drain(budget),
            None => ReverseShutdown {
                deferred: true,
                ..ReverseShutdown::default()
            },
        }
    }

    fn complete_transfer(&self, commit: bool) {
        let mut obsolete = Vec::new();
        let mut release_parents = None;
        let drain = {
            let mut previous = self.lock();
            let Some(transfer) = previous.transfer.take() else {
                return;
            };
            if commit {
                previous.reload_secs = transfer.grace;
                release_parents = previous.release_parents.take();
                if let Some(candidate) = transfer.candidate.upgrade() {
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
        // Dispatcher and endpoint drops may stop runtimes. Never run these
        // destructors under the generation or endpoint locks.
        if let Some(signal) = release_parents {
            signal.cancel();
        }
        drop(obsolete);
        if let Some((pools, budget)) = drain {
            let report = pools.drain(budget);
            if !report.clean() {
                weneed_platform_net::log_runtime::emit_global_runtime_warn(
                    "vlessReverse",
                    &format!("deferred pool cleanup failed: {report:?}"),
                );
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct ReverseReloadHandoffHandle {
    pub pools: ActiveReversePools,
}

thread_local! {
    static REVERSE_HANDOFF_STACK: RefCell<Vec<ActiveReversePools>> = const { RefCell::new(Vec::new()) };
}

pub struct ReverseReloadHandoffGuard {
    previous: ActiveReversePools,
    adopted: bool,
}

impl ReverseReloadHandoffGuard {
    pub fn configure_candidate(&self, reload_drain_secs: u64) {
        if let Some(transfer) = &mut self.previous.lock().transfer {
            transfer.grace = Some(reload_drain_secs);
        }
    }

    pub fn mark_adopted(&mut self) {
        self.previous.complete_transfer(true);
        self.adopted = true;
    }
}

impl Drop for ReverseReloadHandoffGuard {
    fn drop(&mut self) {
        REVERSE_HANDOFF_STACK.with(|stack| {
            stack.borrow_mut().pop();
        });
        if !self.adopted {
            self.previous.complete_transfer(false);
        }
    }
}

#[must_use]
pub fn enter_reverse_reload_handoff(
    handle: Option<&ReverseReloadHandoffHandle>,
) -> ReverseReloadHandoffGuard {
    let previous = handle.map_or_default(|h| h.pools.clone());
    previous.lock().transfer = Some(Transfer::default());
    REVERSE_HANDOFF_STACK.with(|s| s.borrow_mut().push(previous.clone()));
    ReverseReloadHandoffGuard {
        previous,
        adopted: false,
    }
}

#[must_use]
pub fn current_reverse_handoff() -> Option<ActiveReversePools> {
    REVERSE_HANDOFF_STACK
        .try_with(|s| s.borrow().last().cloned())
        .ok()
        .flatten()
}
