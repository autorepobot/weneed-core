// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `vlessReverse` integration with the protocol-neutral [`crate::reverse`] two-phase
//! pool handoff container.

use std::any::Any;
use std::io;
use std::sync::Arc;

pub use crate::reverse::{
    ActiveReversePools, ReverseReloadHandoffGuard, ReverseReloadHandoffHandle, ReverseTransaction,
    current_reverse_handoff, enter_reverse_reload_handoff,
};
use crate::reverse::{
    CloseBudget, ReverseIoRuntime, ReversePoolDigest, ReversePoolHandle, ReverseShutdown,
    ReverseStartupContext,
};

use super::activation::{BridgeChange, BridgeStartup, prepare_vless_bridges};
use super::bridge::BridgePool;
use super::portal::PortalPool;

impl ReversePoolHandle for PortalPool {
    fn kind_label(&self) -> &'static str {
        "vlessReverse"
    }

    fn digest(&self) -> ReversePoolDigest {
        self.0.digest
    }

    fn portal_io_runtime(&self) -> Option<Arc<ReverseIoRuntime>> {
        Some(Arc::clone(&self.0.io_runtime))
    }

    fn begin_shutdown(&self) {
        Self::begin_shutdown(self);
    }

    fn finish_shutdown(&self, budget: CloseBudget) -> ReverseShutdown {
        Self::finish_shutdown(self, budget)
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

impl ReversePoolHandle for BridgePool {
    fn kind_label(&self) -> &'static str {
        "vlessReverse"
    }

    fn digest(&self) -> ReversePoolDigest {
        self.0.digest
    }

    fn begin_shutdown(&self) {
        Self::begin_shutdown(self);
    }

    fn finish_shutdown(&self, budget: CloseBudget) -> ReverseShutdown {
        Self::finish_shutdown(self, budget)
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

/// Stages `vlessReverse` Portal pools and Bridge supervisors into a [`ReverseTransaction`]
/// without mutating any live generation state until host commit.
///
/// # Errors
/// Returns an [`io::Error`] if preparing any candidate `vlessReverse` bridge outbound fails.
pub fn stage_vless_reverse(
    tx: &mut ReverseTransaction,
    startup: &ReverseStartupContext<'_>,
    previous: Option<&ActiveReversePools>,
) -> io::Result<()> {
    for pool in startup.services.portal_registry.all_pools() {
        let digest = pool.0.digest;
        if previous
            .and_then(|p| p.get::<PortalPool>(&digest))
            .is_some_and(|p| Arc::ptr_eq(&p.0, &pool.0))
        {
            tx.stage_reused_pool(pool.clone());
        } else {
            tx.stage_fresh_pool(pool.clone());
        }
    }

    for change in prepare_vless_bridges(startup, previous)? {
        match change {
            BridgeChange::Replace(pool, generation) => {
                tx.stage_reused_pool(pool.clone());
                let mut staged_gen = Some(generation);
                tx.stage_commit_action(
                    false,
                    Box::new(move || {
                        staged_gen.take().map(|gen_state| {
                            Box::new(pool.update_generation(gen_state)) as Box<dyn Any + Send>
                        })
                    }),
                );
            }
            BridgeChange::Start(pool) => {
                tx.stage_fresh_pool(pool.clone());
                tx.stage_commit_action(
                    true,
                    Box::new(move || {
                        pool.start_supervisor();
                        None
                    }),
                );
            }
        }
    }

    if !startup.services.portal_registry.all_pools().is_empty() {
        tx.add_release_signal(startup.services.portal_registry.replaced.clone());
    }
    Ok(())
}

/// Convenience helper committing a standalone `vlessReverse` preparation directly onto `pools`.
///
/// # Errors
/// Returns an [`io::Error`] if bridge preparation or transaction commit fails.
pub fn prepare_vless_reverse_pools(
    pools: &ActiveReversePools,
    startup: &BridgeStartup<'_>,
    previous: Option<&ActiveReversePools>,
) -> io::Result<()> {
    let mut tx = ReverseTransaction::default();
    stage_vless_reverse(&mut tx, startup, previous)?;
    pools.commit_transaction(tx, previous)
}
