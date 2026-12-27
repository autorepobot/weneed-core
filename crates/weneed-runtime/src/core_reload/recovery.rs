// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A recovery candidate is prepared while the original generation is still
//! alive. Recovery may start it once, only after a clean candidate rollback.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{CoreReloadHost, CoreReloadRecovery, PreparedCorePlan};
use crate::core_host::{ReloadBindInventory, StagedCore};
use crate::{CoreRunReport, CoreStartFailure};

pub(crate) type RecoverySource = Arc<dyn Fn() -> Option<PreparedCorePlan> + Send + Sync>;

pub(super) struct Recovery {
    prepared: Box<PreparedCorePlan>,
    expected: ReloadBindInventory,
    generation: u64,
}

impl Recovery {
    pub(super) fn needs_datagrams_released(&self) -> bool {
        self.expected.shared_datagrams_overlap(self.prepared.bind_inventory())
    }
}

const LIMIT: Duration = Duration::from_secs(30);

pub(super) fn released(report: &CoreRunReport) -> bool {
    report.cleanup_failures().is_empty()
        && !report.cleanup_failures_truncated()
        && !report.shutdown_bound_exceeded()
}

impl CoreReloadHost {
    pub(super) fn prepare_recovery(&self, untracked: bool) -> Result<Recovery, CoreReloadRecovery> {
        use CoreReloadRecovery as Status;
        if untracked {
            return Err(Status::ChangesNotReproducible);
        }
        let active = self.active.as_ref().ok_or(Status::Unavailable)?;
        let source = active.recovery.as_ref().ok_or(Status::Unavailable)?;
        let control = active.control();
        let bridge = control.api_bridge();
        let _scope = crate::api_runtime::enter_reload_prepare_scope(
            Some(control.event_bus()),
            bridge.clone(),
        );
        let _budgets =
            crate::connection_budget::enter_resource_budget_scope(control.resource_budgets());
        let mut prepared = catch_unwind(AssertUnwindSafe(|| source()))
            .ok()
            .flatten()
            .ok_or(Status::PreparationFailed)?;
        let previous = bridge.and_then(|b| b.handles().inbound_accounts);
        let rebuilt = prepared
            .control()
            .api_bridge()
            .and_then(|b| b.handles().inbound_accounts);
        match (previous, rebuilt) {
            (Some(live), Some(next)) if live.same_effective_accounts(&next) => {}
            (None, None) if !self.has_runtime_mutations() => {}
            _ => return Err(Status::ChangesNotReproducible),
        }
        prepared.recovery = Some(Arc::clone(source));
        prepared.inherit_ntp_from(control.ntp_clock().as_deref());
        prepared.limit_recovery_time(LIMIT);
        Ok(Recovery {
            prepared: Box::new(prepared),
            expected: active.bind_inventory().clone(),
            generation: self.current_config_gen(),
        })
    }

    pub(super) fn recover_once(
        &mut self,
        staged: Result<Recovery, CoreReloadRecovery>,
        candidate: &CoreRunReport,
    ) -> Result<StagedCore, CoreReloadRecovery> {
        use CoreReloadRecovery as Status;
        let staged = staged?;
        if self.stopping.is_cancelled() || staged.generation != self.current_config_gen() {
            return Err(Status::Stopping);
        }
        if !released(candidate) {
            return Err(Status::UncleanRollback);
        }
        let started = Instant::now();
        let restored = staged.prepared.start_for_reload().map_err(|err| match err.failure() {
            CoreStartFailure::StartupTimeout { .. } => Status::TimedOut,
            _ => Status::RestartFailed,
        })?;
        let failure = if self.stopping.is_cancelled() || restored.instance.status().shutdown_requested() {
            Some(Status::Stopping)
        } else if started.elapsed() > LIMIT {
            Some(Status::TimedOut)
        } else if restored.instance.bind_inventory() != &staged.expected
            || restored.instance.status().terminal_report_available()
        {
            Some(Status::BindingsChanged)
        } else {
            None
        };
        if let Some(failure) = failure {
            super::cutover::retire_candidate(self, restored.instance);
            return Err(failure);
        }
        Ok(restored)
    }
}
