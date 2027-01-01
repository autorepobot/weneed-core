// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Old generations are supervised by the threads they already own. The reload
//! host keeps the owning handle and the generation's original interruption policy.

use std::sync::Arc;
use std::time::Duration;

use super::{CoreInstance, CoreReloadHost, CoreRetirementFailure, CoreRunReport, CoreWaitError};
use crate::core_host::{ReloadBindInventory, ReloadOverlapKind};
use weneed_config_adapter::NativeLifecyclePlan;

pub(super) struct DrainingGeneration {
    pub(super) instance: CoreInstance,
    bindings: ReloadBindInventory,
    protected: bool,
}

impl DrainingGeneration {
    pub(super) fn interrupt(&self) {
        let control = self.instance.control();
        control.skip_shutdown_drain();
        control.request_shutdown();
    }

    fn conflicts(&self, candidate: &ReloadBindInventory) -> bool {
        let control = self.instance.control();
        let bindings = if control.listeners_released() {
            &self.bindings
        } else {
            self.instance.bind_inventory()
        };
        bindings
            .assess_overlap_with_api_release(candidate, || {
                control.api_handoff_handle().is_some_and(|api| api.listeners_released())
            })
            .kind != ReloadOverlapKind::None
    }

    pub(super) fn conflicting_owner(
        &self,
        candidate: &ReloadBindInventory,
        allow_interruption: bool,
    ) -> Result<Option<super::CoreControl>, super::CoreReloadError> {
        if !self.conflicts(candidate) {
            return Ok(None);
        }
        if self.protected || !allow_interruption {
            return Err(super::CoreReloadError::Blocked(super::CoreReloadBlock::ProtectedGeneration));
        }
        Ok(Some(self.instance.control()))
    }
}

#[derive(Default)]
pub(super) struct RetirementTracker {
    pub(super) completed: usize,
    pub(super) failed: usize,
    pub(super) last_failure: Option<CoreRetirementFailure>,
}

impl RetirementTracker {
    pub(super) fn record_api(&mut self, clean: bool) {
        if !clean {
            self.failed = self.failed.saturating_add(1);
            self.last_failure = Some(CoreRetirementFailure::ApiListenerJoinFailed);
        }
    }

    pub(super) fn record(&mut self, result: Result<Arc<CoreRunReport>, CoreWaitError>) {
        self.completed = self.completed.saturating_add(1);
        let failure = match result {
            Ok(report) if report.is_clean() => return,
            Ok(report) => CoreRetirementFailure::UncleanReport(report),
            Err(CoreWaitError::SupervisorJoinPanicked) => {
                CoreRetirementFailure::SupervisorJoinPanicked
            }
            Err(error) => CoreRetirementFailure::Wait(error),
        };
        self.failed = self.failed.saturating_add(1);
        self.last_failure = Some(failure);
    }
}

impl CoreReloadHost {
    pub(super) fn release_conflicts(&mut self, candidate: &ReloadBindInventory) {
        let mut index = 0;
        while let Some(item) = self.draining.get(index) {
            if !item.conflicts(candidate) {
                index += 1;
                continue;
            }
            let retired = self.draining.swap_remove(index);
            retired.interrupt();
            self.retirement.record(retired.instance.wait());
        }
    }

    pub(super) fn install(
        &mut self,
        instance: CoreInstance,
        lifecycle: NativeLifecyclePlan,
        allow_interruption: bool,
    ) {
        self.listeners.installed(&mut self.last_recovery);
        self.instance_generation = self.instance_generation.saturating_add(1);
        let previous = std::mem::replace(&mut self.active_lifecycle, lifecycle);
        let Some(mut old) = self.active.replace(instance) else {
            return;
        };
        // Retired instances have no right to recreate listeners.
        old.recovery = None;
        let control = old.control();
        // This applies even to disjoint sockets. Otherwise an old listener can
        // replenish a supposedly draining generation with new connections.
        control.stop_accepting_listeners();
        let interrupt = allow_interruption && previous.reload_drain_secs == 0;
        let stop_now = (interrupt || !control.has_active_sessions())
            && control.try_finish_reverse_reload(interrupt);
        // A removed listener held by retired_api can reply independently.
        // This host cannot release that ownership while joining the old core.
        if stop_now && !control.api_handoff_handle()
            .is_some_and(|api| api.needs_deferred_join(&self.retired_api))
        {
            control.skip_shutdown_drain();
            self.retirement.record(old.shutdown());
            return;
        }
        // Never wait on a reply owned only by this generation on the
        // same call stack that must deliver the reload result.
        let grace = if stop_now {
            Some(Duration::ZERO)
        } else {
            allow_interruption.then(|| Duration::from_secs(previous.reload_drain_secs))
        };
        control.retire_after_drain(grace);
        self.draining.push(DrainingGeneration {
            bindings: old.bind_inventory().with_stoppable_listeners_released(),
            instance: old,
            protected: !allow_interruption,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_the_latest_failed_retirement_without_panic_payloads() {
        let mut tracker = RetirementTracker::default();
        tracker.record(Err(CoreWaitError::OwnerDroppedBeforeStart));
        tracker.record(Err(CoreWaitError::SupervisorJoinPanicked));
        assert_eq!((tracker.completed, tracker.failed), (2, 2));
        assert_eq!(
            tracker.last_failure,
            Some(CoreRetirementFailure::SupervisorJoinPanicked)
        );
    }
}
