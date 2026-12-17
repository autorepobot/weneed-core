// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One attempt to switch active services and, if necessary, recover the
//! previous service. The admission lease covers the entire startup interval.

use crate::api_runtime::ReloadReservation;
use crate::{CoreControl, CoreInstance, CoreRunReport, PreparedCorePlan};
use weneed_config_adapter::NativeLifecyclePlan;

use super::admission::{ADMISSION_TIMEOUT, Admission};
use super::handoff::{Handoff, Preparation};
use super::recovery::{self, Recovery};
use super::{CoreReloadError, CoreReloadHost, CoreReloadOptions, CoreReloadRecovery as Outcome};

pub(super) struct Cutover {
    previous: CoreControl,
    admission: Admission,
    recovery: Result<Recovery, Outcome>,
    handoff: Handoff,
    released: bool,
    allow_interruption: bool,
}

impl Cutover {
    pub(super) fn prepare(
        host: &mut CoreReloadHost,
        previous: CoreControl,
        preparation: Preparation,
        candidate: &PreparedCorePlan,
        grace_secs: u64,
        allow_interruption: bool,
        untracked: bool,
    ) -> Result<Self, CoreReloadError> {
        host.reap_finished_drains();
        let updates = previous
            .rule_updates()
            .map(|lease| lease.suspend())
            .transpose()
            .map_err(|_| CoreReloadError::Blocked(super::CoreReloadBlock::RuleSetPublication))?;
        let (admission, recovery) = host.admit(candidate, allow_interruption, untracked)?;
        if host.stopping.is_cancelled() || previous.status().shutdown_requested() {
            previous.request_shutdown();
            return Err(CoreReloadError::ActiveStopped);
        }
        host.release_conflicts(candidate.bind_inventory());
        let handoff = preparation.begin(
            &previous,
            grace_secs,
            updates,
        );
        Ok(Self {
            previous,
            admission,
            recovery,
            handoff,
            released: true,
            allow_interruption,
        })
    }

    fn release(&mut self, host: &mut CoreReloadHost) -> Result<(), CoreReloadError> {
        if self.admission.full() {
            if self.previous.has_active_sessions() {
                self.previous.emit_runtime_warning(
                    "hot-reload detected overlapping shared-FD UDP/QUIC/WireGuard, TUN, or incompatible API endpoints, stopping active generation before binding candidate instead of parallel session drain",
                );
            }
            if self.admission.overlap.api_handoff_incompatible {
                let (retiring, released) = self.handoff.release_api_for_rebind(ADMISSION_TIMEOUT);
                host.retired_api.push(retiring);
                if !released {
                    return Err(CoreReloadError::Blocked(super::CoreReloadBlock::Admission(
                        std::io::ErrorKind::TimedOut,
                    )));
                }
            }
            self.handoff.stop_old();
            let old = host.active.take().ok_or(CoreReloadError::ActiveStopped)?;
            host.accepting = false;
            old.control().skip_shutdown_drain();
            let stopped = old.shutdown();
            self.released = stopped
                .as_ref()
                .is_ok_and(|report| recovery::released(report));
            host.retirement.record(stopped);
        } else if self.admission.stop_listeners() {
            host.accepting = false;
            if !self.previous.release_listeners(ADMISSION_TIMEOUT) {
                return Err(CoreReloadError::Blocked(super::CoreReloadBlock::Admission(
                    std::io::ErrorKind::TimedOut,
                )));
            }
        }
        Ok(())
    }

    fn stopping(&self, host: &mut CoreReloadHost) -> bool {
        if host.stopping.is_cancelled()
            || (!self.admission.full() && self.previous.status().shutdown_requested())
        {
            self.previous.request_shutdown();
            host.last_recovery = Some(Outcome::Stopping);
            return true;
        }
        false
    }

    pub(super) fn start(
        mut self,
        host: &mut CoreReloadHost,
        candidate: PreparedCorePlan,
        lifecycle: NativeLifecyclePlan,
        reservation: ReloadReservation,
        options: CoreReloadOptions,
    ) -> Result<(), CoreReloadError> {
        if host.stopping.is_cancelled() || self.previous.status().shutdown_requested() {
            self.previous.request_shutdown();
            return Err(CoreReloadError::ActiveStopped);
        }
        self.release(host)?;
        if self.stopping(host) {
            self.defer_recovery_api(host);
            return Err(CoreReloadError::ActiveStopped);
        }
        let started = match candidate.start() {
            Ok(instance) => instance,
            Err(error) => {
                self.handoff.discard_candidate();
                let recovery = self.restore(host, error.report(), reservation);
                host.last_recovery = Some(recovery);
                return Err(CoreReloadError::Start(error));
            }
        };
        if self.stopping(host) {
            retire_candidate(host, started);
            self.defer_recovery_api(host);
            return Err(CoreReloadError::ActiveStopped);
        }
        if let Err(error) = self.handoff.promote_state() {
            started.control().skip_shutdown_drain();
            let stopped = started.shutdown();
            self.handoff.discard_candidate();
            let recovery = if let Ok(report) = &stopped {
                self.restore(host, report, reservation)
            } else {
                self.defer_recovery_api(host);
                Outcome::UncleanRollback
            };
            host.retirement.record(stopped);
            host.last_recovery = Some(recovery);
            return Err(CoreReloadError::StatePromotion(error));
        }
        let retiring_api = self.handoff.commit(&self.previous, &started, reservation, Some(options));
        host.retired_api.push(retiring_api);
        host.install(started, lifecycle, self.allow_interruption);
        Ok(())
    }

    fn restore(
        mut self,
        host: &mut CoreReloadHost,
        failed: &CoreRunReport,
        reservation: ReloadReservation,
    ) -> Outcome {
        if self.stopping(host) {
            self.defer_recovery_api(host);
            return Outcome::Stopping;
        }
        if !self.released || !recovery::released(failed) {
            self.defer_recovery_api(host);
            if self.admission.pause.is_some() {
                self.previous.stop_accepting_listeners();
                host.accepting = false;
            }
            return Outcome::UncleanRollback;
        }
        if let Some(pause) = self.admission.pause {
            let resumed = pause.resume(ADMISSION_TIMEOUT);
            if host.stopping.is_cancelled() || self.previous.status().shutdown_requested() {
                self.previous.request_shutdown();
                return Outcome::Stopping;
            }
            if let Err(error) = resumed {
                self.previous.stop_accepting_listeners();
                host.accepting = false;
                return Outcome::RebindFailed(error.kind());
            }
            return Outcome::ListenersResumed;
        }
        if !self.admission.full() && !self.admission.stop_listeners() {
            return Outcome::Unchanged;
        }
        let recovery = std::mem::replace(&mut self.recovery, Err(Outcome::Unavailable));
        let restored = match host.recover_once(recovery, failed) {
            Ok(instance) => instance,
            Err(reason) => {
                self.defer_recovery_api(host);
                return reason;
            }
        };
        if self.handoff.promote_state().is_err() {
            retire_candidate(host, restored);
            self.defer_recovery_api(host);
            return Outcome::RestartFailed;
        }
        let retiring_api = self.handoff.commit(&self.previous, &restored, reservation, None);
        host.retired_api.push(retiring_api);
        host.install(restored, host.active_lifecycle, self.allow_interruption);
        Outcome::Rebuilt
    }

    fn defer_recovery_api(&self, host: &mut CoreReloadHost) {
        if self.admission.full() && host.active.is_none() {
            let (retiring, _) = self.handoff.release_api_for_rebind(std::time::Duration::ZERO);
            host.retired_api.push(retiring);
        }
    }
}

pub(super) fn retire_candidate(host: &mut CoreReloadHost, instance: CoreInstance) {
    instance.control().skip_shutdown_drain();
    host.retirement.record(instance.shutdown());
}
