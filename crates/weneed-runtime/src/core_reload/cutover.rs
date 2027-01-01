// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One attempt to switch active services and, if necessary, recover the
//! previous service. The admission lease covers the entire startup interval.

use std::io::ErrorKind;

use crate::api_runtime::{ApiCutoverFailure, ReloadReservation};
use crate::{CoreControl, CoreInstance, CoreRunReport, PreparedCorePlan};
use weneed_config_adapter::NativeLifecyclePlan;

use super::admission::{ADMISSION_TIMEOUT, Admission, RecoveryPlan};
use super::handoff::{Handoff, Preparation};
use super::{
    CoreReloadBlock, CoreReloadError, CoreReloadHost, CoreReloadOptions, CoreReloadPermissions,
    CoreReloadRecovery as Outcome,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReleaseState {
    NotRequired,
    Releasing,
    Confirmed,
    Unconfirmed,
}

impl ReleaseState {
    fn permits_recovery(self) -> bool {
        matches!(self, Self::NotRequired | Self::Confirmed)
    }

    fn failure_outcome(self) -> Option<Outcome> {
        (!self.permits_recovery()).then_some(Outcome::UncleanRollback)
    }

    fn finish(&mut self, released: bool, kind: ErrorKind) -> Result<(), CoreReloadError> {
        if released {
            *self = Self::Confirmed;
            return Ok(());
        }
        *self = Self::Unconfirmed;
        Err(CoreReloadError::Blocked(CoreReloadBlock::Admission(kind)))
    }
}

pub(super) struct Cutover {
    previous: CoreControl,
    admission: Admission,
    recovery: RecoveryPlan,
    handoff: Handoff,
    release_state: ReleaseState,
    allow_interruption: bool,
}

impl Cutover {
    pub(super) fn prepare(
        host: &mut CoreReloadHost,
        previous: CoreControl,
        preparation: Preparation,
        candidate: &PreparedCorePlan,
        grace_secs: u64,
        permissions: CoreReloadPermissions,
        untracked: bool,
    ) -> Result<Self, CoreReloadError> {
        host.reap_finished_drains();
        let updates = previous
            .rule_updates()
            .map(|lease| lease.suspend())
            .transpose()
            .map_err(|_| CoreReloadError::Blocked(CoreReloadBlock::RuleSetPublication))?;
        let (admission, recovery) = host.admit(candidate, permissions, untracked)?;
        if host.stopping.is_cancelled() || previous.status().shutdown_requested() {
            previous.request_shutdown();
            return Err(CoreReloadError::ActiveStopped);
        }
        host.release_conflicts(candidate.bind_inventory());
        let handoff = preparation.begin(&previous, grace_secs, updates);
        Ok(Self {
            previous,
            admission,
            recovery,
            handoff,
            release_state: ReleaseState::NotRequired,
            allow_interruption: permissions.allow_interruption,
        })
    }

    fn release(&mut self, host: &mut CoreReloadHost) -> Result<(), CoreReloadError> {
        let full = self.admission.full();
        if !full && !self.admission.stop_listeners() {
            return Ok(());
        }
        self.release_state = ReleaseState::Releasing;
        if !full {
            host.listeners.traffic = false;
            let released = self.previous.release_listeners(ADMISSION_TIMEOUT);
            return self.release_state.finish(released, ErrorKind::TimedOut);
        }
        if self.previous.has_active_sessions() {
            self.previous.emit_runtime_warning(
                "hot-reload detected overlapping shared-FD UDP/QUIC/WireGuard, TUN, or incompatible API endpoints, stopping active generation before binding candidate instead of parallel session drain",
            );
        }
        if self.admission.overlap.api_handoff_incompatible {
            host.listeners.api = false;
            let (retiring, released) = self.handoff.release_api_for_rebind(ADMISSION_TIMEOUT);
            host.retired_api.push(retiring);
            if !released {
                return self.release_state.finish(false, ErrorKind::TimedOut);
            }
        }
        self.handoff.stop_old();
        let old = host.active.take().ok_or(CoreReloadError::ActiveStopped)?;
        host.listeners.traffic = false;
        host.listeners.api = false;
        old.control().skip_shutdown_drain();
        let stopped = old.shutdown();
        let released = stopped.as_ref().is_ok_and(|report| report.cleanup_confirmed());
        let error_kind = if stopped.as_ref().is_ok_and(|report| report.shutdown_bound_exceeded()) {
            ErrorKind::TimedOut
        } else {
            ErrorKind::Other
        };
        host.retirement.record(stopped);
        // A cleanup error need not be a binding error, but this report
        // cannot prove release. Fail closed rather than start a replacement
        // or recovery generation with potentially outstanding ownership.
        self.release_state.finish(released, error_kind)
    }

    fn stopping(&self, host: &mut CoreReloadHost) -> bool {
        if host.stopping.is_cancelled()
            || (host.active.is_some() && self.previous.status().shutdown_requested())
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
        if let Err(error) = self.release(host) {
            self.handoff.discard_candidate();
            self.defer_recovery_api(host);
            if self.stopping(host) {
                return Err(CoreReloadError::ActiveStopped);
            }
            let Some(outcome) = self.release_state.failure_outcome() else {
                return Err(error);
            };
            // No candidate has started, but cancellation is irreversible.
            // Do not attempt to bind a recovery generation without proof
            // that the predecessor has released its conflicting resources.
            host.last_recovery = Some(outcome);
            self.previous.emit_runtime_warning(
                "hot-reload listener release was not confirmed; recovery skipped and affected listeners are no longer advertised",
            );
            return Err(error);
        }
        if self.stopping(host) {
            self.defer_recovery_api(host);
            return Err(CoreReloadError::ActiveStopped);
        }
        // Preserve the affected service group and the original reason even
        // if rolling back the candidate is itself unclean.
        let listeners_only = self.admission.stop_listeners();
        let missing = if self.admission.full() || listeners_only {
            self.recovery.as_ref().err().copied()
        } else {
            None
        };
        let staged = match candidate.start_for_reload() {
            Ok(instance) => instance,
            Err(error) => {
                self.handoff.discard_candidate();
                let recovery = self.restore(host, error.report(), reservation);
                host.last_recovery = Some(recovery);
                let failure = CoreReloadError::Start(error);
                return Err(match missing {
                    Some(reason) => CoreReloadError::Unrecovered {
                        receipt: ApiCutoverFailure::UnrecoveredStartup {
                            reason,
                            outcome: recovery,
                            listeners_only,
                        },
                        failure: Box::new(failure),
                    },
                    None => failure,
                });
            }
        };
        if self.stopping(host) {
            retire_candidate(host, staged.instance);
            self.defer_recovery_api(host);
            return Err(CoreReloadError::ActiveStopped);
        }
        if let Err(error) = self.handoff.promote_state() {
            staged.instance.control().skip_shutdown_drain();
            let stopped = staged.instance.shutdown();
            self.handoff.discard_candidate();
            let recovery = if let Ok(report) = &stopped {
                self.restore(host, report, reservation)
            } else {
                self.defer_recovery_api(host);
                Outcome::UncleanRollback
            };
            host.retirement.record(stopped);
            host.last_recovery = Some(recovery);
            let failure = CoreReloadError::StatePromotion(error);
            return Err(match missing {
                Some(reason) => CoreReloadError::Unrecovered {
                    receipt: ApiCutoverFailure::UnrecoveredStatePublication {
                        reason,
                        outcome: recovery,
                        listeners_only,
                    },
                    failure: Box::new(failure),
                },
                None => failure,
            });
        }
        self.previous
            .handoff_certificate_publication(&staged.instance.control());
        let started = staged.commit_generation();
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
        if !self.release_state.permits_recovery() || !failed.cleanup_confirmed() {
            self.defer_recovery_api(host);
            if self.admission.pause.is_some() {
                self.previous.stop_accepting_listeners();
                host.listeners.traffic = false;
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
                host.listeners.traffic = false;
                return Outcome::RebindFailed(error.kind());
            }
            return if host.listeners.intact() {
                Outcome::ListenersResumed
            } else {
                Outcome::UncleanRollback
            };
        }
        if !self.admission.full() && !self.admission.stop_listeners() {
            return if host.listeners.intact() {
                Outcome::Unchanged
            } else {
                Outcome::UncleanRollback
            };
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
            retire_candidate(host, restored.instance);
            self.defer_recovery_api(host);
            return Outcome::RestartFailed;
        }
        self.previous
            .handoff_certificate_publication(&restored.instance.control());
        let restored = restored.commit_generation();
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

#[cfg(test)]
mod release_state_tests {
    use std::net::SocketAddr;

    use crate::core_host::ReloadBindInventory;

    use super::super::ListenerAvailability;
    use super::*;

    #[test]
    fn only_confirmed_or_unneeded_release_allows_recovery() {
        assert!(ReleaseState::NotRequired.permits_recovery());
        for (released, expected) in [
            (true, ReleaseState::Confirmed),
            (false, ReleaseState::Unconfirmed),
        ] {
            let mut release = ReleaseState::Releasing;
            assert!(!release.permits_recovery());
            assert_eq!(release.finish(released, ErrorKind::TimedOut).is_ok(), released);
            assert_eq!(release, expected);
            assert_eq!(release.permits_recovery(), released);
        }
    }

    #[test]
    fn release_retry_preserves_other_listener_and_failure_receipt() {
        let traffic = [SocketAddr::from(([127, 0, 0, 1], 10001))];
        let api = [SocketAddr::from(([127, 0, 0, 1], 10002))];
        let mut original = ReloadBindInventory::default();
        original.extend_tcp_stoppable(&traffic);
        original.api_tcp.extend_from_slice(&api);

        for (traffic_up, api_up, expected_traffic, expected_api) in [
            (true, false, traffic.as_slice(), &[] as &[SocketAddr]),
            (false, true, &[] as &[SocketAddr], api.as_slice()),
        ] {
            let mut listeners = ListenerAvailability::ACCEPTING;
            let mut last_recovery = Some(Outcome::Rebuilt);
            listeners.begin_request(&mut last_recovery);
            assert_eq!(last_recovery, None);
            listeners.traffic = traffic_up;
            listeners.api = api_up;

            let mut release = ReleaseState::Releasing;
            assert!(release.finish(false, ErrorKind::TimedOut).is_err());
            last_recovery = release.failure_outcome();
            assert_eq!(last_recovery, Some(Outcome::UncleanRollback));
            assert!(listeners
                .confirmed_bindings(&original, || traffic_up, || api_up)
                .is_none());
            let (reported_traffic, reported_api) = listeners.advertised(&traffic, &api);
            assert_eq!(reported_traffic.as_ref(), expected_traffic);
            assert_eq!(reported_api.as_ref(), expected_api);

            listeners.begin_request(&mut last_recovery);
            assert_eq!(last_recovery, Some(Outcome::UncleanRollback));
            let view = listeners
                .confirmed_bindings(&original, || !traffic_up, || !api_up)
                .expect("confirmed listener release");
            assert_eq!(view.tcp_stoppable.as_slice(), expected_traffic);
            assert_eq!(view.api_tcp.as_slice(), expected_api);
            assert_eq!(original.tcp_stoppable.as_slice(), traffic.as_slice());
            assert_eq!(original.api_tcp.as_slice(), api.as_slice());

            listeners.installed(&mut last_recovery);
            assert!(listeners.intact());
            assert_eq!(last_recovery, None);
            let (reported_traffic, reported_api) = listeners.advertised(&traffic, &api);
            assert_eq!(reported_traffic.as_ref(), traffic.as_slice());
            assert_eq!(reported_api.as_ref(), api.as_slice());
        }
    }
}
