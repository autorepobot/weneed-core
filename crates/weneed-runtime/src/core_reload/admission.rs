// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Classify a cutover before changing any active or retiring generation.

use std::time::Duration;

use super::recovery::Recovery;
use super::{CoreReloadBlock, CoreReloadError, CoreReloadHost, CoreReloadRecovery};
use crate::PreparedCorePlan;
use crate::core_host::{ReloadOverlapAssessment, ReloadOverlapKind};
use crate::native_socks_frontend::PausedAdmission;

pub(super) const ADMISSION_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) struct Admission {
    pub(super) overlap: ReloadOverlapAssessment,
    pub(super) pause: Option<PausedAdmission>,
}

impl Admission {
    pub(super) fn full(&self) -> bool {
        self.overlap.kind == ReloadOverlapKind::RequiresFullCutover
    }

    pub(super) fn stop_listeners(&self) -> bool {
        self.overlap.kind == ReloadOverlapKind::StoppableOnly && self.pause.is_none()
    }
}

impl CoreReloadHost {
    pub(super) fn admit(
        &mut self,
        candidate: &PreparedCorePlan,
        allow_interruption: bool,
        untracked: bool,
    ) -> Result<(Admission, Result<Recovery, CoreReloadRecovery>), CoreReloadError> {
        let current = self.active.as_ref().ok_or(CoreReloadError::ActiveStopped)?;
        let control = current.control();
        if self.stopping.is_cancelled() || control.status().shutdown_requested() {
            return Err(CoreReloadError::ActiveStopped);
        }
        let Some(mut bindings) = self.listeners.confirmed_bindings(
            current.bind_inventory(),
            || control.listeners_released(),
            || control.api_handoff_handle().is_some_and(|api| api.listeners_released()),
        ) else {
            self.last_recovery = Some(CoreReloadRecovery::UncleanRollback);
            return Err(CoreReloadError::Blocked(CoreReloadBlock::Admission(
                std::io::ErrorKind::TimedOut,
            )));
        };
        let next = candidate.bind_inventory();
        let mut overlap = bindings.assess_overlap(next);
        if self
            .draining
            .iter()
            .any(|generation| generation.blocks(next, allow_interruption))
        {
            return Err(CoreReloadError::Blocked(
                CoreReloadBlock::ProtectedGeneration,
            ));
        }
        let ingress = control.tcp_admission().filter(|_| self.listeners.traffic);
        if let Some(handle) = &ingress {
            bindings
                .tcp_stoppable
                .retain(|addr| !handle.addresses().contains(addr));
        }
        let release = overlap.kind == ReloadOverlapKind::StoppableOnly
            && bindings.assess_overlap(next).kind == ReloadOverlapKind::None;
        let recovery = self.classify_recovery(&mut overlap, release, untracked);
        let full = overlap.kind == ReloadOverlapKind::RequiresFullCutover;
        if full && !allow_interruption {
            // Shared descriptors can have live traffic outside stream accounting.
            return Err(CoreReloadError::Blocked(
                CoreReloadBlock::InterruptionRequired,
            ));
        }
        let limit = candidate.control().configured_limits().draining_generation_limit();
        let at_limit = !full
            && self.draining.len() >= limit
            && (!allow_interruption || self.active_lifecycle.reload_drain_secs != 0);
        let limit_error = || {
            CoreReloadError::Blocked(CoreReloadBlock::DrainingLimit {
                limit,
                draining: self.draining.len(),
            })
        };
        // At capacity every source of new traffic must be fenced before the
        // idle check. An auxiliary listener cannot be paused by the TCP gate.
        if at_limit
            && (control.has_active_sessions()
                || bindings.has_tun
                || !bindings.udp_shared_fd.is_empty()
                || !bindings.udp_shared_port_ranges.is_empty()
                || !bindings.tcp_stoppable.is_empty()
                || !bindings.tcp_stoppable_port_ranges.is_empty()
                || !bindings.unix_stoppable.is_empty())
        {
            return Err(limit_error());
        }
        let pause = ingress
            .filter(|_| !full && (release || at_limit))
            .map(|handle| handle.pause(release, ADMISSION_TIMEOUT))
            .transpose()
            .map_err(|error| CoreReloadError::Blocked(CoreReloadBlock::Admission(error.kind())))?;
        if self.stopping.is_cancelled() || control.status().shutdown_requested() {
            control.request_shutdown();
            return Err(CoreReloadError::ActiveStopped);
        }
        if at_limit && control.has_active_sessions() {
            if let Some(guard) = pause
                && let Err(error) = guard.resume(ADMISSION_TIMEOUT)
            {
                self.listeners.traffic = false;
                control.stop_accepting_listeners();
                self.last_recovery = Some(super::CoreReloadRecovery::RebindFailed(error.kind()));
                return Err(CoreReloadError::Blocked(CoreReloadBlock::Admission(
                    error.kind(),
                )));
            }
            return Err(limit_error());
        }
        if control.status().terminal_report_available() {
            return Err(CoreReloadError::ActiveStopped);
        }
        Ok((Admission { overlap, pause }, recovery))
    }

    fn classify_recovery(
        &self,
        overlap: &mut ReloadOverlapAssessment,
        pausable: bool,
        untracked: bool,
    ) -> Result<Recovery, CoreReloadRecovery> {
        let stoppable = overlap.kind == ReloadOverlapKind::StoppableOnly && !pausable;
        if overlap.kind != ReloadOverlapKind::RequiresFullCutover && !stoppable {
            return Err(CoreReloadRecovery::Unavailable);
        }
        let recovery = self.prepare_recovery(untracked);
        // A rebuild cannot reclaim the predecessor's fixed datagram sockets
        // until the non-resumable owner is stopped. Classify before the drain limit.
        if stoppable && recovery.as_ref().is_ok_and(Recovery::needs_datagrams_released) {
            overlap.kind = ReloadOverlapKind::RequiresFullCutover;
        }
        recovery
    }
}
