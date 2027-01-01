// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Classify a cutover before changing any active or retiring generation.

use std::time::Duration;

use weneed_protocols::reverse::ClaimFence;

use super::recovery::Recovery;
use super::{
    CoreReloadBlock, CoreReloadError, CoreReloadHost, CoreReloadPermissions, CoreReloadRecovery,
};
use crate::{CoreReloadResource, PreparedCorePlan};
use crate::core_host::{ReloadOverlapAssessment, ReloadOverlapKind};
use crate::native_socks_frontend::PausedAdmission;

pub(super) const ADMISSION_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) type RecoveryPlan = Result<Recovery, CoreReloadRecovery>;

pub(super) struct Admission {
    pub(super) overlap: ReloadOverlapAssessment,
    pub(super) pause: Option<PausedAdmission>,
    _claim_fences: Vec<ClaimFence>,
}

impl Admission {
    pub(super) fn full(&self) -> bool {
        matches!(self.overlap.kind, ReloadOverlapKind::RequiresFullCutover(_))
    }

    pub(super) fn stop_listeners(&self) -> bool {
        self.overlap.kind == ReloadOverlapKind::StoppableOnly && self.pause.is_none()
    }
}

impl CoreReloadHost {
    pub(super) fn admit(
        &mut self,
        candidate: &PreparedCorePlan,
        permissions: CoreReloadPermissions,
        untracked: bool,
    ) -> Result<(Admission, RecoveryPlan), CoreReloadError> {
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
        let mut claim_fences = Vec::new();
        for generation in &self.draining {
            if let Some(owner) = generation.conflicting_owner(next, permissions.allow_interruption)?
                && let Some(reverse) = owner.reverse_handoff_handle()
            {
                claim_fences.push(reverse.pools.fence_claims(false).ok_or(
                    CoreReloadError::Blocked(CoreReloadBlock::ProtectedGeneration),
                )?);
            }
        }
        let ingress = control.tcp_admission().filter(|_| self.listeners.traffic);
        if let Some(handle) = &ingress {
            bindings
                .tcp_stoppable
                .retain(|addr| !handle.addresses().contains(addr));
        }
        let release = overlap.kind == ReloadOverlapKind::StoppableOnly
            && bindings.assess_overlap(next).kind == ReloadOverlapKind::None;
        let recovery = self.classify_recovery(&mut overlap, release, untracked, permissions)?;
        let full = matches!(overlap.kind, ReloadOverlapKind::RequiresFullCutover(_));
        let limit = candidate.control().configured_limits().draining_generation_limit();
        let needs_slot = !full && self.draining.len() >= limit;
        let at_limit = needs_slot
            && (!permissions.allow_interruption || self.active_lifecycle.reload_drain_secs != 0);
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
        if (full || needs_slot) && let Some(reverse) = control.reverse_handoff_handle() {
            let fence = reverse.pools.fence_claims(at_limit).ok_or_else(|| {
                if full {
                    CoreReloadError::Blocked(CoreReloadBlock::InheritedReverseWork)
                } else {
                    limit_error()
                }
            })?;
            claim_fences.push(fence);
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
        Ok((Admission { overlap, pause, _claim_fences: claim_fences }, recovery))
    }

    fn classify_recovery(
        &self,
        overlap: &mut ReloadOverlapAssessment,
        pausable: bool,
        untracked: bool,
        permissions: CoreReloadPermissions,
    ) -> Result<RecoveryPlan, CoreReloadError> {
        let (resource, fallback) = match overlap.kind {
            ReloadOverlapKind::RequiresFullCutover(resource) => (resource, None),
            ReloadOverlapKind::StoppableOnly if !pausable => {
                // Irreversible listener release may leave a running generation
                // with no admission path. Keep ordinary recoverable handoffs.
                match self.prepare_recovery(untracked) {
                    Ok(plan) if !plan.needs_datagrams_released() => return Ok(Ok(plan)),
                    Ok(plan) => {
                        let resource = CoreReloadResource::RecoveryDatagram;
                        overlap.kind = ReloadOverlapKind::RequiresFullCutover(resource);
                        (resource, Some(Ok(plan)))
                    }
                    Err(reason) => (CoreReloadResource::NonResumableListener, Some(Err(reason))),
                }
            }
            ReloadOverlapKind::None | ReloadOverlapKind::StoppableOnly => {
                return Ok(Err(CoreReloadRecovery::Unavailable));
            }
        };
        if !permissions.allow_interruption {
            return Err(CoreReloadError::Blocked(CoreReloadBlock::InterruptionRequired(resource)));
        }
        let plan = fallback.unwrap_or_else(|| self.prepare_recovery(untracked));
        if !permissions.allow_without_recovery && let Err(reason) = plan {
            return Err(CoreReloadError::Blocked(CoreReloadBlock::RecoveryRequired { resource, reason }));
        }
        Ok(plan)
    }
}
