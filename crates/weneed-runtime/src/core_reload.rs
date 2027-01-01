// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Atomic configuration hot-reload host (`CoreReloadHost`) with `StateStore` handoff,
//! per-generation connection retirement, and
//! optimistic concurrency control (`configGen` / `hasRuntimeMutations`).

use std::error::Error;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use weneed_config_adapter::NativeLifecyclePlan;

use crate::api_runtime::{ApiCutoverFailure, ApiReloadInvoke, RuntimeGenerationState};
use crate::core_host::ReloadBindInventory;
use crate::{
    CoreControl, CoreInstance, CorePrepareError, CoreRunReport, CoreStartError, CoreWaitError,
    CoreReloadResource, PreparedCorePlan, ResourceReloadSnapshot,
};

mod admission;
mod cutover;
mod handoff;
mod recovery;
pub(crate) use recovery::RecoverySource;
mod retirement;
use retirement::{DrainingGeneration, RetirementTracker};

/// Optimistic concurrency and mutation policy passed to [`CoreReloadHost::reload_with`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoreReloadOptions {
    pub expected_config_gen: Option<u64>,
    pub discard_runtime_mutations: bool,
    pub is_signal_reload: bool,
}

/// One request's independent cutover grants. Neither is persisted or inferred
/// from a drain deadline, signal, generation precondition or mutation policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoreReloadPermissions {
    /// Permit interruption of this generation when needed for the transition.
    pub allow_interruption: bool,
    /// Accept possible loss of service if the generation or its stream
    /// listeners must stop without a prepared fallback. This permission
    /// does not grant interruption on its own.
    pub allow_without_recovery: bool,
}

impl From<bool> for CoreReloadPermissions {
    /// The original interruption argument never authorizes loss of recovery.
    fn from(allow_interruption: bool) -> Self {
        Self { allow_interruption, allow_without_recovery: false }
    }
}

impl From<&ApiReloadInvoke> for CoreReloadPermissions {
    fn from(request: &ApiReloadInvoke) -> Self {
        Self {
            allow_interruption: request.allow_interruption,
            allow_without_recovery: request.allow_without_recovery,
        }
    }
}

/// Last failed retirement observed by a [`CoreReloadHost`]. Panic payloads are
/// deliberately excluded; an unclean report is bounded to the latest one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoreRetirementFailure {
    Wait(CoreWaitError),
    SupervisorJoinPanicked,
    ApiListenerJoinFailed,
    UncleanReport(Arc<CoreRunReport>),
}

/// A rejected reload does not commit a new active configuration. If listener
/// release has begun, some old listeners may already have stopped accepting.
/// Consult the reload snapshot and its recovery outcome for service continuity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreReloadBlock {
    DrainingLimit { limit: usize, draining: usize },
    InterruptionRequired(CoreReloadResource),
    RecoveryRequired {
        resource: CoreReloadResource,
        reason: CoreReloadRecovery,
    },
    ProtectedGeneration,
    InheritedReverseWork,
    RuleSetPublication,
    Admission(io::ErrorKind),
}

impl fmt::Display for CoreReloadBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DrainingLimit { limit, draining } => write!(
                f,
                "cannot retain another draining generation (current {draining}, limit {limit})"
            ),
            Self::InheritedReverseWork => {
                f.write_str("an earlier generation still uses a reverse pool required for cutover")
            }
            Self::InterruptionRequired(CoreReloadResource::NonResumableListener) => {
                f.write_str("a non-resumable listener requires permission to interrupt admission")
            }
            Self::InterruptionRequired(resource) => {
                write!(f, "{resource} requires permission to interrupt the active generation")
            }
            Self::RecoveryRequired { resource: CoreReloadResource::NonResumableListener, reason } => write!(
                f,
                "releasing a non-resumable listener without recovery ({}) requires separate permission and may leave the service unable to accept new connections",
                reason.as_str(),
            ),
            Self::RecoveryRequired { resource, reason } => write!(
                f,
                "{resource} requires stopping the active generation, but recovery is not prepared ({}). Proceeding without recovery requires separate permission and may leave the service unavailable",
                reason.as_str(),
            ),
            Self::RuleSetPublication => f.write_str("a rule set update is being published"),
            Self::ProtectedGeneration => {
                f.write_str("a protected generation still owns the requested binding")
            }
            Self::Admission(kind) => write!(f, "cannot quiesce current listeners ({kind:?})"),
        }
    }
}

pub use crate::api_runtime::ApiReloadRecovery as CoreReloadRecovery;

/// Immutable reload status snapshot exposed to management and CLI callers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CoreReloadSnapshot {
    pub config_gen: u64,
    pub has_runtime_mutations: bool,
    pub draining_generations: usize,
    pub retired_generations: usize,
    pub retired_failed_generations: usize,
    pub last_retired_failure: Option<CoreRetirementFailure>,
    pub last_recovery: Option<CoreReloadRecovery>,
    pub listener_addrs: Box<[SocketAddr]>,
    pub api_listener_addrs: Box<[SocketAddr]>,
    pub resource_reload: ResourceReloadSnapshot,
}

/// Typed reload transaction failure preserving the active Core whenever possible.
#[derive(Debug)]
pub enum CoreReloadError {
    Conflict {
        current_config_gen: u64,
        has_runtime_mutations: bool,
    },
    Blocked(CoreReloadBlock),
    Prepare(CorePrepareError),
    Start(CoreStartError),
    StatePromotion(io::Error),
    /// The previous service or its stream listeners were released, the
    /// candidate failed, and no recovery plan was available. The underlying
    /// error remains host-local.
    Unrecovered {
        receipt: ApiCutoverFailure,
        failure: Box<CoreReloadError>,
    },
    ActiveStopped,
}

impl fmt::Display for CoreReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict {
                current_config_gen,
                has_runtime_mutations,
            } => write!(
                f,
                "reload conflict: configGen={current_config_gen}, hasRuntimeMutations={has_runtime_mutations}"
            ),
            Self::Blocked(reason) => reason.fmt(f),
            Self::Prepare(err) => write!(f, "candidate prepare failed: {err}"),
            Self::Start(err) => write!(f, "candidate start failed: {err}"),
            Self::StatePromotion(err) => write!(f, "candidate state publication failed: {err}"),
            Self::Unrecovered { receipt, .. } => receipt.fmt(f),
            Self::ActiveStopped => f.write_str("active Core instance is no longer running"),
        }
    }
}

impl Error for CoreReloadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Prepare(err) => Some(err),
            Self::Start(err) => Some(err),
            Self::StatePromotion(err) => Some(err),
            Self::Unrecovered { failure, .. } => Some(failure.as_ref()),
            Self::Conflict { .. } | Self::Blocked(_) | Self::ActiveStopped => None,
        }
    }
}

/// Cancellation of a listener group is distinct from confirmation that its
/// bindings have been released. Keep the two service groups independent.
#[derive(Clone, Copy)]
struct ListenerAvailability {
    traffic: bool,
    api: bool,
}

impl ListenerAvailability {
    const ACCEPTING: Self = Self {
        traffic: true,
        api: true,
    };

    fn intact(self) -> bool {
        self.traffic && self.api
    }

    fn has_pending_release(
        self,
        traffic_released: impl FnOnce() -> bool,
        api_released: impl FnOnce() -> bool,
    ) -> bool {
        (!self.traffic && !traffic_released()) || (!self.api && !api_released())
    }

    fn confirmed_bindings(
        self,
        inventory: &ReloadBindInventory,
        traffic_released: impl FnOnce() -> bool,
        api_released: impl FnOnce() -> bool,
    ) -> Option<ReloadBindInventory> {
        if self.has_pending_release(traffic_released, api_released) {
            return None;
        }
        let mut bindings = if self.traffic {
            inventory.clone()
        } else {
            inventory.with_stoppable_listeners_released()
        };
        if !self.api {
            bindings.clear_released_api_bindings();
        }
        Some(bindings)
    }

    fn begin_request(self, last_recovery: &mut Option<CoreReloadRecovery>) {
        // A new request must not erase evidence that old listeners are degraded.
        if self.intact() {
            *last_recovery = None;
        }
    }

    fn installed(&mut self, last_recovery: &mut Option<CoreReloadRecovery>) {
        *self = Self::ACCEPTING;
        *last_recovery = None;
    }

    fn advertised(
        self,
        traffic: &[SocketAddr],
        api: &[SocketAddr],
    ) -> (Box<[SocketAddr]>, Box<[SocketAddr]>) {
        let present = |accepting: bool, addrs: &[SocketAddr]| {
            Box::<[SocketAddr]>::from(if accepting { addrs } else { &[] })
        };
        (present(self.traffic, traffic), present(self.api, api))
    }
}

/// Owns the active `CoreInstance`, shared generation state (`configGen` / `hasRuntimeMutations`),
/// and retired draining generations across atomic configuration reloads.
pub struct CoreReloadHost {
    active: Option<CoreInstance>,
    instance_generation: u64,
    listeners: ListenerAvailability,
    active_lifecycle: NativeLifecyclePlan,
    gen_state: Arc<RuntimeGenerationState>,
    draining: Vec<DrainingGeneration>,
    retired_api: Vec<crate::api_runtime::ApiHandoffSet>,
    retirement: RetirementTracker,
    last_recovery: Option<CoreReloadRecovery>,
    stopping: crate::CancellationToken,
}

impl CoreReloadHost {
    #[must_use]
    pub fn new(active: CoreInstance, lifecycle: NativeLifecyclePlan) -> Self {
        Self::with_shutdown_signal(active, lifecycle, crate::CancellationToken::new())
    }

    /// Use the embedding host's stop signal so it can cancel a cutover without the host lock.
    #[must_use]
    pub fn with_shutdown_signal(
        active: CoreInstance,
        lifecycle: NativeLifecyclePlan,
        stopping: crate::CancellationToken,
    ) -> Self {
        let gen_state = active.control().api_bridge().map_or_else(
            || Arc::new(RuntimeGenerationState::new()),
            |b| Arc::clone(b.generation_state()),
        );
        Self {
            active: Some(active),
            instance_generation: 1,
            active_lifecycle: lifecycle,
            listeners: ListenerAvailability::ACCEPTING,
            gen_state,
            draining: Vec::new(),
            retired_api: Vec::new(),
            retirement: RetirementTracker::default(),
            last_recovery: None,
            stopping,
        }
    }

    /// Allows an embedding host to signal shutdown without waiting for its reload lock.
    #[must_use]
    pub fn shutdown_signal(&self) -> crate::CancellationToken {
        self.stopping.clone()
    }

    pub fn reap_finished_drains(&mut self) {
        let retirement = &mut self.retirement;
        self.retired_api.retain_mut(|api| match api.try_finish() {
            Some(clean) => {
                retirement.record_api(clean);
                false
            }
            None => true,
        });
        let mut idx = 0;
        while idx < self.draining.len() {
            let Some(entry) = self.draining.get(idx) else {
                break;
            };
            if entry.instance.status().terminal_report_available() {
                let entry = self.draining.swap_remove(idx);
                self.retirement.record(entry.instance.wait());
            } else {
                idx += 1;
            }
        }
    }

    #[must_use]
    pub fn active_control(&self) -> Option<CoreControl> {
        self.active.as_ref().map(CoreInstance::control)
    }

    #[must_use]
    pub fn is_active_finished(&self) -> bool {
        self.active
            .as_ref()
            .is_none_or(|inst| inst.status().terminal_report_available())
    }

    #[must_use]
    pub fn current_config_gen(&self) -> u64 {
        self.gen_state.config_gen()
    }

    /// Ordinal of the last instance installed in this host. An in-place
    /// mutation keeps its history, while a successful rebuild starts a new one.
    #[must_use]
    pub const fn current_instance_generation(&self) -> u64 {
        self.instance_generation
    }

    #[must_use]
    pub fn has_runtime_mutations(&self) -> bool {
        self.gen_state.has_runtime_mutations()
    }

    /// Record an ephemeral runtime API/control mutation, advancing `configGen`
    /// and arming the `hasRuntimeMutations` conflict guard.
    ///
    /// # Errors
    /// Another writer has already reserved this generation for a reload.
    pub fn mark_runtime_mutation(&mut self) -> Result<u64, CoreReloadError> {
        self.gen_state.mark_manual_mutation().map_err(
            |(current_config_gen, has_runtime_mutations)| CoreReloadError::Conflict {
                current_config_gen,
                has_runtime_mutations,
            },
        )
    }

    pub fn snapshot(&mut self) -> CoreReloadSnapshot {
        self.reap_finished_drains();
        let (config_gen, has_runtime_mutations) = self.gen_state.snapshot();
        let (listener_addrs, api_listener_addrs, resource_reload) = match &self.active {
            Some(active)
                if !active.status().shutdown_requested()
                    && !active.status().terminal_report_available() =>
            {
                let (listener_addrs, api_listener_addrs) = self.listeners.advertised(
                    active.listener_addrs(),
                    active.api_listener_addrs(),
                );
                (
                    listener_addrs,
                    api_listener_addrs,
                    active.control().resource_reload_snapshot(),
                )
            }
            Some(_) | None => (
                Vec::new().into_boxed_slice(),
                Vec::new().into_boxed_slice(),
                ResourceReloadSnapshot::default(),
            ),
        };
        CoreReloadSnapshot {
            config_gen,
            has_runtime_mutations,
            draining_generations: self.draining.len(),
            retired_generations: self.retirement.completed,
            retired_failed_generations: self.retirement.failed,
            last_retired_failure: self.retirement.last_failure.clone(),
            last_recovery: self.last_recovery,
            listener_addrs,
            api_listener_addrs,
            resource_reload,
        }
    }

    /// Validate and apply a candidate without permitting interruption.
    /// Use [`Self::reload_controlled`] to grant permissions for a single change.
    ///
    /// # Errors
    /// Returns [`CoreReloadError::Conflict`] before any candidate work if
    /// optimistic concurrency checks fail, or [`CoreReloadError::Prepare`] /
    /// [`CoreReloadError::Start`] if candidate construction fails (keeping the active
    /// generation running whenever listeners are disjoint).
    pub fn reload_with<F>(
        &mut self,
        options: CoreReloadOptions,
        prepare_candidate: F,
    ) -> Result<CoreReloadSnapshot, CoreReloadError>
    where
        F: FnOnce() -> Result<(PreparedCorePlan, NativeLifecyclePlan), CorePrepareError>,
    {
        self.reload_controlled(options, CoreReloadPermissions::default(), prepare_candidate)
    }

    /// Apply a request with permissions scoped to this change. A boolean only
    /// controls interruption. Use [`CoreReloadPermissions`] to also accept
    /// loss of service if the candidate fails without a prepared fallback.
    ///
    /// # Errors
    /// Returns a typed rejection before cutover if the transition would require
    /// interrupting a protected generation or exceeding its resource limit.
    /// A release failure during cutover may also return a rejection: the old
    /// configuration generation remains unchanged, but affected listener groups
    /// may no longer accept connections. A subsequent request can proceed only
    /// after their binding release is confirmed.
    #[allow(
        clippy::too_many_lines,
        reason = "keeps transactional reload handoff scopes and overlap vs disjoint cutover in one linear auditable flow"
    )]
    pub fn reload_controlled<F>(
        &mut self,
        options: CoreReloadOptions,
        permissions: impl Into<CoreReloadPermissions>,
        prepare_candidate: F,
    ) -> Result<CoreReloadSnapshot, CoreReloadError>
    where
        F: FnOnce() -> Result<(PreparedCorePlan, NativeLifecyclePlan), CorePrepareError>,
    {
        self.reap_finished_drains();
        self.listeners.begin_request(&mut self.last_recovery);
        if self.stopping.is_cancelled() {
            return Err(CoreReloadError::ActiveStopped);
        }

        let reservation = self
            .gen_state
            .reserve_reload(
                options.expected_config_gen,
                options.discard_runtime_mutations,
            )
            .map_err(
                |(current_config_gen, has_runtime_mutations)| CoreReloadError::Conflict {
                    current_config_gen,
                    has_runtime_mutations,
                },
            )?;
        let Some(active_ref) = &self.active else {
            return Err(CoreReloadError::ActiveStopped);
        };
        if active_ref.status().terminal_report_available()
            || active_ref.status().shutdown_requested()
        {
            return Err(CoreReloadError::ActiveStopped);
        }

        let active_ctrl = active_ref.control();
        let prev_ntp_clock = active_ctrl.ntp_clock();
        let prev_bus = active_ctrl.event_bus();
        let prev_budgets = active_ctrl.resource_budgets();
        let prev_bridge = active_ctrl.api_bridge();
        let prev_accounts = prev_bridge
            .as_ref()
            .and_then(|pb| pb.handles().inbound_accounts);

        // Prepare candidate while the active instance continues serving traffic.
        let preparation = handoff::Preparation::enter(&active_ctrl);
        let (candidate, new_lifecycle) = {
            let _reload_prep = crate::api_runtime::enter_reload_prepare_scope(
                Some(Arc::clone(&prev_bus)),
                prev_bridge.clone(),
            );
            let _budget_scope =
                crate::connection_budget::enter_resource_budget_scope(Arc::clone(&prev_budgets));
            prepare_candidate().map_err(CoreReloadError::Prepare)?
        };
        if reservation.requires_account_match() {
            let next_accounts = candidate
                .control()
                .api_bridge()
                .and_then(|bridge| bridge.handles().inbound_accounts);
            if !prev_accounts
                .as_ref()
                .zip(next_accounts.as_ref())
                .is_some_and(|(before, after)| before.same_effective_accounts(after))
            {
                return Err(CoreReloadError::Conflict {
                    current_config_gen: self.current_config_gen(),
                    has_runtime_mutations: true,
                });
            }
        }
        candidate.inherit_ntp_from(prev_ntp_clock.as_deref());
        let transaction = cutover::Cutover::prepare(
            self,
            active_ctrl,
            preparation,
            &candidate,
            new_lifecycle.reload_drain_secs,
            permissions.into(),
            reservation.has_untracked_changes(),
        )?;
        transaction.start(self, candidate, new_lifecycle, reservation, options)?;
        Ok(self.snapshot())
    }

    pub fn shutdown_and_take_control(
        mut self,
    ) -> (
        Option<CoreControl>,
        Result<Option<Arc<CoreRunReport>>, CoreWaitError>,
    ) {
        self.stopping.cancel();
        self.drain_all_retired();
        let Some(active) = self.active.take() else {
            return (None, Ok(None));
        };
        let control = active.control();
        let res = active.shutdown();
        (Some(control), res.map(Some))
    }

    fn drain_all_retired(&mut self) {
        for entry in &self.draining {
            entry.interrupt();
        }
        while let Some(entry) = self.draining.pop() {
            self.retirement.record(entry.instance.wait());
        }
        while let Some(api) = self.retired_api.pop() {
            self.retirement.record_api(api.finish());
        }
    }
}

impl Drop for CoreReloadHost {
    fn drop(&mut self) {
        self.stopping.cancel();
        self.drain_all_retired();
        if let Some(active) = self.active.take() {
            self.retirement.record(active.shutdown());
        }
    }
}

#[cfg(test)]
mod listener_availability_tests {
    use super::*;

    #[test]
    fn advertisement_distinguishes_traffic_and_management() {
        let traffic = [SocketAddr::from(([127, 0, 0, 1], 10001))];
        let api = [SocketAddr::from(([127, 0, 0, 1], 10002))];
        for (intact, traffic_up, api_up, expected_traffic, expected_api) in [
            (true, true, true, traffic.as_slice(), api.as_slice()),
            (false, false, true, &[], api.as_slice()),
            (false, true, false, traffic.as_slice(), &[]),
            (false, false, false, &[], &[]),
        ] {
            let listeners = ListenerAvailability { traffic: traffic_up, api: api_up };
            let (reported_traffic, reported_api) = listeners.advertised(&traffic, &api);
            assert_eq!(reported_traffic.as_ref(), expected_traffic);
            assert_eq!(reported_api.as_ref(), expected_api);
            assert_eq!(listeners.intact(), intact);
        }
    }

    #[test]
    fn only_cancelled_groups_require_release_confirmation() {
        for (traffic, api, expected) in [
            (true, true, [false; 4]),
            (false, true, [true, true, false, false]),
            (true, false, [true, false, true, false]),
            (false, false, [true, true, true, false]),
        ] {
            let listeners = ListenerAvailability { traffic, api };
            let actual = [(false, false), (false, true), (true, false), (true, true)]
                .map(|(traffic_released, api_released)| {
                    listeners.has_pending_release(|| traffic_released, || api_released)
                });
            assert_eq!(actual, expected, "traffic={traffic}, api={api}");
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/core_reload_tests.rs"]
mod tests;
