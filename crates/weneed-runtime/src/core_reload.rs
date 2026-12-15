// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Atomic configuration hot-reload host (`CoreReloadHost`) with `StateStore` handoff,
//! `general.lifecycle.reloadDrainSecs` bounded generation retirement, and
//! optimistic concurrency control (`configGen` / `hasRuntimeMutations`).

use std::error::Error;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, mpsc};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_config_adapter::NativeLifecyclePlan;

use crate::api_runtime::RuntimeGenerationState;
use crate::config_driven_dns::state_store::enter_handoff;
use crate::core_host::{ReloadBindInventory, ReloadOverlapAssessment, ReloadOverlapKind};
use crate::inbound_accounts::InboundAccountManager;
use crate::{
    CoreControl, CoreInstance, CorePrepareError, CoreRunReport, CoreStartError, CoreWaitError,
    PreparedCorePlan, ResourceReloadSnapshot,
};

const DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Optimistic concurrency and mutation policy passed to [`CoreReloadHost::reload_with`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoreReloadOptions {
    pub expected_config_gen: Option<u64>,
    pub discard_runtime_mutations: bool,
    pub is_signal_reload: bool,
}

/// Last failed retirement observed by a [`CoreReloadHost`]. Panic payloads are
/// deliberately excluded; an unclean report is bounded to the latest one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoreRetirementFailure {
    Wait(CoreWaitError),
    SupervisorJoinPanicked,
    UncleanReport(Arc<CoreRunReport>),
    DrainSpawnFailed(io::ErrorKind),
    DrainHandoffFailed,
}

/// Immutable reload status snapshot exposed to management and CLI callers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CoreReloadSnapshot {
    pub config_gen: u64,
    pub has_runtime_mutations: bool,
    pub draining_generations: usize,
    pub retired_generations: usize,
    pub retired_failed_generations: usize,
    pub last_retired_failure: Option<CoreRetirementFailure>,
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
    Prepare(CorePrepareError),
    Start(CoreStartError),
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
            Self::Prepare(err) => write!(f, "candidate prepare failed: {err}"),
            Self::Start(err) => write!(f, "candidate start failed: {err}"),
            Self::ActiveStopped => f.write_str("active Core instance is no longer running"),
        }
    }
}

impl Error for CoreReloadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Prepare(err) => Some(err),
            Self::Start(err) => Some(err),
            Self::Conflict { .. } | Self::ActiveStopped => None,
        }
    }
}

struct DrainingGeneration {
    cancel_grace: Arc<AtomicBool>,
    control: CoreControl,
    bind_inventory: ReloadBindInventory,
    join: JoinHandle<Result<Arc<CoreRunReport>, CoreWaitError>>,
}

impl DrainingGeneration {
    fn interrupt(&self) {
        self.cancel_grace.store(true, Ordering::Release);
        self.control.skip_shutdown_drain();
        self.control.request_shutdown();
        self.join.thread().unpark();
    }
}

type RetiredJoinResult = thread::Result<Result<Arc<CoreRunReport>, CoreWaitError>>;

#[derive(Default)]
struct RetirementTracker {
    completed: usize,
    failed: usize,
    last_failure: Option<CoreRetirementFailure>,
}

impl RetirementTracker {
    fn record(&mut self, result: RetiredJoinResult) {
        self.record_result(result, None);
    }

    fn retire_inline(&mut self, instance: CoreInstance, cause: CoreRetirementFailure) {
        instance.control().skip_shutdown_drain();
        self.record_result(Ok(instance.shutdown()), Some(cause));
    }

    fn record_result(&mut self, result: RetiredJoinResult, fallback: Option<CoreRetirementFailure>) {
        self.completed = self.completed.saturating_add(1);
        // Count the generation once. A failed cleanup takes precedence over
        // the worker error that forced synchronous retirement.
        let failure = match result {
            Ok(Ok(report)) if report.is_clean() => fallback,
            Ok(Ok(report)) => Some(CoreRetirementFailure::UncleanReport(report)),
            Ok(Err(error)) => Some(CoreRetirementFailure::Wait(error)),
            Err(_) => Some(CoreRetirementFailure::SupervisorJoinPanicked),
        };
        if let Some(failure) = failure {
            self.failed = self.failed.saturating_add(1);
            self.last_failure = Some(failure);
        }
    }
}

/// Owns the active `CoreInstance`, shared generation state (`configGen` / `hasRuntimeMutations`),
/// and retired draining generations across atomic configuration reloads.
pub struct CoreReloadHost {
    active: Option<CoreInstance>,
    active_lifecycle: NativeLifecyclePlan,
    gen_state: Arc<RuntimeGenerationState>,
    draining: Vec<DrainingGeneration>,
    retirement: RetirementTracker,
}

impl CoreReloadHost {
    #[must_use]
    pub fn new(active: CoreInstance, lifecycle: NativeLifecyclePlan) -> Self {
        let gen_state = active
            .control()
            .api_bridge()
            .map_or_else(|| Arc::new(RuntimeGenerationState::new()), |b| Arc::clone(b.generation_state()));
        Self {
            active: Some(active),
            active_lifecycle: lifecycle,
            gen_state,
            draining: Vec::new(),
            retirement: RetirementTracker::default(),
        }
    }

    pub fn reap_finished_drains(&mut self) {
        let mut idx = 0;
        while idx < self.draining.len() {
            let Some(entry) = self.draining.get(idx) else {
                break;
            };
            if entry.join.is_finished() {
                let entry = self.draining.swap_remove(idx);
                self.retirement.record(entry.join.join());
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

    #[must_use]
    pub fn has_runtime_mutations(&self) -> bool {
        self.gen_state.has_runtime_mutations()
    }

    /// Record an ephemeral runtime API/control mutation, advancing `configGen`
    /// and arming the `hasRuntimeMutations` conflict guard.
    pub fn mark_runtime_mutation(&mut self) -> u64 {
        self.gen_state.mark_manual_mutation()
    }

    pub fn snapshot(&mut self) -> CoreReloadSnapshot {
        self.reap_finished_drains();
        let (config_gen, has_runtime_mutations) = self.gen_state.snapshot();
        let (listener_addrs, api_listener_addrs, resource_reload) = match &self.active {
            Some(active) => (
                active.listener_addrs().to_vec().into_boxed_slice(),
                active.api_listener_addrs().to_vec().into_boxed_slice(),
                active.control().resource_reload_snapshot(),
            ),
            None => (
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
            listener_addrs,
            api_listener_addrs,
            resource_reload,
        }
    }

    /// Atomically validate, prepare, and cut over to a candidate configuration.
    ///
    /// # Errors
    /// Returns [`CoreReloadError::Conflict`] before any candidate work if
    /// optimistic concurrency checks fail, or [`CoreReloadError::Prepare`] /
    /// [`CoreReloadError::Start`] if candidate construction fails (keeping the active
    /// generation running whenever listeners are disjoint).
    #[allow(
        clippy::too_many_lines,
        reason = "keeps transactional reload handoff scopes and overlap vs disjoint cutover in one linear auditable flow"
    )]
    pub fn reload_with<F>(
        &mut self,
        options: CoreReloadOptions,
        prepare_candidate: F,
    ) -> Result<CoreReloadSnapshot, CoreReloadError>
    where
        F: FnOnce() -> Result<(PreparedCorePlan, NativeLifecyclePlan), CorePrepareError>,
    {
        self.reap_finished_drains();

        let had_mutations = match self.gen_state.check_reload_precondition(
            options.expected_config_gen,
            options.discard_runtime_mutations,
            options.is_signal_reload,
        ) {
            Ok(had) => had,
            Err((current_config_gen, has_runtime_mutations)) => {
                return Err(CoreReloadError::Conflict {
                    current_config_gen,
                    has_runtime_mutations,
                });
            }
        };

        let Some(active_ref) = &self.active else {
            return Err(CoreReloadError::ActiveStopped);
        };
        if active_ref.status().terminal_report_available() {
            return Err(CoreReloadError::ActiveStopped);
        }

        let active_ctrl = active_ref.control();
        let existing_state = active_ctrl.state_store();
        let prev_ntp_clock = active_ctrl.ntp_clock();
        let prev_bus = active_ctrl.event_bus();
        let prev_budgets = active_ctrl.resource_budgets();
        let prev_bridge = active_ctrl.api_bridge();
        let prev_api_handoff = active_ctrl.api_handoff_handle();
        let prev_accounts = prev_bridge
            .as_ref()
            .and_then(|pb| pb.handles().inbound_accounts);

        // Prepare candidate while the active instance continues serving traffic.
        let prev_reverse_handoff = active_ctrl.reverse_handoff_handle();
        let mut reverse_handoff =
            crate::vless_reverse::enter_reverse_reload_handoff(prev_reverse_handoff.as_ref());
        let prev_netns_handoff = active_ctrl.linux_netns_handoff_handle();
        let mut netns_handoff =
            crate::netns_runtime::enter_linux_netns_handoff(prev_netns_handoff.as_ref());
        let (candidate, new_lifecycle) = {
            let _reload_prep = crate::api_runtime::enter_reload_prepare_scope(
                Some(Arc::clone(&prev_bus)),
                prev_bridge.clone(),
            );
            let _budget_scope =
                crate::connection_budget::enter_resource_budget_scope(Arc::clone(&prev_budgets));
            prepare_candidate().map_err(CoreReloadError::Prepare)?
        };
        reverse_handoff.configure_candidate(
            new_lifecycle.reload_drain_secs,
            candidate.reverse_pool_digests(),
        );
        candidate.inherit_ntp_from(prev_ntp_clock.as_deref());
        let assessment = self.active.as_ref().map_or(
            ReloadOverlapAssessment {
                kind: ReloadOverlapKind::None,
                api_handoff_incompatible: false,
            },
            |active| {
                active
                    .bind_inventory()
                    .assess_overlap(candidate.bind_inventory())
            },
        );
        self.clear_conflicting_draining_generations(candidate.bind_inventory());

        let state_handoff = enter_handoff(existing_state);
        let _fake_ip_handoff =
            crate::config_driven_dns::fake_ip::enter_handoff(active_ctrl.fake_ip_registry());
        let _api_handoff = if assessment.api_handoff_incompatible {
            crate::api_runtime::enter_api_handoff(None)
        } else {
            crate::api_runtime::enter_api_handoff(prev_api_handoff.as_ref())
        };
        let prev_sysproxy_handoff = self
            .active
            .as_ref()
            .and_then(|active| active.control().system_proxy_handoff_handle());
        let mut sysproxy_handoff =
            crate::system_proxy::enter_system_proxy_handoff(prev_sysproxy_handoff.as_ref());

        let finish_reload_generation = |host: &mut Self, new_inst: &CoreInstance| {
            let new_handles = new_inst.control().api_bridge().map(|bridge| bridge.handles());
            let new_accounts = new_handles
                .as_ref()
                .and_then(|handles| handles.inbound_accounts.clone());
            let new_gen = host.gen_state.commit_reload();
            state_handoff.commit();
            if let (Some(handles), Some(pb)) = (new_handles, &prev_bridge) {
                pb.update_handles(handles);
            }
            prev_budgets.apply_limits(&new_inst.control().configured_limits());
            let warning_msg = if options.is_signal_reload && had_mutations {
                let msg = InboundAccountManager::format_signal_reload_diff_warning(
                    prev_accounts.as_deref(),
                    new_accounts.as_deref(),
                );
                new_inst.control().emit_runtime_warning(&msg);
                Some(msg)
            } else {
                None
            };
            let _ = prev_bus.publish_reload(
                new_gen,
                had_mutations
                    && (options.discard_runtime_mutations
                        || options.is_signal_reload
                        || options.expected_config_gen.is_some()),
                options.is_signal_reload,
                warning_msg.as_deref(),
            );
        };

        match assessment.kind {
            ReloadOverlapKind::StoppableOnly => {
                // Only accept-stoppable stream listeners (TCP / ACME / DNS-TCP / Unix)
                // collide. When reloadDrainSecs > 0 and live sessions exist, stop
                // accepting on the active generation first so the candidate binds
                // cleanly while active sessions drain gracefully.
                let drain_active = self.active_lifecycle.reload_drain_secs > 0
                    && self
                        .active
                        .as_ref()
                        .is_some_and(|active| active.control().has_active_sessions());
                sysproxy_handoff.mark_old_stopped();
                if drain_active {
                    if let Some(active) = self.active.as_ref() {
                        active.control().stop_accepting_listeners();
                    }
                    let new_instance = match candidate.start() {
                        Ok(instance) => instance,
                        Err(err) => {
                            if let Some(old) = self.active.take() {
                                self.retirement.record(Ok(old.shutdown()));
                            }
                            return Err(CoreReloadError::Start(err));
                        }
                    };
                    reverse_handoff.mark_adopted();
                    netns_handoff
                        .set_candidate(new_instance.control().linux_netns_handoff_handle());
                    netns_handoff.mark_adopted();
                    finish_reload_generation(self, &new_instance);
                    self.replace_and_drain_active(new_instance, new_lifecycle, true);
                    return Ok(self.snapshot());
                }
                let old = self.active.take().ok_or(CoreReloadError::ActiveStopped)?;
                netns_handoff.mark_old_stopped();
                old.control().skip_shutdown_drain();
                self.retirement.record(Ok(old.shutdown()));
                let new_instance = candidate.start().map_err(CoreReloadError::Start)?;
                reverse_handoff.mark_adopted();
                netns_handoff.set_candidate(new_instance.control().linux_netns_handoff_handle());
                netns_handoff.mark_adopted();
                finish_reload_generation(self, &new_instance);
                self.active = Some(new_instance);
                self.active_lifecycle = new_lifecycle;
                return Ok(self.snapshot());
            }
            ReloadOverlapKind::RequiresFullCutover => {
                // Overlapping shared-FD UDP/QUIC/WireGuard, TUN, or incompatible API
                // endpoints cannot release their OS bindings while live sessions drain;
                // stop the active generation cleanly before binding the candidate.
                let drain_active = self.active_lifecycle.reload_drain_secs > 0
                    && self
                        .active
                        .as_ref()
                        .is_some_and(|active| active.control().has_active_sessions());
                if drain_active && let Some(active) = self.active.as_ref() {
                    active.control().emit_runtime_warning(
                        "hot-reload detected overlapping shared-FD UDP/QUIC/WireGuard, TUN, or incompatible API endpoints; stopping active generation before binding candidate instead of parallel session drain",
                    );
                }
                sysproxy_handoff.mark_old_stopped();
                let old = self.active.take().ok_or(CoreReloadError::ActiveStopped)?;
                netns_handoff.mark_old_stopped();
                old.control().skip_shutdown_drain();
                self.retirement.record(Ok(old.shutdown()));
                let new_instance = candidate.start().map_err(CoreReloadError::Start)?;
                reverse_handoff.mark_adopted();
                netns_handoff.set_candidate(new_instance.control().linux_netns_handoff_handle());
                netns_handoff.mark_adopted();
                finish_reload_generation(self, &new_instance);
                self.active = Some(new_instance);
                self.active_lifecycle = new_lifecycle;
                return Ok(self.snapshot());
            }
            ReloadOverlapKind::None => {}
        }

        // Disjoint listener addresses: start candidate BEFORE touching active generation.
        let new_instance = candidate.start().map_err(CoreReloadError::Start)?;
        reverse_handoff.mark_adopted();
        sysproxy_handoff.mark_old_stopped();
        netns_handoff.set_candidate(new_instance.control().linux_netns_handoff_handle());
        netns_handoff.mark_adopted();
        finish_reload_generation(self, &new_instance);
        self.replace_and_drain_active(new_instance, new_lifecycle, false);

        Ok(self.snapshot())
    }

    fn clear_conflicting_draining_generations(&mut self, candidate_binds: &ReloadBindInventory) {
        let mut idx = 0;
        while idx < self.draining.len() {
            let assessment = {
                let Some(entry) = self.draining.get(idx) else {
                    break;
                };
                entry.bind_inventory.assess_overlap(candidate_binds)
            };
            match assessment.kind {
                ReloadOverlapKind::None => {
                    idx += 1;
                }
                ReloadOverlapKind::StoppableOnly if !assessment.api_handoff_incompatible => {
                    if let Some(entry) = self.draining.get_mut(idx) {
                        entry.control.stop_accepting_listeners();
                        entry.bind_inventory =
                            entry.bind_inventory.with_stoppable_listeners_released();
                    }
                    idx += 1;
                }
                ReloadOverlapKind::StoppableOnly | ReloadOverlapKind::RequiresFullCutover => {
                    let entry = self.draining.swap_remove(idx);
                    entry.interrupt();
                    self.retirement.record(entry.join.join());
                }
            }
        }
    }

    fn replace_and_drain_active(
        &mut self,
        new_instance: CoreInstance,
        new_lifecycle: NativeLifecyclePlan,
        stoppable_released: bool,
    ) {
        let Some(old) = self.active.replace(new_instance) else {
            self.active_lifecycle = new_lifecycle;
            return;
        };
        let old_lifecycle = std::mem::replace(&mut self.active_lifecycle, new_lifecycle);
        let bind_inventory = if stoppable_released {
            old.bind_inventory().with_stoppable_listeners_released()
        } else {
            old.bind_inventory().clone()
        };
        let cancel_grace = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel_grace);
        let control = old.control();
        let drain_grace = Duration::from_secs(old_lifecycle.reload_drain_secs);
        let generation = self.gen_state.config_gen().saturating_sub(1);
        let dispatch = hand_off_retirement(old, |receiver| {
            thread::Builder::new()
                .name(format!("weneed-reload-drain-{generation}"))
                .spawn(move || {
                    let instance = receiver.recv().map_err(|_| CoreWaitError::OwnerDroppedBeforeStart)?;
                    drain_retired_instance(instance, drain_grace, &worker_cancel)
                })
        });
        match dispatch {
            Ok(join) => self.draining.push(DrainingGeneration {
                cancel_grace,
                control,
                bind_inventory,
                join,
            }),
            Err((instance, cause)) => self.retirement.retire_inline(instance, cause),
        }
    }

    pub fn shutdown_and_take_control(
        mut self,
    ) -> (Option<CoreControl>, Result<Option<Arc<CoreRunReport>>, CoreWaitError>) {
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
            self.retirement.record(entry.join.join());
        }
    }
}

impl Drop for CoreReloadHost {
    fn drop(&mut self) {
        self.drain_all_retired();
        if let Some(active) = self.active.take() {
            let _ = active.shutdown();
        }
    }
}

// Only the receiver enters the spawn closure. If spawning fails, dropping
// that closure cannot run the outgoing instance's blocking destructor.
fn hand_off_retirement<T, R>(
    owner: T,
    spawn: impl FnOnce(mpsc::Receiver<T>) -> io::Result<JoinHandle<R>>,
) -> Result<JoinHandle<R>, (T, CoreRetirementFailure)> {
    let (sender, receiver) = mpsc::sync_channel(1);
    let worker = match spawn(receiver) {
        Ok(worker) => worker,
        Err(error) => return Err((owner, CoreRetirementFailure::DrainSpawnFailed(error.kind()))),
    };
    if let Err(mpsc::SendError(owner)) = sender.send(owner) {
        let cause = match worker.join() {
            Ok(_) => CoreRetirementFailure::DrainHandoffFailed,
            Err(_) => CoreRetirementFailure::SupervisorJoinPanicked,
        };
        return Err((owner, cause));
    }
    Ok(worker)
}

fn drain_retired_instance(
    old: CoreInstance,
    grace: Duration,
    cancel_grace: &AtomicBool,
) -> Result<Arc<CoreRunReport>, CoreWaitError> {
    if !grace.is_zero() {
        let control = old.control();
        let started = Instant::now();
        while !cancel_grace.load(Ordering::Acquire)
            && started.elapsed() < grace
            && !control.status().terminal_report_available()
            && control.has_active_sessions()
        {
            thread::park_timeout(DRAIN_POLL_INTERVAL.min(grace.saturating_sub(started.elapsed())));
        }
    }
    old.control().skip_shutdown_drain();
    old.shutdown()
}

#[cfg(test)]
mod retirement_tests {
    use super::*;

    #[test]
    fn retirement_tracker_preserves_failures_without_panic_payloads() {
        let mut tracker = RetirementTracker::default();
        tracker.record(Ok(Err(CoreWaitError::OwnerDroppedBeforeStart)));
        tracker.record(Err(Box::new("unretained panic payload")));
        assert_eq!(tracker.completed, 2);
        assert_eq!(tracker.failed, 2);
        assert!(matches!(
            tracker.last_failure,
            Some(CoreRetirementFailure::SupervisorJoinPanicked)
        ));

        tracker.record_result(
            Ok(Err(CoreWaitError::OwnerDroppedBeforeStart)),
            Some(CoreRetirementFailure::DrainHandoffFailed),
        );
        assert_eq!(tracker.completed, 3);
        assert_eq!(tracker.failed, 3);
        assert!(matches!(
            tracker.last_failure,
            Some(CoreRetirementFailure::Wait(CoreWaitError::OwnerDroppedBeforeStart))
        ));
    }

    #[test]
    fn disconnected_worker_returns_the_owner_and_is_joined() {
        let finished = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&finished);
        let (returned, cause) = hand_off_retirement(Box::new(42), |receiver| {
            drop(receiver);
            thread::Builder::new().spawn(move || signal.store(true, Ordering::Release))
        })
        .expect_err("receiver was closed before the handoff");
        assert_eq!(*returned, 42);
        assert!(finished.load(Ordering::Acquire));
        assert_eq!(cause, CoreRetirementFailure::DrainHandoffFailed);
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/core_reload_tests.rs"]
mod tests;
