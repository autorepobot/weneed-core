// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Management-triggered reloads run on the host control thread. A listener
//! being replaced never has to join the thread that is waiting for its reply.

use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::Duration;

use tokio::sync::oneshot;
use weneed_config_adapter::NativeLifecyclePlan;
use weneed_runtime::api_runtime::{
    ApiCutoverFailure, ApiReloadCallback, ApiReloadFailure, ApiReloadFuture, ApiReloadInvoke,
    ApiReloadOutcome,
};
use weneed_runtime::{
    CancellationToken, CoreInstance, CorePrepareError, CoreReloadError, CoreReloadHost,
    CoreReloadOptions,
};

use super::{CliLoadError, CliState, load_api_reload_candidate};

#[cfg(test)]
#[path = "command_input_tests.rs"]
mod command_input_tests;

struct Job {
    request: ApiReloadInvoke,
    response: oneshot::Sender<Result<ApiReloadOutcome, ApiReloadFailure>>,
}

enum Queue {
    Idle,
    Pending(Job),
    Applying,
}

pub(super) struct SharedCliHost {
    pub(super) state: Mutex<CliState>,
    queue: Mutex<Queue>,
    changed: Condvar,
    stopping: CancellationToken,
}

impl SharedCliHost {
    pub(super) fn new(state: CliState) -> Arc<Self> {
        let stopping = state
            .host
            .as_ref()
            .map_or_else(CancellationToken::new, CoreReloadHost::shutdown_signal);
        Arc::new(Self {
            state: Mutex::new(state),
            queue: Mutex::new(Queue::Idle),
            changed: Condvar::new(),
            stopping,
        })
    }

    pub(super) fn install_active(&self, active: CoreInstance, lifecycle: NativeLifecyclePlan) {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).host =
            Some(CoreReloadHost::with_shutdown_signal(active, lifecycle, self.stopping.clone()));
    }

    pub(super) fn request_stop(&self) {
        self.stopping.cancel();
        self.stop_queue();
    }

    pub(super) fn stop_on_read_error(
        &self,
        input_error: &Mutex<Option<std::io::Error>>,
        cause: std::io::Error,
    ) {
        // The owner can take the active instance as soon as it sees stop.
        // Publish the initiating failure in the same transition. A reader
        // that outlives an independent shutdown must not change its result.
        let mut slot = input_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let unused = self.stopping.cancel_with_before_notify(move |first| {
            let unused = if first { slot.replace(cause) } else { Some(cause) };
            drop(slot);
            unused
        });
        self.stop_queue();
        // A custom error may have its own destructor.
        drop(unused);
    }

    fn stop_queue(&self) {
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*queue, Queue::Pending(_)) {
            *queue = Queue::Idle;
        }
        self.changed.notify_all();
    }

    fn submit(&self, job: Job) -> Result<(), ApiReloadFailure> {
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.stopping.is_cancelled() {
            return Err(ApiReloadFailure::Unavailable);
        }
        if !matches!(*queue, Queue::Idle) {
            return Err(ApiReloadFailure::Blocked(
                "reload already in progress".into(),
            ));
        }
        *queue = Queue::Pending(job);
        self.changed.notify_one();
        Ok(())
    }

    fn next_job(&self) -> Option<Job> {
        let guard = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut queue, _) = self
            .changed
            .wait_timeout_while(guard, Duration::from_millis(25), |state| {
                matches!(state, Queue::Idle) && !self.stopping.is_cancelled()
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.stopping.is_cancelled() || !matches!(*queue, Queue::Pending(_)) {
            return None;
        }
        match std::mem::replace(&mut *queue, Queue::Applying) {
            Queue::Pending(job) => Some(job),
            Queue::Applying | Queue::Idle => None,
        }
    }
}

pub(super) struct CliApiReloadCallback {
    pub(super) shared: Weak<SharedCliHost>,
}

impl ApiReloadCallback for CliApiReloadCallback {
    fn reload(self: Arc<Self>, request: ApiReloadInvoke) -> ApiReloadFuture {
        Box::pin(async move {
            let shared = self.shared.upgrade().ok_or(ApiReloadFailure::Unavailable)?;
            let (response, reply) = oneshot::channel();
            shared.submit(Job { request, response })?;
            drop(shared);
            reply.await.unwrap_or(Err(ApiReloadFailure::Unavailable))
        })
    }
}

pub(super) fn wait_for_cli_host_stop(shared: &Arc<SharedCliHost>) -> Option<CoreReloadHost> {
    loop {
        if let Some(job) = shared.next_job() {
            let result = apply(shared, &job.request);
            *shared
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Queue::Idle;
            if job.response.send(result).is_err() {
                eprintln!("Management reload completed after the calling connection closed");
            }
        }
        let mut guard = shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(host) = &mut guard.host {
            host.reap_finished_drains();
        }
        if shared.stopping.is_cancelled()
            || guard
                .host
                .as_ref()
                .is_none_or(CoreReloadHost::is_active_finished)
        {
            shared.request_stop();
            return guard.host.take();
        }
    }
}

fn apply(
    shared: &Arc<SharedCliHost>,
    request: &ApiReloadInvoke,
) -> Result<ApiReloadOutcome, ApiReloadFailure> {
    let mut guard = shared
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let config_path = guard.config_path.clone();
    let response = guard.response;
    let root = guard.root.clone();
    let startup_options = guard.startup_options.clone();
    let Some(host) = guard.host.as_mut() else {
        return Err(ApiReloadFailure::Unavailable);
    };
    let mut warnings_out = Vec::new();
    let mut load_err: Option<CliLoadError> = None;
    let res = host.reload_controlled(
        CoreReloadOptions {
            expected_config_gen: request.expected_config_gen,
            discard_runtime_mutations: request.discard_runtime_mutations,
            is_signal_reload: false,
        },
        request,
        || {
            let prepared_res = load_api_reload_candidate(
                &config_path,
                request.inline_config_json.as_deref(),
                response,
                root.as_deref(),
                &startup_options,
            );
            match prepared_res {
                Ok((plan, lc, warns)) => {
                    if let Some(bridge) = plan.control().api_bridge() {
                        bridge.set_reload_callback(Arc::new(CliApiReloadCallback {
                            shared: Arc::downgrade(shared),
                        }));
                    }
                    warnings_out = warns;
                    Ok((plan, lc))
                }
                Err(e) => {
                    let sentinel = match &e {
                        CliLoadError::Prepare(p) => *p,
                        CliLoadError::InvalidConfig(_) | CliLoadError::Other(_) => {
                            CorePrepareError::NoInbounds
                        }
                    };
                    load_err = Some(e);
                    Err(sentinel)
                }
            }
        },
    );
    for w in warnings_out {
        eprintln!("{w}");
    }
    project_result(res, load_err, || host.snapshot().last_recovery)
}

fn project_result(
    res: Result<weneed_runtime::CoreReloadSnapshot, CoreReloadError>,
    load_err: Option<CliLoadError>,
    recovery: impl FnOnce() -> Option<weneed_runtime::CoreReloadRecovery>,
) -> Result<ApiReloadOutcome, ApiReloadFailure> {
    match res {
        Ok(snap) => Ok(ApiReloadOutcome {
            config_gen: snap.config_gen,
            has_runtime_mutations: snap.has_runtime_mutations,
            draining_generations: snap.draining_generations,
            listener_addrs: snap.listener_addrs,
            api_listener_addrs: snap.api_listener_addrs,
        }),
        Err(CoreReloadError::Conflict {
            current_config_gen,
            has_runtime_mutations,
        }) => Err(ApiReloadFailure::Conflict {
            config_gen: current_config_gen,
            has_runtime_mutations,
        }),
        Err(CoreReloadError::Blocked(reason)) => {
            let message = recovery().map_or_else(
                || reason.to_string(),
                |outcome| format!("{reason} (recovery={})", outcome.as_str()),
            );
            Err(ApiReloadFailure::Blocked(message))
        }
        Err(CoreReloadError::ActiveStopped) => Err(ApiReloadFailure::Unavailable),
        // Underlying errors can include local paths. Forward only the
        // failing stage and this transaction's recovery outcome.
        Err(CoreReloadError::Unrecovered { receipt, .. }) => Err(ApiReloadFailure::Cutover(receipt)),
        Err(CoreReloadError::StatePromotion(_)) => Err(ApiReloadFailure::Cutover(
            ApiCutoverFailure::StatePublication(recovery()),
        )),
        Err(CoreReloadError::Start(_)) => Err(ApiReloadFailure::Cutover(
            ApiCutoverFailure::Startup(recovery()),
        )),
        Err(CoreReloadError::Prepare(p)) => match load_err {
            Some(CliLoadError::InvalidConfig(msg)) => Err(ApiReloadFailure::InvalidConfig(msg)),
            Some(CliLoadError::Other(msg)) => Err(ApiReloadFailure::Prepare(msg)),
            _ => Err(ApiReloadFailure::Prepare(p.to_string())),
        },
    }
}

#[cfg(test)]
mod recovery_receipt {
    use super::*;
    use weneed_runtime::CoreReloadRecovery;

    #[test]
    fn state_publication_failure_keeps_the_actual_recovery_outcome() {
        for state in [
            CoreReloadRecovery::Rebuilt,
            CoreReloadRecovery::ListenersResumed,
            CoreReloadRecovery::Unchanged,
            CoreReloadRecovery::UncleanRollback,
            CoreReloadRecovery::PreparationFailed,
            CoreReloadRecovery::Stopping,
        ] {
            let error = std::io::Error::other("internal test cause");
            let failure = project_result(
                Err(CoreReloadError::StatePromotion(error)), None, || Some(state),
            ).expect_err("cannot report a failed publication as success");
            let ApiReloadFailure::Cutover(receipt) = failure else {
                panic!("unexpected failure category");
            };
            let message = receipt.to_string();
            assert!(message.ends_with(&format!("(recovery={})",state.as_str())), "{state:?}: {message}");
            assert!(!message.contains("internal test cause"));
            assert_eq!(receipt, ApiCutoverFailure::StatePublication(Some(state)));
        }
    }
}
