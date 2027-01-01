// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep rollback facts separate from the startup cause. The host can reuse
//! the original time budget even when the packet owner never reached it.
use super::services::RuntimeTunOwnerServices;
use super::{TunCore, TunStartup};
use crate::{CoreHostPolicy, LogRuntime, NetworkAuthority, NetworkMonitor, NetworkMonitorObserver};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use weneed_tun_platform::tun_hooks::{
    SystemTunRollback, SystemTunRollbackOutcome, TunRuntimeOwnerServices,
};

pub(super) struct EarlyRollback {
    pub(super) started_at: Instant,
    pub(super) log: Arc<LogRuntime>,
    pub(super) monitor: Option<NetworkMonitor>,
    pub(super) observer: Option<NetworkMonitorObserver>,
    pub(super) authority: NetworkAuthority,
    pub(super) policy: CoreHostPolicy,
}

fn failure(
    started_at: Instant,
    primary: io::Error,
    log: &LogRuntime,
    panicked: bool,
    detail: Option<io::Error>,
) -> io::Error {
    let outcome = if panicked {
        SystemTunRollbackOutcome::Panicked
    } else if detail.is_some() {
        SystemTunRollbackOutcome::Incomplete
    } else {
        SystemTunRollbackOutcome::Complete
    };
    if let Some(problem) = &detail {
        log.emit_runtime(
            weneed_config_adapter::NativeLogLevel::Warn,
            "core",
            &format!(
                "TUN startup {:?}, rollback {outcome:?}: {problem}",
                primary.kind()
            ),
        );
    }
    SystemTunRollback {
        started_at,
        outcome,
    }
    .attach(primary, detail)
}

impl EarlyRollback {
    pub(super) async fn finish(
        self,
        services: Box<RuntimeTunOwnerServices>,
        primary: io::Error,
    ) -> io::Error {
        let limit = self.policy.shutdown_timeout();
        // A partially started set of devices can already have joined its
        // earlier packet actors before service teardown begins.
        let started_at = SystemTunRollback::from_start_error(&primary)
            .map_or(self.started_at, |earlier| {
                self.started_at.min(earlier.started_at)
            });
        services.retire_before_packets(started_at.checked_add(limit));
        let monitor = self
            .monitor
            .map(|mut monitor| tokio::task::spawn_blocking(move || monitor.stop()));
        let auxiliary = tokio::spawn(services.finish_auxiliary(started_at, self.policy)).await;
        let mut panicked = false;
        let mut failed = Vec::new();
        if let Some(task) = monitor
            && let Err(error) = task.await
        {
            panicked |= error.is_panic();
            failed.push("monitor.stop");
        }
        // An observer survives initial publication failure and the worker's
        // own panic handler. A successful blocking task alone proves neither.
        let status = self.observer.as_ref().map(NetworkMonitorObserver::status);
        if let Some(state) = &status {
            panicked |= state.worker_panicked;
        }
        match auxiliary {
            Ok(report) => {
                if let Err(parts) = report.audit_cleanup(status.as_ref()) {
                    failed.extend(parts);
                }
            }
            Err(error) => {
                panicked |= error.is_panic();
                failed.push("auxiliary.join");
            }
        }
        let leases = self.authority.snapshot().active_leases;
        if leases != 0 {
            failed.push("network.leases");
        }
        if started_at.elapsed() > limit {
            failed.push("deadline");
        }
        let detail = (!failed.is_empty()).then(|| {
            io::Error::other(format!(
                "components={failed:?}, leases={leases}, monitor={status:?}"
            ))
        });
        failure(started_at, primary, &self.log, panicked, detail)
    }
}

pub(super) async fn after_launch(
    startup: &TunStartup,
    core: TunCore,
    primary: io::Error,
    timeout: Duration,
) -> io::Error {
    let started_at = startup.rollback_start();
    let log = Arc::clone(&core.log_runtime);
    let (panicked, detail) = match core.stop().await {
        Ok(report) if report.cleanup_clean && started_at.elapsed() <= timeout => (false, None),
        Ok(report) => {
            let panicked = report
                .network_monitor
                .as_ref()
                .is_some_and(|s| s.worker_panicked)
                || report.snapshot.task_panics != 0;
            let detail = io::Error::other(format!(
                "deadline={}, packet={:?}, leases={}, registry={}, raw_io={}, task_panics={}, monitor={:?}, auxiliary={:?}",
                report.shutdown_bound_exceeded || started_at.elapsed() > timeout,
                report.packet_error,
                report.network_active_leases,
                report.registry_entries,
                report.raw_io,
                report.snapshot.task_panics,
                report.network_monitor,
                startup.auxiliary_failures(),
            ));
            (panicked, Some(detail))
        }
        Err(error) => {
            let panic = error
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<tokio::task::JoinError>())
                .is_some_and(tokio::task::JoinError::is_panic);
            (
                panic,
                Some(io::Error::other(format!(
                    "packet owner join failed: {:?}",
                    error.kind()
                ))),
            )
        }
    };
    failure(started_at, primary, &log, panicked, detail)
}
