// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::NativeRawCoreService;
use super::{
    Arc, AssertUnwindSafe, Condvar, CoreCleanupFailure, CoreLifecycleState, CoreOwned,
    CoreRunReport, CoreRuntimeFailure, CoreShared, CoreStartError, CoreStartFailure, JoinHandle,
    MAX_CORE_CLEANUP_FAILURES, Mutex,
    catch_unwind, io,
    lock_recover, thread, wait_recover,
};

pub(super) fn push_cleanup_failure(
    failures: &mut Vec<CoreCleanupFailure>,
    truncated: &mut bool,
    failure: CoreCleanupFailure,
) {
    if failures.len() < MAX_CORE_CLEANUP_FAILURES {
        failures.push(failure);
    } else {
        *truncated = true;
    }
}

pub(super) fn fail_start(
    shared: &Arc<CoreShared>,
    owned: &mut CoreOwned,
    failure: CoreStartFailure,
) -> CoreStartError {
    let failure = lock_recover(&shared.startup_timed_out)
        .map_or(failure, |timeout| CoreStartFailure::StartupTimeout { timeout });
    let shutdown_started_at = shared.begin_stopping();
    let report = Arc::new(owned.finish_with_shared(
        Some(shared),
        CoreLifecycleState::StartFailedRolledBack,
        Some(failure),
        None,
        shutdown_started_at,
    ));
    shared.publish_start_failed(Arc::clone(&report));
    CoreStartError { failure, report }
}

#[derive(Default)]
pub(super) struct CoreStartGate {
    pub(super) released: Mutex<bool>,
    pub(super) changed: Condvar,
}

impl CoreStartGate {
    pub(super) fn wait(&self) {
        let mut released = lock_recover(&self.released);
        while !*released {
            released = wait_recover(&self.changed, released);
        }
    }

    pub(super) fn release(&self) {
        let mut released = lock_recover(&self.released);
        *released = true;
        self.changed.notify_all();
    }
}

pub(super) type CoreSupervisorTask = Box<dyn FnOnce() + Send + 'static>;

pub(super) trait CoreSupervisorSpawner {
    fn spawn(&self, task: CoreSupervisorTask) -> Result<JoinHandle<()>, io::ErrorKind>;
}

pub(super) struct SystemCoreSupervisorSpawner;

impl CoreSupervisorSpawner for SystemCoreSupervisorSpawner {
    fn spawn(&self, task: CoreSupervisorTask) -> Result<JoinHandle<()>, io::ErrorKind> {
        thread::Builder::new()
            .name("weneed-core-supervisor".to_owned())
            .spawn(task)
            .map_err(|error| error.kind())
    }
}

pub(super) fn run_supervisor_contained(shared: &CoreShared, mut owned: CoreOwned) {
    let report_source = Arc::clone(&owned.report_source);
    let platform = owned.platform.clone();
    let shutdown_timeout = owned.shutdown_timeout;
    let result = catch_unwind(AssertUnwindSafe(|| run_supervisor(shared, &mut owned)));
    let report = match result {
        Ok(report) => report,
        Err(_panic_payload) => {
            let shutdown_started_at = shared.begin_stopping();
            owned.cleanup_without_report();
            let shutdown_duration = shutdown_started_at.elapsed();
            let cleanup_failures = vec![CoreCleanupFailure::SupervisorPanicked];
            CoreRunReport {
                terminal_state: CoreLifecycleState::Stopped,
                start_failure: None,
                runtime_failure: Some(CoreRuntimeFailure::SupervisorPanicked),
                cleanup_failures: cleanup_failures.into_boxed_slice(),
                cleanup_failures_truncated: false,
                native_raw_socks: owned.native_raw_report.clone(),
                native_vless_server: shared.vless_report(),
                configured_network: None,
                dispatcher: report_source.report(),
                platform: platform.report(),
                shutdown_duration,
                shutdown_bound_exceeded: shutdown_duration > shutdown_timeout,
            }
        }
    };
    debug_assert!(report.shutdown_duration <= shutdown_timeout || report.shutdown_bound_exceeded);
    shared.publish_stopped(Arc::new(report));
}

#[cfg(all(
    any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd"
    ),
    feature = "tun-tcp"
))]
fn poll_tun_failure(owned: &CoreOwned) -> Option<CoreRuntimeFailure> {
    #[cfg(windows)]
    if owned
        .windows_tun
        .as_deref()
        .is_some_and(crate::windows_wintun_runtime::WindowsSystemTunOwner::is_finished)
    {
        return Some(CoreRuntimeFailure::WindowsTunExited);
    }
    #[cfg(target_os = "linux")]
    if owned
        .linux_tun
        .as_deref()
        .is_some_and(crate::linux_tun_runtime::LinuxSystemTunOwner::is_finished)
    {
        return Some(CoreRuntimeFailure::LinuxTunExited);
    }
    #[cfg(target_os = "android")]
    if owned
        .android_tun
        .as_deref()
        .is_some_and(crate::android_tun_runtime::AndroidSystemTunOwner::is_finished)
    {
        return Some(CoreRuntimeFailure::AndroidTunExited);
    }
    #[cfg(target_os = "macos")]
    if owned
        .darwin_tun
        .as_deref()
        .is_some_and(crate::darwin_tun_runtime::DarwinSystemTunOwner::is_finished)
    {
        return Some(CoreRuntimeFailure::DarwinTunExited);
    }
    #[cfg(target_os = "freebsd")]
    if owned
        .freebsd_tun
        .as_deref()
        .is_some_and(crate::freebsd_tun_runtime::FreeBsdSystemTunOwner::is_finished)
    {
        return Some(CoreRuntimeFailure::FreeBsdTunExited);
    }
    None
}

pub(super) fn run_supervisor(shared: &CoreShared, owned: &mut CoreOwned) -> CoreRunReport {
    let runtime_failure = loop {
        if shared.status().shutdown_requested() || shared.cancellation.is_cancelled() {
            // A published worker failure survives a later shutdown request.
            break dns_failure(owned);
        }
        if let Some(inbound_index) = shared.unexpected_vless_exit() {
            break Some(CoreRuntimeFailure::NativeInboundExited { inbound_index });
        }
        if let Some(failure) = dns_failure(owned) {
            break Some(failure);
        }
        if owned
            .native_raw_socks
            .as_ref()
            .is_some_and(NativeRawCoreService::is_finished)
        {
            break Some(CoreRuntimeFailure::NativeRawSocksExited);
        }
        #[cfg(all(
            any(
                windows,
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "freebsd"
            ),
            feature = "tun-tcp"
        ))]
        if let Some(failure) = poll_tun_failure(owned) {
            break Some(failure);
        }
        if shared.retirement_due() {
            shared.request_shutdown();
            break dns_failure(owned);
        }
        shared.wait_poll_or_shutdown(owned.monitor_poll_interval);
    };
    let shutdown_started_at = shared.begin_stopping();
    owned.finish_with_shared(
        Some(shared),
        CoreLifecycleState::Stopped,
        None,
        runtime_failure,
        shutdown_started_at,
    )
}

fn dns_failure(owned: &CoreOwned) -> Option<CoreRuntimeFailure> {
    owned
        .dns_ingress
        .as_ref()
        .is_some_and(crate::dns_inbound::DnsIngressOwner::failed)
        .then_some(CoreRuntimeFailure::DnsListenerExited)
}
