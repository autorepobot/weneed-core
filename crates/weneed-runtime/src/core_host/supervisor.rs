// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "experimental-vless-raw-async")]
use super::NativeRawCoreService;
use super::{
    Arc, AssertUnwindSafe, Condvar, CoreCleanupFailure, CoreLifecycleState, CoreOwned,
    CoreRunReport, CoreRuntimeFailure, CoreShared, CoreStartError, CoreStartFailure, JoinHandle,
    MAX_CORE_CLEANUP_FAILURES, Mutex, SocksListenerRunReport, SocksListenerTermination,
    catch_unwind, io,
    lock_recover, thread, wait_recover,
};

pub(super) fn classify_listener_cleanup(
    inbound_index: usize,
    report: &SocksListenerRunReport,
    failures: &mut Vec<CoreCleanupFailure>,
    truncated: &mut bool,
) {
    if report.termination() != SocksListenerTermination::ShutdownRequested {
        push_cleanup_failure(
            failures,
            truncated,
            CoreCleanupFailure::ListenerTermination {
                inbound_index,
                termination: report.termination(),
            },
        );
    }
    if report.shutdown_bound_exceeded() {
        push_cleanup_failure(
            failures,
            truncated,
            CoreCleanupFailure::ListenerShutdownBoundExceeded { inbound_index },
        );
    }
    let worker_panics = report.report().panicked();
    if worker_panics != 0 {
        push_cleanup_failure(
            failures,
            truncated,
            CoreCleanupFailure::ListenerWorkerPanics {
                inbound_index,
                count: worker_panics,
            },
        );
    }
}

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
    let report = Arc::new(owned.finish(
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
                socks_execution_mode: owned.socks_execution_mode,
                terminal_state: CoreLifecycleState::Stopped,
                start_failure: None,
                runtime_failure: Some(CoreRuntimeFailure::SupervisorPanicked),
                cleanup_failures: cleanup_failures.into_boxed_slice(),
                cleanup_failures_truncated: false,
                listeners: Box::new([]),
                #[cfg(feature = "experimental-vless-raw-async")]
                native_raw_socks: owned.native_raw_report.clone(),
                #[cfg(feature = "experimental-vless-raw-async")]
                native_vless_server: owned.native_vless_server_report.clone(),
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
        if shared.cancellation.is_cancelled() {
            break None;
        }
        if let Some(inbound_index) = owned.first_finished_listener() {
            break Some(CoreRuntimeFailure::ListenerExited { inbound_index });
        }
        if owned.dns_ingress.as_ref().is_some_and(crate::dns_inbound::DnsIngressOwner::is_finished) {
            break Some(CoreRuntimeFailure::DnsListenerExited);
        }
        #[cfg(feature = "experimental-vless-raw-async")]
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
        #[cfg(feature = "experimental-vless-raw-async")]
        if let Some(service) = owned.native_vless_server.as_mut() {
            #[cfg(any(
                feature = "transport-ws",
                feature = "transport-grpc",
                feature = "transport-httpupgrade",
                feature = "transport-legacy-http",
                feature = "transport-mkcp",
                feature = "transport-quic",
                feature = "transport-xhttp"
            ))]
            if service
                .reap_finished()
                .into_iter()
                .any(|(index, failed)| failed || !shared.vless_inbound_stop_requested(index))
            {
                break Some(CoreRuntimeFailure::NativeVlessServerExited);
            }
            if service.is_finished() {
                if !shared.all_vless_inbounds_stop_requested() {
                    break Some(CoreRuntimeFailure::NativeVlessServerExited);
                }
                // An explicit listener stop must reap its worker even when it
                // was the last listener, without stopping the Core authority.
                if let Some(service) = owned.native_vless_server.take() {
                    match service.shutdown() {
                        Ok(report) => owned.native_vless_server_report = Some(report),
                        Err(failure) => {
                            owned.native_vless_server_report =
                                failure.report.map(|report| *report);
                            break Some(CoreRuntimeFailure::NativeVlessServerExited);
                        }
                    }
                }
            }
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
