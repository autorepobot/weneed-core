// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "experimental-vless-raw-async")]
use super::{CoreNativeRawSocksReport, NativeRawCoreService, VlessServerCoreService};
use super::{
    Arc, AssertUnwindSafe, BoundSocksListener, ConfiguredNetworkOwner,
    ConfiguredNetworkOwnerFailure, CoreCleanupFailure, CoreControl, CoreLifecycleState,
    CoreListenerRunReport, CoreRunReport, CoreRuntimeFailure, CoreShared, CoreSocksExecutionMode,
    CoreStartFailure, CoreStartGate, CoreStatus, CoreSupervisorSpawner, CoreSupervisorTask,
    CoreWaitError, DispatcherReportSource, Duration, Instant, JoinHandle,
    Mutex, PlatformNetwork, PreparedCoreListener, SocketAddr, SocksListenerPolicy,
    SocksListenerService, SocksSessionDispatcher, TcpDispatcherReport, catch_unwind,
    classify_listener_cleanup,
    fmt, lock_recover, push_cleanup_failure, run_supervisor_contained, thread,
};

/// Owning handle for one published Core supervisor generation.
pub struct CoreInstance {
    pub(super) shared: Arc<CoreShared>,
    pub(super) local_addrs: Box<[SocketAddr]>,
    pub(super) api_addrs: Box<[SocketAddr]>,
    pub(super) acme_addrs: Box<[SocketAddr]>,
    pub(super) owner_armed: bool,
}

impl CoreInstance {
    /// Return the published proxy listener addresses followed by DNS listener addresses.
    #[must_use]
    pub fn listener_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Return the active management API TCP listener addresses (including resolved ephemeral ports).
    #[must_use]
    pub fn api_listener_addrs(&self) -> &[SocketAddr] {
        &self.api_addrs
    }

    #[must_use]
    pub fn acme_challenge_addrs(&self) -> &[SocketAddr] {
        &self.acme_addrs
    }

    /// Create a cloneable status/shutdown/wait control.
    #[must_use]
    pub fn control(&self) -> CoreControl {
        CoreControl {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Return the current lifecycle snapshot.
    #[must_use]
    pub fn status(&self) -> CoreStatus {
        self.shared.status()
    }

    #[cfg(test)]
    pub(crate) fn reload_live_resources_now(&self) -> Option<crate::ResourceReloadSnapshot> {
        self.shared.live_reload().map(|lr| {
            lr.poll_once();
            lr.snapshot()
        })
    }

    /// Wait without initiating shutdown, then join the supervisor.
    ///
    /// # Errors
    ///
    /// Returns only an unexpected contained supervisor join failure.
    pub fn wait(mut self) -> Result<Arc<CoreRunReport>, CoreWaitError> {
        let report = self.control().wait();
        self.disarm();
        report
    }

    /// Request shutdown and wait for the exact cached terminal report.
    ///
    /// # Errors
    ///
    /// Returns only an unexpected contained supervisor join failure.
    pub fn shutdown(mut self) -> Result<Arc<CoreRunReport>, CoreWaitError> {
        let report = self.control().shutdown_and_wait();
        self.disarm();
        report
    }

    pub(super) fn disarm(&mut self) {
        if self.owner_armed {
            self.owner_armed = false;
            self.shared.runtime_owner_dropped();
        }
    }
}

impl fmt::Debug for CoreInstance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoreInstance")
            .field("status", &self.status())
            .field("listener_addrs", &self.local_addrs)
            .finish_non_exhaustive()
    }
}

impl Drop for CoreInstance {
    fn drop(&mut self) {
        if self.owner_armed {
            self.shared.request_shutdown();
            let _ignored_report = self.shared.wait_report();
            let _ignored_join = self.shared.join_supervisor();
            self.disarm();
        }
    }
}

pub(super) fn bind_and_start_listeners(
    shared: &CoreShared,
    listeners: Vec<PreparedCoreListener>,
    dispatcher: &Arc<dyn SocksSessionDispatcher>,
    policy: SocksListenerPolicy,
    owned: &mut CoreOwned,
) -> Result<(), CoreStartFailure> {
    if shared.cancellation.is_cancelled() {
        return Err(CoreStartFailure::Cancelled);
    }
    let mut bound = Vec::with_capacity(listeners.len());
    for listener in listeners {
        if shared.cancellation.is_cancelled() {
            return Err(CoreStartFailure::Cancelled);
        }
        let inbound_index = listener.inbound_index;
        let listener =
            listener
                .prepared
                .bind()
                .map_err(|source| CoreStartFailure::ListenerBind {
                    inbound_index,
                    source,
                })?;
        bound.push(BoundCoreListener {
            inbound_index,
            listener,
        });
    }
    for listener in bound {
        if shared.cancellation.is_cancelled() {
            return Err(CoreStartFailure::Cancelled);
        }
        let inbound_index = listener.inbound_index;
        let service = listener
            .listener
            .start(Arc::clone(dispatcher), policy)
            .map_err(|source| CoreStartFailure::ListenerStart {
                inbound_index,
                source,
            })?;
        lock_recover(&shared.state)
            .sync_listener_observers
            .push((inbound_index, service.numeric_observer()));
        shared.register_accept_stop_hook(service.stop_accepting_handle());
        owned.listeners.push(CoreListenerService {
            inbound_index,
            service,
        });
    }
    if shared.cancellation.is_cancelled() {
        return Err(CoreStartFailure::Cancelled);
    }
    Ok(())
}

pub(super) struct SpawnedCoreSupervisor {
    pub(super) handle: JoinHandle<()>,
    pub(super) gate: Arc<CoreStartGate>,
}

pub(super) struct CoreSupervisorSpawnFailure {
    pub(super) failure: CoreStartFailure,
    pub(super) owned: Box<CoreOwned>,
}

pub(super) fn spawn_core_supervisor<SP>(
    shared: &Arc<CoreShared>,
    owned: CoreOwned,
    spawner: &SP,
) -> Result<SpawnedCoreSupervisor, CoreSupervisorSpawnFailure>
where
    SP: CoreSupervisorSpawner,
{
    if shared.cancellation.is_cancelled() {
        return Err(CoreSupervisorSpawnFailure {
            failure: CoreStartFailure::Cancelled,
            owned: Box::new(owned),
        });
    }
    let fallback_mode = owned.socks_execution_mode;
    let fallback_report_source = Arc::clone(&owned.report_source);
    let fallback_platform = owned.platform.clone();
    let fallback_shutdown_timeout = owned.shutdown_timeout;
    let fallback_poll_interval = owned.monitor_poll_interval;
    let err_report_source = Arc::clone(&owned.report_source);
    let err_platform = owned.platform.clone();
    let transfer = Arc::new(Mutex::new(Some(owned)));
    let gate = Arc::new(CoreStartGate::default());
    let task_shared = Arc::clone(shared);
    let task_transfer = Arc::clone(&transfer);
    let task_gate = Arc::clone(&gate);
    let task: CoreSupervisorTask = Box::new(move || {
        task_gate.wait();
        let Some(mut owned) = lock_recover(&task_transfer).take() else {
            let mut fallback = CoreOwned::new(
                fallback_mode,
                fallback_report_source,
                fallback_platform,
                fallback_shutdown_timeout,
                fallback_poll_interval,
            );
            let shutdown_started_at = task_shared.begin_stopping();
            let report = fallback.finish(
                CoreLifecycleState::Stopped,
                None,
                Some(CoreRuntimeFailure::SupervisorPanicked),
                shutdown_started_at,
            );
            task_shared.publish_stopped(Arc::new(report));
            return;
        };
        if let Some(dns) = owned.dns_ingress.as_mut() {
            dns.activate();
        }
        run_supervisor_contained(&task_shared, owned);
    });
    match spawner.spawn(task) {
        Ok(handle) => Ok(SpawnedCoreSupervisor { handle, gate }),
        Err(kind) => {
            let owned = lock_recover(&transfer).take().unwrap_or_else(|| {
                CoreOwned::new(
                    fallback_mode,
                    err_report_source,
                    err_platform,
                    fallback_shutdown_timeout,
                    fallback_poll_interval,
                )
            });
            Err(CoreSupervisorSpawnFailure {
                failure: CoreStartFailure::SupervisorThread { kind },
                owned: Box::new(owned),
            })
        }
    }
}

pub(super) struct BoundCoreListener {
    pub(super) inbound_index: usize,
    pub(super) listener: BoundSocksListener,
}

pub(super) struct CoreListenerService {
    pub(super) inbound_index: usize,
    pub(super) service: SocksListenerService,
}

pub(crate) struct CoreOwned {
    pub(super) network_monitor: Option<crate::NetworkMonitor>,
    pub(super) network_monitor_observer: Option<crate::NetworkMonitorObserver>,
    pub(super) socks_execution_mode: CoreSocksExecutionMode,
    pub(super) listeners: Vec<CoreListenerService>,
    pub(super) configured_network: Option<ConfiguredNetworkOwner>,
    pub(super) state_store: Option<Arc<crate::config_driven_dns::state_store::StateStore>>,
    pub(super) rule_sets: Option<crate::rule_set_manager::RuleSetManager>,
    pub(super) cert_manager: Option<crate::cert_manager::CertificateRuntimeManager>,
    pub(super) resource_reload: Option<crate::live_reload::ResourceReloadManager>,
    pub(super) health_check: Option<crate::outbound_group::HealthCheckManager>,
    pub(super) ntp_sync: Option<crate::ntp_sync::NtpSyncManager>,
    pub(super) log_runtime: Option<Arc<crate::LogRuntime>>,
    pub(super) dns_ingress: Option<crate::dns_inbound::DnsIngressOwner>,
    pub(super) api_server: Option<crate::api_runtime::ApiServerOwner>,
    pub(super) system_proxy: Option<crate::system_proxy::SystemProxyGuard>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) native_raw_socks: Option<NativeRawCoreService>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) native_vless_server: Option<VlessServerCoreService>,
    #[cfg(all(windows, feature = "tun-tcp"))]
    pub(super) windows_tun: Option<Box<crate::windows_wintun_runtime::WindowsSystemTunOwner>>,
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    pub(super) linux_tun: Option<Box<crate::linux_tun_runtime::LinuxSystemTunOwner>>,
    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    pub(super) android_tun: Option<Box<crate::android_tun_runtime::AndroidSystemTunOwner>>,
    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    pub(super) darwin_tun: Option<Box<crate::darwin_tun_runtime::DarwinSystemTunOwner>>,
    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    pub(super) freebsd_tun: Option<Box<crate::freebsd_tun_runtime::FreeBsdSystemTunOwner>>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) native_vless_server_report: Option<crate::VlessServerCoreReport>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) native_raw_report: Option<CoreNativeRawSocksReport>,
    pub(super) report_source: Arc<dyn DispatcherReportSource>,
    pub(super) platform: PlatformNetwork,
    pub(super) shutdown_timeout: Duration,
    pub(super) shutdown_drain: Option<Duration>,
    pub(super) monitor_poll_interval: Duration,
    pub(super) finished: bool,
}

impl CoreOwned {
    pub(super) fn stop_network_notifications(&mut self) -> Option<CoreCleanupFailure> {
        if let Some(mut monitor) = self.network_monitor.take() {
            monitor.stop();
        }
        let status = self.network_monitor_observer.as_ref()?.status();
        (status.worker_panicked || status.pending_registrations != 0).then_some(
            CoreCleanupFailure::NetworkNotifications {
                worker_panicked: status.worker_panicked,
                pending_registrations: status.pending_registrations,
            },
        )
    }

    pub(super) fn new(
        socks_execution_mode: CoreSocksExecutionMode,
        report_source: Arc<dyn DispatcherReportSource>,
        platform: PlatformNetwork,
        shutdown_timeout: Duration,
        monitor_poll_interval: Duration,
    ) -> Self {
        Self {
            network_monitor: None,
            network_monitor_observer: None,
            socks_execution_mode,
            listeners: Vec::new(),
            configured_network: None,
            state_store: None,
            rule_sets: None,
            cert_manager: None,
            resource_reload: None,
            health_check: None,
            ntp_sync: None,
            log_runtime: None,
            dns_ingress: None,
            api_server: None,
            system_proxy: None,
            #[cfg(feature = "experimental-vless-raw-async")]
            native_raw_socks: None,
            #[cfg(feature = "experimental-vless-raw-async")]
            native_vless_server: None,
            #[cfg(all(windows, feature = "tun-tcp"))]
            windows_tun: None,
            #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
            linux_tun: None,
            #[cfg(all(target_os = "android", feature = "tun-tcp"))]
            android_tun: None,
            #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
            darwin_tun: None,
            #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
            freebsd_tun: None,
            #[cfg(feature = "experimental-vless-raw-async")]
            native_vless_server_report: None,
            #[cfg(feature = "experimental-vless-raw-async")]
            native_raw_report: None,
            report_source,
            platform,
            shutdown_timeout,
            shutdown_drain: None,
            monitor_poll_interval,
            finished: false,
        }
    }

    pub(super) const fn with_shutdown_drain(mut self, shutdown_drain: Option<Duration>) -> Self {
        self.shutdown_drain = shutdown_drain;
        self
    }

    pub(super) fn first_finished_listener(&self) -> Option<usize> {
        self.listeners
            .iter()
            .find(|listener| listener.service.is_finished())
            .map(|listener| listener.inbound_index)
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn request_native_shutdown(&self) {
        #[cfg(feature = "experimental-vless-raw-async")]
        if let Some(service) = &self.native_raw_socks {
            service.request_shutdown();
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        if let Some(service) = &self.native_vless_server {
            service.request_shutdown();
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "keep ordered owner shutdown and final reporting together"
    )]
    pub(super) fn finish(
        &mut self,
        terminal_state: CoreLifecycleState,
        start_failure: Option<CoreStartFailure>,
        runtime_failure: Option<CoreRuntimeFailure>,
        shutdown_started_at: Instant,
    ) -> CoreRunReport {
        self.finish_with_shared(
            None,
            terminal_state,
            start_failure,
            runtime_failure,
            shutdown_started_at,
        )
    }

    #[allow(
        clippy::too_many_lines,
        reason = "keep ordered owner shutdown and final reporting together"
    )]
    pub(super) fn finish_with_shared(
        &mut self,
        shared: Option<&CoreShared>,
        terminal_state: CoreLifecycleState,
        start_failure: Option<CoreStartFailure>,
        runtime_failure: Option<CoreRuntimeFailure>,
        shutdown_started_at: Instant,
    ) -> CoreRunReport {
        if start_failure.is_none() {
            // Phase 1: reject new inbound & management API connections first.
            if let Some(shared) = shared {
                shared.stop_accepting_listeners();
            }
            if let Some(api) = &self.api_server {
                api.stop_accepting();
            }
            // Phase 2: wait up to `general.lifecycle.shutdownDrainSecs` for active sessions to drain.
            let skip = shared.is_some_and(|s| {
                s.skip_shutdown_drain
                    .load(std::sync::atomic::Ordering::Acquire)
            });
            if !skip
                && let Some(drain) = self.shutdown_drain.filter(|d| !d.is_zero())
            {
                let deadline = shutdown_started_at + drain;
                loop {
                    let has_active = shared.is_some_and(CoreShared::has_active_sessions)
                        || self
                            .api_server
                            .as_ref()
                            .is_some_and(crate::api_runtime::ApiServerOwner::has_active_sessions);
                    if !has_active
                        || shared.is_some_and(|s| {
                            s.skip_shutdown_drain
                                .load(std::sync::atomic::Ordering::Acquire)
                        })
                    {
                        break;
                    }
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    thread::sleep(rem.min(Duration::from_millis(10)));
                }
            }
        }
        // Phase 3: stop/join external background consumers that may borrow
        // `RawNativeEndpoint` / `DetourHub` handles sharing `native_raw_socks`'s
        // `RawCounters` and outbound pools BEFORE cancelling `native_raw_socks`,
        // and cancel all primary services/listeners BEFORE fencing the platform
        // authority or cancelling `configured_network` so active sessions always
        // classify shutdown as cancellation rather than transport/DNS failure.
        let mut cleanup_failures = Vec::new();
        let mut cleanup_failures_truncated = false;
        if let Some(api) = &self.api_server {
            api.cancel_sessions();
        }
        if let Some(rule_sets) = &self.rule_sets {
            rule_sets.cancel();
        }
        if let Some(cert_mgr) = &self.cert_manager {
            cert_mgr.cancel();
        }
        if let Some(reload) = &self.resource_reload {
            reload.cancel();
        }
        if let Some(ntp) = &self.ntp_sync {
            ntp.cancel();
        }
        if let Some(hc) = &self.health_check {
            hc.cancel();
        }
        if let Some(hc) = self.health_check.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| hc.finish()));
        }
        if let Some(rule_sets) = self.rule_sets.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| rule_sets.finish()));
        }
        if let Some(cert_mgr) = self.cert_manager.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| cert_mgr.finish()));
        }
        if let Some(reload) = self.resource_reload.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| reload.finish()));
        }
        if let Some(ntp) = self.ntp_sync.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| ntp.finish()));
        }
        if let Some(api) = self.api_server.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| api.shutdown()));
        }
        if let Some(owner) = self.dns_ingress.take()
            && let Err(error) = owner.shutdown()
        {
            push_cleanup_failure(
                &mut cleanup_failures,
                &mut cleanup_failures_truncated,
                CoreCleanupFailure::DnsListener { kind: error.kind() },
            );
        }
        if let Some(shared) = shared {
            shared.cancel_services();
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        self.request_native_shutdown();
        #[cfg(all(windows, feature = "tun-tcp"))]
        if let Some(tun) = &self.windows_tun {
            tun.request_stop();
        }
        #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
        if let Some(tun) = &self.linux_tun {
            tun.request_stop();
        }
        #[cfg(all(target_os = "android", feature = "tun-tcp"))]
        if let Some(tun) = &self.android_tun {
            tun.request_stop();
        }
        #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
        if let Some(tun) = &self.darwin_tun {
            tun.request_stop();
        }
        #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
        if let Some(tun) = &self.freebsd_tun {
            tun.request_stop();
        }
        for listener in &self.listeners {
            listener.service.request_shutdown();
        }
        self.platform.network_authority().stop();
        if let Some(failure) = self.stop_network_notifications() {
            push_cleanup_failure(
                &mut cleanup_failures,
                &mut cleanup_failures_truncated,
                failure,
            );
        }
        if let Some(network) = &self.configured_network {
            network
                .cancellation_handle()
                .cancel_with_deadline(shutdown_started_at.checked_add(self.shutdown_timeout));
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        self.finish_native_raw(&mut cleanup_failures, &mut cleanup_failures_truncated);
        #[cfg(feature = "experimental-vless-raw-async")]
        self.finish_native_vless_server(&mut cleanup_failures, &mut cleanup_failures_truncated);
        let mut listener_reports = Vec::with_capacity(self.listeners.len());
        while let Some(listener) = self.listeners.pop() {
            let inbound_index = listener.inbound_index;
            match catch_unwind(AssertUnwindSafe(|| listener.service.shutdown())) {
                Ok(report) => {
                    classify_listener_cleanup(
                        inbound_index,
                        &report,
                        &mut cleanup_failures,
                        &mut cleanup_failures_truncated,
                    );
                    listener_reports.push(CoreListenerRunReport {
                        inbound_index,
                        report,
                    });
                }
                Err(_panic_payload) => push_cleanup_failure(
                    &mut cleanup_failures,
                    &mut cleanup_failures_truncated,
                    CoreCleanupFailure::ListenerShutdownPanicked { inbound_index },
                ),
            }
        }
        listener_reports.sort_unstable_by_key(|entry| entry.inbound_index);
        if let Some(mut sp) = self.system_proxy.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| sp.restore()));
        }
        #[cfg(all(windows, feature = "tun-tcp"))]
        self.finish_windows_tun(&mut cleanup_failures, &mut cleanup_failures_truncated);
        #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
        Self::finish_tun_owner(
            &mut self.linux_tun,
            crate::linux_tun_runtime::LinuxSystemTunOwner::shutdown,
            CoreCleanupFailure::LinuxTunCleanup,
            CoreCleanupFailure::LinuxTunShutdownPanicked,
            &mut cleanup_failures,
            &mut cleanup_failures_truncated,
        );
        #[cfg(all(target_os = "android", feature = "tun-tcp"))]
        Self::finish_tun_owner(
            &mut self.android_tun,
            crate::android_tun_runtime::AndroidSystemTunOwner::shutdown,
            CoreCleanupFailure::AndroidTunCleanup,
            CoreCleanupFailure::AndroidTunShutdownPanicked,
            &mut cleanup_failures,
            &mut cleanup_failures_truncated,
        );
        #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
        Self::finish_tun_owner(
            &mut self.darwin_tun,
            crate::darwin_tun_runtime::DarwinSystemTunOwner::shutdown,
            CoreCleanupFailure::DarwinTunCleanup,
            CoreCleanupFailure::DarwinTunShutdownPanicked,
            &mut cleanup_failures,
            &mut cleanup_failures_truncated,
        );
        #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
        Self::finish_tun_owner(
            &mut self.freebsd_tun,
            crate::freebsd_tun_runtime::FreeBsdSystemTunOwner::shutdown,
            CoreCleanupFailure::FreeBsdTunCleanup,
            CoreCleanupFailure::FreeBsdTunShutdownPanicked,
            &mut cleanup_failures,
            &mut cleanup_failures_truncated,
        );
        self.state_store = None;
        let configured_network = self.configured_network.take().and_then(|network| {
            match catch_unwind(AssertUnwindSafe(|| network.finish())) {
                Ok(Ok(report)) => {
                    if report.quic_drain().is_some_and(|drain| !drain.clean) {
                        push_cleanup_failure(
                            &mut cleanup_failures,
                            &mut cleanup_failures_truncated,
                            CoreCleanupFailure::DnsQuicDrain,
                        );
                    }
                    Some(report)
                }
                Ok(Err(failure)) => {
                    push_cleanup_failure(
                        &mut cleanup_failures,
                        &mut cleanup_failures_truncated,
                        CoreCleanupFailure::ConfiguredNetworkOwner { failure },
                    );
                    None
                }
                Err(_panic_payload) => {
                    push_cleanup_failure(
                        &mut cleanup_failures,
                        &mut cleanup_failures_truncated,
                        CoreCleanupFailure::ConfiguredNetworkOwner {
                            failure: ConfiguredNetworkOwnerFailure::OwnerPanicked,
                        },
                    );
                    None
                }
            }
        });
        self.finished = true;
        if start_failure.is_none()
            && let Some(log) = self.log_runtime.take()
        {
            log.emit_runtime(
                weneed_config_adapter::NativeLogLevel::Info,
                "core",
                "core stopped",
            );
        }
        self.log_runtime = None;
        let shutdown_duration = shutdown_started_at.elapsed();
        CoreRunReport {
            socks_execution_mode: self.socks_execution_mode,
            terminal_state,
            start_failure,
            runtime_failure,
            cleanup_failures: cleanup_failures.into_boxed_slice(),
            cleanup_failures_truncated,
            listeners: listener_reports.into_boxed_slice(),
            #[cfg(feature = "experimental-vless-raw-async")]
            native_raw_socks: self.native_raw_report.clone(),
            #[cfg(feature = "experimental-vless-raw-async")]
            native_vless_server: self.native_vless_server_report.clone(),
            configured_network,
            dispatcher: self.dispatcher_report(),
            platform: self.platform.report(),
            shutdown_duration,
            shutdown_bound_exceeded: shutdown_duration > self.shutdown_timeout,
        }
    }

    pub(super) fn dispatcher_report(&self) -> TcpDispatcherReport {
        self.report_source.report()
    }



    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn finish_native_raw(&mut self, failures: &mut Vec<CoreCleanupFailure>, truncated: &mut bool) {
        if let Some(service) = self.native_raw_socks.take() {
            match catch_unwind(AssertUnwindSafe(|| service.shutdown())) {
                Ok(report) => self.native_raw_report = Some(report),
                Err(_panic_payload) => push_cleanup_failure(
                    failures,
                    truncated,
                    CoreCleanupFailure::NativeRawSocksShutdownPanicked,
                ),
            }
        }
        if self
            .native_raw_report
            .as_ref()
            .is_some_and(CoreNativeRawSocksReport::cleanup_failed)
        {
            push_cleanup_failure(
                failures,
                truncated,
                CoreCleanupFailure::NativeRawSocksCleanup,
            );
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn finish_native_vless_server(
        &mut self,
        failures: &mut Vec<CoreCleanupFailure>,
        truncated: &mut bool,
    ) {
        if let Some(service) = self.native_vless_server.take() {
            match catch_unwind(AssertUnwindSafe(|| service.shutdown())) {
                Ok(Ok(report)) => self.native_vless_server_report = Some(report),
                Ok(Err(failure)) => {
                    self.native_vless_server_report = failure.report.map(|report| *report);
                    push_cleanup_failure(
                        failures,
                        truncated,
                        CoreCleanupFailure::NativeVlessServerCleanup,
                    );
                }
                Err(_panic_payload) => push_cleanup_failure(
                    failures,
                    truncated,
                    CoreCleanupFailure::NativeVlessServerShutdownPanicked,
                ),
            }
        }
    }

    #[cfg(all(windows, feature = "tun-tcp"))]
    pub(super) fn finish_windows_tun(&mut self, failures: &mut Vec<CoreCleanupFailure>, truncated: &mut bool) {
        if let Some(owner) = self.windows_tun.take() {
            match catch_unwind(AssertUnwindSafe(|| (*owner).shutdown())) {
                Ok(Ok(())) => {}
                Ok(Err(_)) => push_cleanup_failure(
                    failures,
                    truncated,
                    CoreCleanupFailure::WindowsTunCleanup,
                ),
                Err(_panic_payload) => push_cleanup_failure(
                    failures,
                    truncated,
                    CoreCleanupFailure::WindowsTunShutdownPanicked,
                ),
            }
        }
    }

    #[cfg(all(unix, feature = "tun-tcp"))]
    pub(super) fn finish_tun_owner<O>(
        slot: &mut Option<Box<O>>,
        shutdown: fn(O) -> Result<(), weneed_tun_platform::tun_hooks::SystemTunShutdownError>,
        cleanup_failure: CoreCleanupFailure,
        panic_failure: CoreCleanupFailure,
        failures: &mut Vec<CoreCleanupFailure>,
        truncated: &mut bool,
    ) {
        if let Some(owner) = slot.take() {
            match catch_unwind(AssertUnwindSafe(|| shutdown(*owner))) {
                Ok(Ok(())) => {}
                Ok(Err(_)) => push_cleanup_failure(failures, truncated, cleanup_failure),
                Err(_panic_payload) => push_cleanup_failure(failures, truncated, panic_failure),
            }
        }
    }

    fn request_auxiliary_owners_stop(&self) {
        if let Some(api) = &self.api_server {
            api.cancel_sessions();
        }
        if let Some(rule_sets) = &self.rule_sets {
            rule_sets.cancel();
        }
        if let Some(cert_mgr) = &self.cert_manager {
            cert_mgr.cancel();
        }
        if let Some(reload) = &self.resource_reload {
            reload.cancel();
        }
        if let Some(ntp) = &self.ntp_sync {
            ntp.cancel();
        }
        if let Some(hc) = &self.health_check {
            hc.cancel();
        }
    }

    fn request_primary_owners_stop(&mut self) {
        #[cfg(feature = "experimental-vless-raw-async")]
        self.request_native_shutdown();
        #[cfg(all(windows, feature = "tun-tcp"))]
        if let Some(tun) = &self.windows_tun {
            tun.request_stop();
        }
        #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
        if let Some(tun) = &self.linux_tun {
            tun.request_stop();
        }
        #[cfg(all(target_os = "android", feature = "tun-tcp"))]
        if let Some(tun) = &self.android_tun {
            tun.request_stop();
        }
        #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
        if let Some(tun) = &self.darwin_tun {
            tun.request_stop();
        }
        #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
        if let Some(tun) = &self.freebsd_tun {
            tun.request_stop();
        }
        for listener in &self.listeners {
            listener.service.request_shutdown();
        }
        self.platform.network_authority().stop();
        let _notification_cleanup = self.stop_network_notifications();
        if let Some(network) = &self.configured_network {
            network.cancel();
        }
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
    fn shutdown_tun_owners_without_report(&mut self) {
        #[cfg(all(windows, feature = "tun-tcp"))]
        if let Some(owner) = self.windows_tun.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _ = (*owner).shutdown();
            }));
        }
        #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
        if let Some(owner) = self.linux_tun.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _ = (*owner).shutdown();
            }));
        }
        #[cfg(all(target_os = "android", feature = "tun-tcp"))]
        if let Some(owner) = self.android_tun.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _ = (*owner).shutdown();
            }));
        }
        #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
        if let Some(owner) = self.darwin_tun.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _ = (*owner).shutdown();
            }));
        }
        #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
        if let Some(owner) = self.freebsd_tun.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _ = (*owner).shutdown();
            }));
        }
    }

    pub(super) fn cleanup_without_report(&mut self) {
        self.request_auxiliary_owners_stop();
        if let Some(hc) = self.health_check.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| hc.finish()));
        }
        if let Some(rule_sets) = self.rule_sets.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| rule_sets.finish()));
        }
        if let Some(cert_mgr) = self.cert_manager.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| cert_mgr.finish()));
        }
        if let Some(reload) = self.resource_reload.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| reload.finish()));
        }
        if let Some(ntp) = self.ntp_sync.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| ntp.finish()));
        }
        if let Some(api) = self.api_server.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| api.shutdown()));
        }
        drop(self.dns_ingress.take());
        self.request_primary_owners_stop();
        #[cfg(feature = "experimental-vless-raw-async")]
        if let Some(service) = self.native_raw_socks.take()
            && let Ok(report) = catch_unwind(AssertUnwindSafe(|| service.shutdown()))
        {
            self.native_raw_report = Some(report);
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        if let Some(service) = self.native_vless_server.take()
            && let Ok(report) = catch_unwind(AssertUnwindSafe(|| service.shutdown()))
        {
            match report {
                Ok(report) => self.native_vless_server_report = Some(report),
                Err(failure) => {
                    self.native_vless_server_report = failure.report.map(|report| *report);
                }
            }
        }
        while let Some(listener) = self.listeners.pop() {
            let _ignored = catch_unwind(AssertUnwindSafe(|| listener.service.shutdown()));
        }
        if let Some(mut sp) = self.system_proxy.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| sp.restore()));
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
        self.shutdown_tun_owners_without_report();
        self.state_store = None;
        if let Some(network) = self.configured_network.take() {
            let _ignored = catch_unwind(AssertUnwindSafe(|| network.finish()));
        }
        self.finished = true;
    }
}

impl Drop for CoreOwned {
    fn drop(&mut self) {
        if !self.finished {
            self.cleanup_without_report();
        }
    }
}
