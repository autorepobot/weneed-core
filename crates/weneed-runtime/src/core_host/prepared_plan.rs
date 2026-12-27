// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
#[cfg(test)]
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
#[cfg(test)]
use std::thread::JoinHandle;

#[cfg(all(unix, feature = "tun-tcp"))]
use weneed_reality_server_flight::CancellationToken;

use crate::core_host_raw_native::PreparedNativeRawCore;
use crate::host_workers::Worker;
use crate::TcpDispatchError;
use crate::{ConfiguredDnsResolver, CoreHostPolicy, PlatformNetwork};

use super::instance_and_owned::spawn_core_supervisor;
use super::plan_raw_and_dispatch::NativeRawCoreDispatcherReportSource;
use super::plan_raw_and_dispatch::{
    ConfiguredCoreNetworkStarter, EmptyCoreDispatcherReportSource,
};
use super::shared::{CoreShared, StartupTimeoutWatchdog, lock_recover};
#[cfg(test)]
use super::supervisor::CoreSupervisorTask;
use super::supervisor::{CoreSupervisorSpawner, SystemCoreSupervisorSpawner, fail_start};
use super::CoreVlessEndpointStartFailure;
use super::{CoreControl, CoreInstance, CoreOwned, CoreStartError, CoreStartFailure, CoreStatus};

#[cfg(all(test, feature = "tun-tcp", any(windows, unix)))]
#[path = "../unit_tests/inline/system_tun_controls.rs"]
mod system_tun_controls;

/// Pure validated Core plan with one remaining start attempt.
pub struct PreparedCorePlan {
    pub(super) quic_diagnostics: Vec<(weneed_config_adapter::NativeLogLevel, String)>,
    pub(super) nowhere_diagnostics: Vec<(weneed_config_adapter::NativeLogLevel, String)>,
    pub(super) network_notifications: Option<Arc<dyn crate::NetworkChangeSource>>,
    pub(super) local_addrs: Box<[SocketAddr]>,
    pub(super) api_addrs: Box<[SocketAddr]>,
    pub(super) bind_inventory: super::ReloadBindInventory,
    pub(super) network_starter: Option<Box<ConfiguredCoreNetworkStarter>>,
    pub(super) rule_sets: Option<crate::rule_set_manager::PreparedRuleSets>,
    pub(super) cert_manager: Option<crate::cert_manager::PreparedCertificateManager>,
    pub(super) dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    pub(super) acme_addrs: Box<[SocketAddr]>,
    pub(super) native_raw: Option<PreparedNativeRawCore>,
    #[cfg(all(windows, feature = "tun-tcp"))]
    pub(super) windows_tun: Option<
        Box<
            crate::windows_wintun_runtime::PreparedWindowsSystemTun<
                crate::tun_runtime_bridge::RuntimeTunHostMeta,
            >,
        >,
    >,
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    pub(super) linux_tun: Option<
        Box<
            crate::linux_tun_runtime::PreparedLinuxSystemTun<
                crate::tun_runtime_bridge::RuntimeTunHostMeta,
            >,
        >,
    >,
    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    pub(super) android_tun: Option<
        Box<
            crate::android_tun_runtime::PreparedAndroidSystemTun<
                crate::tun_runtime_bridge::RuntimeTunHostMeta,
            >,
        >,
    >,
    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    pub(super) darwin_tun: Option<
        Box<
            crate::darwin_tun_runtime::PreparedDarwinSystemTun<
                crate::tun_runtime_bridge::RuntimeTunHostMeta,
            >,
        >,
    >,
    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    pub(super) freebsd_tun: Option<
        Box<
            crate::freebsd_tun_runtime::PreparedFreeBsdSystemTun<
                crate::tun_runtime_bridge::RuntimeTunHostMeta,
            >,
        >,
    >,
    pub(super) state_plan: Option<weneed_config_adapter::NativeStatePlan>,
    pub(super) outbound_groups: Option<Arc<crate::OutboundGroupRegistry>>,
    pub(super) health_check: Option<crate::outbound_group::PreparedHealthCheck>,
    pub(super) ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
    pub(super) ntp_sync: Option<crate::ntp_sync::PreparedNtpSync>,
    pub(super) local_time: Option<crate::local_timezone::PreparedLocalTime>,
    pub(super) route_mode: Option<Arc<crate::RouteModeController>>,
    pub(super) log_runtime: Option<Arc<crate::LogRuntime>>,
    pub(super) api_server: Option<crate::api_runtime::PreparedApiServer>,
    pub(super) system_proxy: Option<weneed_config_adapter::NativeSystemProxyPlan>,
    pub(super) platform: PlatformNetwork,
    pub(super) policy: CoreHostPolicy,
    pub(super) shared: Arc<CoreShared>,
    pub(crate) recovery: Option<crate::core_reload::RecoverySource>,
    pub(super) owner_armed: bool,
}

impl PreparedCorePlan {
    /// Non-fatal QUIC capacity diagnostics available before starting listeners.
    #[must_use]
    pub fn quic_capacity_diagnostics(&self) -> &[(weneed_config_adapter::NativeLogLevel, String)] {
        &self.quic_diagnostics
    }

    /// Non-fatal Nowhere Morph TCP effective handshake-timeout diagnostics available before starting listeners.
    #[must_use]
    pub fn nowhere_handshake_diagnostics(
        &self,
    ) -> &[(weneed_config_adapter::NativeLogLevel, String)] {
        &self.nowhere_diagnostics
    }

    pub(super) fn new_empty(
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        shared: Arc<CoreShared>,
    ) -> Self {
        Self {
            network_notifications: None,
            local_addrs: Box::new([]),
            api_addrs: Box::new([]),
            bind_inventory: super::ReloadBindInventory::default(),
            network_starter: None,
            rule_sets: None,
            cert_manager: None,
            dns_slot: None,
            acme_addrs: Box::new([]),
            native_raw: None,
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
            state_plan: None,
            outbound_groups: None,
            health_check: None,
            ntp_clock: None,
            ntp_sync: None,
            local_time: None,
            route_mode: None,
            quic_diagnostics: Vec::new(),
            nowhere_diagnostics: Vec::new(),
            log_runtime: None,
            api_server: None,
            system_proxy: None,
            platform,
            policy,
            shared,
            recovery: None,
            owner_armed: true,
        }
    }
    /// Supply a host-owned snapshot of the configuration that will actually start.
    /// The factory must be side-effect free and must not reread the main config file.
    /// It is used only to recover from a failed disruptive cutover.
    #[must_use]
    pub fn with_recovery_source(
        mut self,
        prepare: impl Fn() -> Option<Self> + Send + Sync + 'static,
    ) -> Self {
        self.recovery = Some(Arc::new(prepare));
        self
    }

    pub(crate) fn limit_recovery_time(&mut self, limit: std::time::Duration) {
        let budget = self.policy.startup_timeout().map_or(limit, |configured| configured.min(limit));
        self.policy = self.policy.with_startup_timeout(Some(budget));
    }

    pub(super) fn add_dns_listener_addresses(&mut self, owned: &CoreOwned) {
        let Some(dns) = owned.dns_ingress.as_ref() else { return };
        let mut addresses = std::mem::take(&mut self.local_addrs).into_vec();
        for &address in dns.local_addrs() {
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        self.local_addrs = addresses.into_boxed_slice();
    }

    pub(super) fn start_api_server(&mut self, owned: &mut CoreOwned) -> Result<(), CoreStartFailure> {
        let Some(prepared) = self.api_server.take() else {
            return Ok(());
        };
        let api_server = prepared
            .start(self.shared.service_cancellation.clone())
            .map_err(|source| CoreStartFailure::Api { source })?;
        let bound: Box<[SocketAddr]> = api_server.addrs().to_vec().into_boxed_slice();
        self.shared.set_api_addrs(&bound);
        self.api_addrs = bound;
        self.shared
            .install_api_handoff(Some(api_server.handoff_handle()));
        owned.api_server = Some(api_server);
        Ok(())
    }

    pub(super) fn start_system_proxy(&mut self, owned: &mut CoreOwned) -> Result<(), CoreStartFailure> {
        let Some(plan) = self.system_proxy.take() else {
            return Ok(());
        };
        let guard = crate::system_proxy::SystemProxyGuard::apply_default(
            &plan,
            self.shared.log_runtime(),
        )
        .map_err(|error| CoreStartFailure::SystemProxy { kind: error.kind() })?;
        self.shared
            .install_system_proxy_handoff(guard.handoff_handle());
        owned.system_proxy = Some(guard);
        Ok(())
    }

    /// Observe this plan's instance-local authority before or after startup.
    /// The clone does not own the notification source or extend its lifetime.
    #[must_use]
    pub fn network_authority(&self) -> crate::NetworkAuthority {
        self.platform.network_authority().clone()
    }

    pub(super) fn start_network_notifications(
        &mut self,
        owned: &mut CoreOwned,
    ) -> Result<(), CoreStartFailure> {
        if self.shared.cancellation.is_cancelled() {
            return Err(CoreStartFailure::Cancelled);
        }
        if let Some(source) = self.network_notifications.take() {
            let mut observer = None;
            let monitor = crate::NetworkMonitor::start_into_observed(
                source,
                owned.platform.network_authority().clone(),
                &mut observer,
            );
            lock_recover(&self.shared.state)
                .network_monitor
                .clone_from(&observer);
            owned.network_monitor_observer = observer;
            owned.network_monitor =
                Some(monitor.map_err(|source| CoreStartFailure::NetworkNotifications { source })?);
        }
        if let Some(registry) = self.shared.live_reload() {
            owned.workers.adopt(Worker::Resources(
                crate::live_reload::ResourceReloadManager::start(
                    registry,
                    self.shared.cancellation.clone(),
                )
                .map_err(|source| CoreStartFailure::ResourceReload { source })?,
            ));
        }
        Ok(())
    }

    pub(super) fn start_rule_sets(&mut self, owned: &mut CoreOwned) -> Result<(), CoreStartFailure> {
        let shared_state = owned.state_store.clone();
        if let Some(prepared) = self.rule_sets.take() {
            self.shared.install_rule_updates(Some(prepared.updates.clone()));
            let (mgr, _warnings) = crate::rule_set_manager::RuleSetManager::start(
                prepared,
                shared_state,
                self.shared.cancellation.clone(),
            )
            .map_err(|source| CoreStartFailure::RuleSets { source })?;
            if owned.state_store.is_none() {
                let opened = mgr.state_store();
                owned.state_store.clone_from(&opened);
                self.shared.install_state_store(opened);
            }
            owned.workers.adopt(Worker::Rules(mgr));
        }
        Ok(())
    }

    pub(super) fn activate_log_runtime(&mut self, owned: &mut CoreOwned) -> Result<(), CoreStartFailure> {
        if self.shared.cancellation.is_cancelled() {
            return Err(CoreStartFailure::Cancelled);
        }
        if let Some(log) = self.log_runtime.take() {
            log.activate()
                .map_err(|err| CoreStartFailure::Log { kind: err.kind() })?;
            owned.log_runtime = Some(Arc::clone(&log));
            self.shared.install_log_runtime(Some(log));
        }
        Ok(())
    }

    fn start_network_services(&mut self, owned: &mut CoreOwned) -> Result<(), CoreStartFailure> {
        let network = self.network_starter.take().map(|starter| {
            crate::config_driven_dns::ConfiguredNetworkStartup::prepare(
                &starter.plan, starter.escape_platform.clone(),
            )
            .map(|startup| (starter, startup))
            .map_err(|source| CoreStartFailure::ConfiguredNetwork { source })
        }).transpose()?;
        owned.state_store = super::restore_selections(
            network.as_ref().map(|(_, startup)| startup),
            self.state_plan.as_ref(),
            self.outbound_groups.as_deref(),
            self.route_mode.as_deref(),
        ).map_err(|source| CoreStartFailure::StateStore { source })?;
        self.shared.install_state_store(owned.state_store.clone());
        if let Some((starter, startup)) = network {
            starter.start(startup, &self.shared, owned)?;
        }
        if let Some(cert_manager) = self.cert_manager.take() {
            let started = cert_manager
                .start(owned.log_runtime.clone(), self.shared.cancellation.clone())
                .map_err(|_| CoreStartFailure::CertificateProvider)?;
            self.acme_addrs = started.bound_challenge_addrs().to_vec().into_boxed_slice();
            self.shared.listeners.register(started.accept_stop_signal());
            owned.workers.adopt(Worker::Certificates(started));
        }
        Ok(())
    }

    fn start_health_checks(&mut self, owned: &mut CoreOwned) -> Result<(), CoreStartFailure> {
        if let Some(hc) = self.health_check.take()
            && hc.registry.needs_health_check()
        {
            owned.workers.adopt(Worker::Probes(
                crate::outbound_group::HealthCheckManager::start(
                    hc,
                    self.shared.cancellation.clone(),
                )
                .map_err(|err| CoreStartFailure::HealthCheck { kind: err.kind() })?,
            ));
        }
        Ok(())
    }

    pub(crate) fn inherit_ntp_from(&self, prev: Option<&crate::ntp_sync::NtpClock>) {
        if let (Some(curr), Some(prev)) = (self.ntp_clock.as_ref(), prev) {
            curr.copy_state_from(prev);
        }
    }

    pub(super) fn start_ntp_sync(&mut self, owned: &mut CoreOwned) -> Result<(), CoreStartFailure> {
        if let Some(clock) = self.ntp_clock.take() {
            self.shared.install_ntp_clock(Some(clock));
        }
        if let Some(prepared) = self.ntp_sync.take() {
            owned.workers.adopt(Worker::Clock(
                crate::ntp_sync::NtpSyncManager::start(
                    prepared,
                    self.shared.cancellation.clone(),
                )
                .map_err(|err| CoreStartFailure::NtpSync { kind: err.kind() })?,
            ));
        }
        Ok(())
    }


    #[cfg(test)]
    pub(crate) fn with_native_raw_test_fault(
        mut self,
        fault: crate::core_host_raw_native::RawCoreTestFault,
    ) -> Self {
        self.native_raw
            .as_mut()
            .expect("raw native test plan")
            .set_test_fault(fault);
        self
    }

    #[cfg(test)]
    pub(crate) fn start_with_test_supervisor_failure(self) -> Result<CoreInstance, CoreStartError> {
        struct Reject;
        impl CoreSupervisorSpawner for Reject {
            fn spawn(&self, task: CoreSupervisorTask) -> Result<JoinHandle<()>, io::ErrorKind> {
                drop(task);
                Err(io::ErrorKind::Other)
            }
        }
        self.start_with(&Reject)
    }

    /// Return the exact listener addresses validated without binding.
    #[must_use]
    pub fn listener_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Return the prepared TCP management API listener addresses validated without binding.
    #[must_use]
    pub fn api_listener_addrs(&self) -> &[SocketAddr] {
        &self.api_addrs
    }

    #[must_use]
    pub fn acme_challenge_addrs(&self) -> &[SocketAddr] {
        &self.acme_addrs
    }

    pub(crate) fn bind_inventory(&self) -> &super::ReloadBindInventory {
        &self.bind_inventory
    }

    /// Create another handle to the dependency-free lifecycle/report cell.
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

    /// Bind all sockets, start all listeners, and publish one complete instance.
    ///
    /// # Errors
    ///
    /// Returns one typed primary failure after synchronously rolling back every
    /// acquired owner. The same report is published to every existing control.
    pub fn start(self) -> Result<CoreInstance, CoreStartError> {
        self.start_with(&SystemCoreSupervisorSpawner)
    }

    pub(super) fn start_with<SP>(self, spawner: &SP) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        self.start_staged(spawner).map(super::StagedCore::commit_logging)
    }

    pub(crate) fn start_for_reload(self) -> Result<super::StagedCore, CoreStartError> {
        self.start_staged(&SystemCoreSupervisorSpawner)
    }

    fn start_staged<SP>(mut self, spawner: &SP) -> Result<super::StagedCore, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        crate::protocols_runtime_bridge::ensure_protocols_runtime_hooks_installed();
        self.owner_armed = false;
        self.shared.transition_starting();
        let _live_scope = self
            .shared
            .live_reload()
            .map(|registry| crate::live_reload::enter_prepare_scope(&registry));
        let mut watchdog =
            StartupTimeoutWatchdog::start(self.policy.startup_timeout(), &self.shared);
        let quic_diagnostics = std::mem::take(&mut self.quic_diagnostics);
        let nowhere_diagnostics = std::mem::take(&mut self.nowhere_diagnostics);
        let instance = self.start_with_inner(spawner, &mut watchdog)?;
        Ok(super::StagedCore { instance, quic_diagnostics, nowhere_diagnostics })
    }

    pub(super) fn publish_started_instance<SP>(
        &self,
        mut owned: CoreOwned,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        watchdog.disarm();
        if let Some(timeout) = watchdog.expired_timeout(&self.shared) {
            return Err(fail_start(
                &self.shared,
                &mut owned,
                CoreStartFailure::StartupTimeout { timeout },
            ));
        }
        let supervisor_start = match spawn_core_supervisor(&self.shared, owned, spawner) {
            Ok(started) => started,
            Err(error) => {
                let mut owned = *error.owned;
                return Err(fail_start(&self.shared, &mut owned, error.failure));
            }
        };
        self.shared.install_supervisor(supervisor_start.handle);
        self.shared.publish_running();
        supervisor_start.gate.release();
        Ok(CoreInstance {
            shared: Arc::clone(&self.shared),
            local_addrs: self.local_addrs.clone(),
            api_addrs: self.api_addrs.clone(),
            acme_addrs: self.acme_addrs.clone(),
            bind_inventory: self.bind_inventory.clone(),
            recovery: self.recovery.clone(),
            owner_armed: true,
        })
    }

    fn finalize_native_bind_inventory(&mut self, owned: &CoreOwned) {
        self.bind_inventory.tcp_stoppable.clear();
        self.bind_inventory.tcp_stoppable_port_ranges.clear();
        self.bind_inventory.udp_shared_fd.clear();
        self.bind_inventory.udp_shared_port_ranges.clear();
        self.bind_inventory.extend_tcp_stoppable(&self.acme_addrs);
        if let Some(service) = owned.native_raw_socks.as_ref() {
            self.bind_inventory.extend_tcp_stoppable(service.tcp_addrs());
            self.bind_inventory.extend_udp_shared_fd(service.udp_addrs());
        }
        if let Some(dns) = owned.dns_ingress.as_ref() {
            self.bind_inventory.extend_tcp_stoppable(dns.tcp_addrs());
            self.bind_inventory.extend_udp_shared_fd(dns.udp_addrs());
            self.bind_inventory
                .extend_unix_stoppable(dns.unix_endpoints());
        }
        self.bind_inventory.replace_api_tcp(&self.api_addrs);
    }

    #[cfg(all(any(windows, unix), feature = "tun-tcp"))]
    fn finalize_tun_bind_inventory(&mut self) {
        self.bind_inventory.has_tun = true;
        self.bind_inventory.replace_api_tcp(&self.api_addrs);
        for &addr in &self.local_addrs {
            if !self.bind_inventory.tcp_stoppable.contains(&addr)
                && !self.bind_inventory.udp_shared_fd.contains(&addr)
            {
                self.bind_inventory.udp_shared_fd.push(addr);
            }
        }
    }

    pub(super) fn start_with_inner<SP>(
        mut self,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        #[cfg(all(windows, feature = "tun-tcp"))]
        if let Some(windows_tun) = self.windows_tun.take() {
            return self.start_windows_tun_with(*windows_tun, spawner, watchdog);
        }
        #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
        if let Some(linux_tun) = self.linux_tun.take() {
            return self.start_linux_tun_with(*linux_tun, spawner, watchdog);
        }
        #[cfg(all(target_os = "android", feature = "tun-tcp"))]
        if let Some(android_tun) = self.android_tun.take() {
            return self.start_android_tun_with(*android_tun, spawner, watchdog);
        }
        #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
        if let Some(darwin_tun) = self.darwin_tun.take() {
            return self.start_darwin_tun_with(*darwin_tun, spawner, watchdog);
        }
        #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
        if let Some(freebsd_tun) = self.freebsd_tun.take() {
            return self.start_freebsd_tun_with(*freebsd_tun, spawner, watchdog);
        }
        self.start_native_with(spawner, watchdog)
    }

    fn start_native_with<SP>(
        &mut self,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        let mut owned = CoreOwned::new(
            Arc::new(EmptyCoreDispatcherReportSource),
            self.platform.clone(),
            self.policy.shutdown_timeout(),
            self.policy.listener().accept_poll_interval(),
        )
        .with_shutdown_drain(self.policy.shutdown_drain());
        if let Some(native) = &mut self.native_raw {
            match native.prepare_endpoint_io() {
                Ok(startup) => owned.startup_io = startup,
                Err(error) => {
                    let failure = CoreStartFailure::NativeRawSocks { kind: error.kind() };
                    return Err(fail_start(&self.shared, &mut owned, failure));
                }
            }
        }
        if let Err(failure) = self.start_network_notifications(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.activate_log_runtime(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Some(local) = self.local_time.take() {
            match local.start(
                self.shared.cancellation.clone(),
                self.ntp_clock.clone(),
                owned.log_runtime.clone(),
            ) {
                Ok(worker) => owned.workers.adopt(Worker::TimeZone(worker)),
                Err(err) => {
                    let failure = CoreStartFailure::LocalTimeZone { kind: err.kind() };
                    return Err(fail_start(&self.shared, &mut owned, failure));
                }
            }
        }
        if self.shared.cancellation.is_cancelled() {
            return Err(fail_start(
                &self.shared,
                &mut owned,
                CoreStartFailure::Cancelled,
            ));
        }
        if let Err(failure) = self.start_network_services(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_rule_sets(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_health_checks(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_ntp_sync(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Some(native) = self.native_raw.take() {
            #[cfg(target_os = "linux")]
            let netns_handoff = native.netns_handoff_handle();
            let vless = native.vless_reports();
            let service = match native.start_with_io(
                self.shared.service_cancellation.clone(),
                owned.startup_io.take(),
                weneed_protocols::reverse::current_reverse_handoff(),
            ) {
                Ok(service) => {
                    #[cfg(target_os = "linux")]
                    self.shared.install_linux_netns_handoff(Some(netns_handoff));
                    service
                }
                Err(error) => {
                    self.shared
                        .observe_native_rollback_start(error.shutdown_started_at);
                    owned.native_raw_report = Some(*error.report);
                    let failure = match error.physical_resolution {
                        Some((_, TcpDispatchError::Cancelled)) => CoreStartFailure::Cancelled,
                        Some((outbound_index, cause)) => CoreStartFailure::VlessEndpoint {
                            outbound_index,
                            failure: CoreVlessEndpointStartFailure::Resolution(cause),
                        },
                        None if self.shared.cancellation.is_cancelled() => CoreStartFailure::Cancelled,
                        None => CoreStartFailure::NativeRawSocks { kind: error.kind },
                    };
                    return Err(fail_start(&self.shared, &mut owned, failure));
                }
            };
            owned.report_source =
                Arc::new(NativeRawCoreDispatcherReportSource(service.report_source()));
            self.shared.install_native_raw_observer(service.observer(), vless);
            self.shared.listeners.register(service.accept_stop_signal());
            self.local_addrs = service.local_addrs().to_vec().into_boxed_slice();
            owned.native_raw_socks = Some(service);
        }
        self.add_dns_listener_addresses(&owned);
        if let Err(failure) = self.start_api_server(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_system_proxy(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        self.finalize_native_bind_inventory(&owned);
        self.publish_started_instance(owned, spawner, watchdog)
    }

    #[cfg(all(feature = "tun-tcp", any(windows, unix)))]
    fn adopt_tun_services(
        &self,
        owned: &mut CoreOwned,
        meta: crate::tun_runtime_bridge::RuntimeTunHostMeta,
        log: Arc<crate::LogRuntime>,
    ) {
        owned.log_runtime = Some(Arc::clone(&log));
        self.shared.install_log_runtime(Some(log));
        self.shared.install_fake_ip_registry(meta.fake_ip);
        self.shared.install_reverse_handoff(meta.reverse_handoff);
        #[cfg(target_os = "linux")]
        self.shared.install_linux_netns_handoff(meta.netns_handoff);
        self.shared.install_api_bridge(Some(meta.api_bridge));
        self.shared.install_api_handoff(meta.api_handoff.get().cloned());
        self.shared.install_rule_updates(meta.updates);
        owned.state_store = meta.route_mode.attached_store();
        self.shared.install_state_store(owned.state_store.clone());
        self.shared.install_outbound_groups(meta.groups);
        self.shared.install_ntp_clock(Some(meta.live_reload.ntp_clock()));
        self.shared.set_live_reload(meta.live_reload);
        self.shared.install_route_mode(Some(meta.route_mode));
    }

    #[cfg(all(windows, feature = "tun-tcp"))]
    pub(super) fn start_windows_tun_with<SP>(
        &mut self,
        windows_tun: crate::windows_wintun_runtime::PreparedWindowsSystemTun<
            crate::tun_runtime_bridge::RuntimeTunHostMeta,
        >,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        let mut owned = CoreOwned::new(
            Arc::new(EmptyCoreDispatcherReportSource),
            self.platform.clone(),
            self.policy.shutdown_timeout(),
            self.policy.listener().accept_poll_interval(),
        )
        .with_shutdown_drain(self.policy.shutdown_drain());
        if self.shared.cancellation.is_cancelled() {
            return Err(fail_start(
                &self.shared,
                &mut owned,
                CoreStartFailure::Cancelled,
            ));
        }
        if let Some(source) = self.network_notifications.take() {
            let mut observer = None;
            let monitor = crate::NetworkMonitor::start_into_observed(
                source,
                owned.platform.network_authority().clone(),
                &mut observer,
            );
            lock_recover(&self.shared.state)
                .network_monitor
                .clone_from(&observer);
            owned.network_monitor_observer = observer;
            match monitor {
                Ok(monitor) => owned.network_monitor = Some(monitor),
                Err(source) => {
                    return Err(fail_start(
                        &self.shared,
                        &mut owned,
                        CoreStartFailure::NetworkNotifications { source },
                    ));
                }
            }
        }
        let started = match windows_tun.start(&self.shared.cancellation) {
            Ok(started) => started,
            Err(err) => {
                let failure = match err {
                    weneed_tun_platform::tun_hooks::SystemTunStartError::Cancelled => {
                        CoreStartFailure::Cancelled
                    }
                    weneed_tun_platform::tun_hooks::SystemTunStartError::Io { kind } => {
                        CoreStartFailure::WindowsTun { kind }
                    }
                };
                return Err(fail_start(&self.shared, &mut owned, failure));
            }
        };
        self.local_addrs = started.bound_listener_addrs;
        self.api_addrs = started.bound_api_addrs;
        self.finalize_tun_bind_inventory();
        self.shared.set_api_addrs(&self.api_addrs);
        self.adopt_tun_services(&mut owned, started.host_meta, started.log_runtime);
        owned.windows_tun = Some(Box::new(started.owner));
        if let Err(failure) = self.start_system_proxy(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        self.publish_started_instance(owned, spawner, watchdog)
    }

    #[cfg(all(unix, feature = "tun-tcp"))]
    pub(super) fn start_unix_tun_core_with<SP, O>(
        &mut self,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
        start_fn: impl FnOnce(
            &CancellationToken,
        ) -> Result<
            (
                O,
                Box<[SocketAddr]>,
                Box<[SocketAddr]>,
                crate::tun_runtime_bridge::RuntimeTunHostMeta,
                Arc<crate::LogRuntime>,
            ),
            CoreStartFailure,
        >,
        install_owner: impl FnOnce(&mut CoreOwned, O),
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        let mut owned = CoreOwned::new(
            Arc::new(EmptyCoreDispatcherReportSource),
            self.platform.clone(),
            self.policy.shutdown_timeout(),
            self.policy.listener().accept_poll_interval(),
        )
        .with_shutdown_drain(self.policy.shutdown_drain());
        if self.shared.cancellation.is_cancelled() {
            return Err(fail_start(
                &self.shared,
                &mut owned,
                CoreStartFailure::Cancelled,
            ));
        }
        if let Some(source) = self.network_notifications.take() {
            let mut observer = None;
            let monitor = crate::NetworkMonitor::start_into_observed(
                source,
                owned.platform.network_authority().clone(),
                &mut observer,
            );
            lock_recover(&self.shared.state)
                .network_monitor
                .clone_from(&observer);
            owned.network_monitor_observer = observer;
            match monitor {
                Ok(monitor) => owned.network_monitor = Some(monitor),
                Err(source) => {
                    return Err(fail_start(
                        &self.shared,
                        &mut owned,
                        CoreStartFailure::NetworkNotifications { source },
                    ));
                }
            }
        }
        let (tun_owner, bound_listener_addrs, bound_api_addrs, meta, log_runtime) =
            match start_fn(&self.shared.cancellation) {
                Ok(started) => started,
                Err(failure) => return Err(fail_start(&self.shared, &mut owned, failure)),
            };
        self.local_addrs = bound_listener_addrs;
        self.api_addrs = bound_api_addrs;
        self.finalize_tun_bind_inventory();
        self.shared.set_api_addrs(&self.api_addrs);
        self.adopt_tun_services(&mut owned, meta, log_runtime);
        install_owner(&mut owned, tun_owner);
        if let Err(failure) = self.start_system_proxy(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        self.publish_started_instance(owned, spawner, watchdog)
    }

    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    pub(super) fn start_linux_tun_with<SP>(
        &mut self,
        linux_tun: crate::linux_tun_runtime::PreparedLinuxSystemTun<
            crate::tun_runtime_bridge::RuntimeTunHostMeta,
        >,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        self.start_unix_tun_core_with(
            spawner,
            watchdog,
            move |cancel| {
                let s = linux_tun.start(cancel).map_err(|err| match err {
                    weneed_tun_platform::tun_hooks::SystemTunStartError::Cancelled => {
                        CoreStartFailure::Cancelled
                    }
                    weneed_tun_platform::tun_hooks::SystemTunStartError::Io { kind } => {
                        CoreStartFailure::LinuxTun { kind }
                    }
                })?;
                Ok((
                    s.owner,
                    s.bound_listener_addrs,
                    s.bound_api_addrs,
                    s.host_meta,
                    s.log_runtime,
                ))
            },
            |owned, owner| owned.linux_tun = Some(Box::new(owner)),
        )
    }

    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    pub(super) fn start_android_tun_with<SP>(
        &mut self,
        android_tun: crate::android_tun_runtime::PreparedAndroidSystemTun<
            crate::tun_runtime_bridge::RuntimeTunHostMeta,
        >,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        self.start_unix_tun_core_with(
            spawner,
            watchdog,
            move |cancel| {
                let s = android_tun.start(cancel).map_err(|err| match err {
                    weneed_tun_platform::tun_hooks::SystemTunStartError::Cancelled => {
                        CoreStartFailure::Cancelled
                    }
                    weneed_tun_platform::tun_hooks::SystemTunStartError::Io { kind } => {
                        CoreStartFailure::AndroidTun { kind }
                    }
                })?;
                Ok((
                    s.owner,
                    s.bound_listener_addrs,
                    s.bound_api_addrs,
                    s.host_meta,
                    s.log_runtime,
                ))
            },
            |owned, owner| owned.android_tun = Some(Box::new(owner)),
        )
    }

    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    pub(super) fn start_darwin_tun_with<SP>(
        &mut self,
        darwin_tun: crate::darwin_tun_runtime::PreparedDarwinSystemTun<
            crate::tun_runtime_bridge::RuntimeTunHostMeta,
        >,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        self.start_unix_tun_core_with(
            spawner,
            watchdog,
            move |cancel| {
                let s = darwin_tun.start(cancel).map_err(|err| match err {
                    weneed_tun_platform::tun_hooks::SystemTunStartError::Cancelled => {
                        CoreStartFailure::Cancelled
                    }
                    weneed_tun_platform::tun_hooks::SystemTunStartError::Io { kind } => {
                        CoreStartFailure::DarwinTun { kind }
                    }
                })?;
                Ok((
                    s.owner,
                    s.bound_listener_addrs,
                    s.bound_api_addrs,
                    s.host_meta,
                    s.log_runtime,
                ))
            },
            |owned, owner| owned.darwin_tun = Some(Box::new(owner)),
        )
    }

    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    pub(super) fn start_freebsd_tun_with<SP>(
        &mut self,
        freebsd_tun: crate::freebsd_tun_runtime::PreparedFreeBsdSystemTun<
            crate::tun_runtime_bridge::RuntimeTunHostMeta,
        >,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        self.start_unix_tun_core_with(
            spawner,
            watchdog,
            move |cancel| {
                let s = freebsd_tun.start(cancel).map_err(|err| match err {
                    weneed_tun_platform::tun_hooks::SystemTunStartError::Cancelled => {
                        CoreStartFailure::Cancelled
                    }
                    weneed_tun_platform::tun_hooks::SystemTunStartError::Io { kind } => {
                        CoreStartFailure::FreeBsdTun { kind }
                    }
                })?;
                Ok((
                    s.owner,
                    s.bound_listener_addrs,
                    s.bound_api_addrs,
                    s.host_meta,
                    s.log_runtime,
                ))
            },
            |owned, owner| owned.freebsd_tun = Some(Box::new(owner)),
        )
    }
}

impl fmt::Debug for PreparedCorePlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedCorePlan")
            .field("status", &self.status())
            .field("listener_addrs", &self.local_addrs)
            .field("api_listener_addrs", &self.api_addrs)
            .field("has_dns_slot", &self.dns_slot.is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for PreparedCorePlan {
    fn drop(&mut self) {
        if self.owner_armed {
            self.shared.prepared_owner_dropped();
        }
    }
}
