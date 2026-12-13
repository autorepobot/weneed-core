// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
use std::thread::JoinHandle;

#[cfg(all(unix, feature = "tun-tcp"))]
use weneed_reality_server_flight::CancellationToken;

#[cfg(feature = "experimental-vless-raw-async")]
use crate::core_host_raw_native::PreparedNativeRawCore;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::core_host_raw_server::PreparedVlessServerCore;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::TcpDispatchError;
use crate::{ConfiguredDnsResolver, CoreHostPolicy, PlatformNetwork, SocksSessionDispatcher};

use super::instance_and_owned::{bind_and_start_listeners, spawn_core_supervisor};
#[cfg(feature = "experimental-vless-raw-async")]
use super::plan_raw_and_dispatch::NativeRawCoreDispatcherReportSource;
use super::plan_raw_and_dispatch::{
    CoreNetworkStarter, DispatcherReportSource, EmptyCoreDispatcherReportSource,
    NoopCoreNetworkStarter, PreparedCoreListener,
};
use super::shared::{CoreShared, StartupTimeoutWatchdog, lock_recover};
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
use super::supervisor::CoreSupervisorTask;
use super::supervisor::{CoreSupervisorSpawner, SystemCoreSupervisorSpawner, fail_start};
#[cfg(feature = "experimental-vless-raw-async")]
use super::CoreVlessEndpointStartFailure;
use super::{CoreControl, CoreInstance, CoreOwned, CoreStartError, CoreStartFailure, CoreStatus};

pub(super) struct PreparedSyncListeners {
    pub(super) listeners: Vec<PreparedCoreListener>,
    pub(super) dispatcher: Arc<dyn SocksSessionDispatcher>,
}

/// Pure validated Core plan with one remaining start attempt.
pub struct PreparedCorePlan {
    pub(super) quic_diagnostics: Vec<(weneed_config_adapter::NativeLogLevel, String)>,
    pub(super) network_notifications: Option<Arc<dyn crate::NetworkChangeSource>>,
    pub(super) listeners: Option<PreparedSyncListeners>,
    pub(super) local_addrs: Box<[SocketAddr]>,
    pub(super) api_addrs: Box<[SocketAddr]>,
    pub(super) report_source: Option<Arc<dyn DispatcherReportSource>>,
    pub(super) network_starter: Option<Box<dyn CoreNetworkStarter>>,
    pub(super) rule_sets: Option<crate::rule_set_manager::PreparedRuleSets>,
    pub(super) cert_manager: Option<crate::cert_manager::PreparedCertificateManager>,
    pub(super) dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    pub(super) acme_addrs: Box<[SocketAddr]>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) native_raw: Option<PreparedNativeRawCore>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) native_vless_server: Option<PreparedVlessServerCore>,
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
    pub(super) route_mode: Option<Arc<crate::RouteModeController>>,
    pub(super) log_runtime: Option<Arc<crate::LogRuntime>>,
    pub(super) api_server: Option<crate::api_runtime::PreparedApiServer>,
    pub(super) system_proxy: Option<weneed_config_adapter::NativeSystemProxyPlan>,
    pub(super) platform: PlatformNetwork,
    pub(super) policy: CoreHostPolicy,
    pub(super) shared: Arc<CoreShared>,
    pub(super) owner_armed: bool,
}

impl PreparedCorePlan {
    /// Non-fatal QUIC capacity diagnostics available before starting listeners.
    #[must_use]
    pub fn quic_capacity_diagnostics(&self) -> &[(weneed_config_adapter::NativeLogLevel, String)] {
        &self.quic_diagnostics
    }

    pub(super) fn new_empty(
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        shared: Arc<CoreShared>,
    ) -> Self {
        Self {
            network_notifications: None,
            listeners: None,
            local_addrs: Box::new([]),
            api_addrs: Box::new([]),
            report_source: None,
            network_starter: None,
            rule_sets: None,
            cert_manager: None,
            dns_slot: None,
            acme_addrs: Box::new([]),
            #[cfg(feature = "experimental-vless-raw-async")]
            native_raw: None,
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
            state_plan: None,
            outbound_groups: None,
            health_check: None,
            ntp_clock: None,
            ntp_sync: None,
            route_mode: None,
            quic_diagnostics: Vec::new(),
            log_runtime: None,
            api_server: None,
            system_proxy: None,
            platform,
            policy,
            shared,
            owner_armed: true,
        }
    }
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn reverse_pool_digests(&self) -> &[[u8; 32]] {
        self.native_raw
            .as_ref()
            .map_or(&[], PreparedNativeRawCore::reverse_pool_digests)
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
            owned.resource_reload = Some(
                crate::live_reload::ResourceReloadManager::start(
                    registry,
                    self.shared.cancellation.clone(),
                )
                .map_err(|source| CoreStartFailure::ResourceReload { source })?,
            );
        }
        Ok(())
    }

    pub(super) fn start_rule_sets(&mut self, owned: &mut CoreOwned) -> Result<(), CoreStartFailure> {
        let shared_state = owned.state_store.clone();
        if let Some(prepared) = self.rule_sets.take() {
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
            owned.rule_sets = Some(mgr);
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
        if let Some(cert_manager) = self.cert_manager.take() {
            let started = cert_manager
                .start(owned.log_runtime.clone(), self.shared.cancellation.clone())
                .map_err(|_| CoreStartFailure::CertificateProvider)?;
            self.acme_addrs = started.bound_challenge_addrs().to_vec().into_boxed_slice();
            self.shared
                .register_accept_stop_hook(started.stop_accepting_handle());
            owned.cert_manager = Some(started);
        }
        Ok(())
    }

    pub(super) fn start_outbound_groups(&mut self, owned: &mut CoreOwned) -> Result<(), CoreStartFailure> {
        if owned.state_store.is_none()
            && let Some(state_plan) = self.state_plan.as_ref()
        {
            let store = crate::config_driven_dns::state_store::open_or_reuse(state_plan)
                .map_err(|source| CoreStartFailure::StateStore { source })?;
            owned.state_store = Some(Arc::clone(&store));
            self.shared.install_state_store(Some(store));
        }
        if let (Some(groups), Some(store)) =
            (self.outbound_groups.as_ref(), owned.state_store.as_ref())
        {
            groups.attach_state_store(Arc::clone(store));
        }
        if let (Some(route_mode), Some(store)) =
            (self.route_mode.as_ref(), owned.state_store.as_ref())
        {
            route_mode.attach_state_store(Arc::clone(store));
        }
        if let Some(route_mode) = self.route_mode.take() {
            self.shared.install_route_mode(Some(route_mode));
        }
        if let Some(groups) = self.outbound_groups.take() {
            self.shared.install_outbound_groups(Some(groups));
        }
        if let Some(hc) = self.health_check.take()
            && hc.registry.needs_health_check()
        {
            owned.health_check = Some(
                crate::outbound_group::HealthCheckManager::start(
                    hc,
                    self.shared.cancellation.clone(),
                )
                .map_err(|err| CoreStartFailure::HealthCheck { kind: err.kind() })?,
            );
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
            owned.ntp_sync = Some(
                crate::ntp_sync::NtpSyncManager::start(
                    prepared,
                    self.shared.cancellation.clone(),
                )
                .map_err(|err| CoreStartFailure::NtpSync { kind: err.kind() })?,
            );
        }
        Ok(())
    }


    #[cfg(all(test, feature = "experimental-vless-raw-async"))]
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

    #[cfg(all(test, feature = "experimental-vless-raw-async"))]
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

    pub(super) fn start_with<SP>(mut self, spawner: &SP) -> Result<CoreInstance, CoreStartError>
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
        self.start_with_inner(spawner, &mut watchdog)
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
        let logger = owned.log_runtime.clone();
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
        if let Some(log) = logger {
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            self.shared.resource_budgets.quic_memory.set_logger(&log);
            for (level, message) in &self.quic_diagnostics {
                log.emit_runtime(*level, "quic.memory", message);
            }
        }
        Ok(CoreInstance {
            shared: Arc::clone(&self.shared),
            local_addrs: self.local_addrs.clone(),
            api_addrs: self.api_addrs.clone(),
            acme_addrs: self.acme_addrs.clone(),
            owner_armed: true,
        })
    }

    pub(super) fn start_with_inner<SP>(
        mut self,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        self.shared.set_shutdown_drain(self.policy.shutdown_drain());
        #[cfg(feature = "experimental-vless-raw-async")]
        if let Some(native) = self.native_raw.take() {
            return self.start_native_raw_with(native, spawner, watchdog);
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        if let Some(server) = self.native_vless_server.take() {
            return self.start_native_vless_server_with(server, spawner, watchdog);
        }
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
        self.start_sync_with(spawner, watchdog)
    }

    pub(super) fn start_sync_with<SP>(
        &mut self,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        let sync_listeners = self.listeners.take();
        let report_source = self
            .report_source
            .take()
            .unwrap_or_else(|| Arc::new(EmptyCoreDispatcherReportSource));
        let network_starter = self
            .network_starter
            .take()
            .unwrap_or_else(|| Box::new(NoopCoreNetworkStarter));
        let mut owned = CoreOwned::new(
            self.shared.socks_execution_mode,
            report_source,
            self.platform.clone(),
            self.policy.shutdown_timeout(),
            self.policy.listener().accept_poll_interval(),
        )
        .with_shutdown_drain(self.policy.shutdown_drain());
        if let Err(failure) = self.start_network_notifications(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.activate_log_runtime(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = network_starter.start(&self.shared, &mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_rule_sets(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_outbound_groups(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_ntp_sync(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Some(sync_listeners) = sync_listeners
            && !sync_listeners.listeners.is_empty()
            && let Err(failure) = bind_and_start_listeners(
                &self.shared,
                sync_listeners.listeners,
                &sync_listeners.dispatcher,
                self.policy.listener(),
                &mut owned,
            )
        {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        self.add_dns_listener_addresses(&owned);
        if let Err(failure) = self.start_api_server(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_system_proxy(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        self.publish_started_instance(owned, spawner, watchdog)
    }



    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn start_native_raw_with<SP>(
        &mut self,
        native: PreparedNativeRawCore,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        let mut owned = CoreOwned::new(
            self.shared.socks_execution_mode,
            Arc::new(EmptyCoreDispatcherReportSource),
            self.platform.clone(),
            self.policy.shutdown_timeout(),
            self.policy.listener().accept_poll_interval(),
        )
        .with_shutdown_drain(self.policy.shutdown_drain());
        if let Err(failure) = self.start_network_notifications(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.activate_log_runtime(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if self.shared.cancellation.is_cancelled() {
            return Err(fail_start(
                &self.shared,
                &mut owned,
                CoreStartFailure::Cancelled,
            ));
        }
        if let Some(starter) = self.network_starter.take()
            && let Err(failure) = starter.start(&self.shared, &mut owned)
        {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_rule_sets(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_outbound_groups(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_ntp_sync(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        #[cfg(target_os = "linux")]
        let netns_handoff = native.netns_handoff_handle();
        let service = match native.start(self.shared.service_cancellation.clone()) {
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
                    None => CoreStartFailure::NativeRawSocks { kind: error.kind },
                };
                return Err(fail_start(&self.shared, &mut owned, failure));
            }
        };
        owned.report_source =
            Arc::new(NativeRawCoreDispatcherReportSource(service.report_source()));
        self.shared.install_native_raw_observer(service.observer());
        self.shared
            .register_accept_stop_hook(service.stop_accepting_handle());
        self.local_addrs = service.local_addrs().to_vec().into_boxed_slice();
        owned.native_raw_socks = Some(service);
        self.add_dns_listener_addresses(&owned);
        if let Err(failure) = self.start_api_server(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_system_proxy(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        self.publish_started_instance(owned, spawner, watchdog)
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn start_native_vless_server_with<SP>(
        &mut self,
        server: PreparedVlessServerCore,
        spawner: &SP,
        watchdog: &mut StartupTimeoutWatchdog,
    ) -> Result<CoreInstance, CoreStartError>
    where
        SP: CoreSupervisorSpawner,
    {
        let mut owned = CoreOwned::new(
            self.shared.socks_execution_mode,
            Arc::new(EmptyCoreDispatcherReportSource),
            self.platform.clone(),
            self.policy.shutdown_timeout(),
            self.policy.listener().accept_poll_interval(),
        )
        .with_shutdown_drain(self.policy.shutdown_drain());
        if let Err(failure) = self.start_network_notifications(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.activate_log_runtime(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if self.shared.cancellation.is_cancelled() {
            return Err(fail_start(
                &self.shared,
                &mut owned,
                CoreStartFailure::Cancelled,
            ));
        }
        if let Some(starter) = self.network_starter.take()
            && let Err(failure) = starter.start(&self.shared, &mut owned)
        {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_rule_sets(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_outbound_groups(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_ntp_sync(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        let service = match server.start(self.shared.service_cancellation.clone()) {
            Ok(service) => service,
            Err(error) => {
                return Err(fail_start(
                    &self.shared,
                    &mut owned,
                    CoreStartFailure::NativeVlessServer { kind: error.kind() },
                ));
            }
        };
        self.shared
            .install_server_cancellation(&service.cancellation());
        #[cfg(feature = "experimental-vless-raw-async")]
        self.shared.install_native_vless_server_observer(
            service.observers(),
            service.inbound_cancellations(),
        );
        self.shared
            .register_accept_stop_hook(service.stop_accepting_handle());
        self.local_addrs = service.local_addrs();
        owned.native_vless_server = Some(service);
        self.add_dns_listener_addresses(&owned);
        if let Err(failure) = self.start_api_server(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        if let Err(failure) = self.start_system_proxy(&mut owned) {
            return Err(fail_start(&self.shared, &mut owned, failure));
        }
        self.publish_started_instance(owned, spawner, watchdog)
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
            self.shared.socks_execution_mode,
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
        self.shared.set_api_addrs(&self.api_addrs);
        self.shared
            .install_api_bridge(Some(started.host_meta.api_bridge));
        self.shared
            .install_route_mode(Some(started.host_meta.route_mode));
        owned.log_runtime = Some(started.log_runtime);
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
                Arc<crate::api_runtime::ApiControlBridge>,
                Arc<crate::RouteModeController>,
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
            self.shared.socks_execution_mode,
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
        let (tun_owner, bound_listener_addrs, bound_api_addrs, api_bridge, route_mode, log_runtime) =
            match start_fn(&self.shared.cancellation) {
                Ok(started) => started,
                Err(failure) => return Err(fail_start(&self.shared, &mut owned, failure)),
            };
        self.local_addrs = bound_listener_addrs;
        self.api_addrs = bound_api_addrs;
        self.shared.set_api_addrs(&self.api_addrs);
        self.shared.install_api_bridge(Some(api_bridge));
        self.shared.install_route_mode(Some(route_mode));
        owned.log_runtime = Some(log_runtime);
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
                    s.host_meta.api_bridge,
                    s.host_meta.route_mode,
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
                    s.host_meta.api_bridge,
                    s.host_meta.route_mode,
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
                    s.host_meta.api_bridge,
                    s.host_meta.route_mode,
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
                    s.host_meta.api_bridge,
                    s.host_meta.route_mode,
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
