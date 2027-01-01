// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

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
use super::{AddressSelector, CorePrepareError, CoreVlessClientConfig, Resolver};
#[cfg(all(unix, feature = "tun-tcp"))]
use super::SocketAddr;
#[cfg(all(any(windows, unix), feature = "tun-tcp"))]
use super::{
    Arc, CoreConfigPlan, CoreHostPolicy, CoreShared, PlatformNetwork,
    PreparedCorePlan,
};
use super::{ConfiguredCoreInstanceBuilder, CoreLifecycleState, fmt};

#[cfg(all(
    feature = "tun-tcp",
    any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd"
    )
))]
pub(super) struct SystemTunPlanInputs<R, S> {
    pub(super) config: CoreConfigPlan,
    pub(super) resolver: R,
    pub(super) selector: S,
    pub(super) platform: PlatformNetwork,
    pub(super) policy: CoreHostPolicy,
    pub(super) vless_client: Option<CoreVlessClientConfig>,
    pub(super) network_notifications: Option<Arc<dyn crate::NetworkChangeSource>>,
}

#[cfg(all(windows, feature = "tun-tcp"))]
pub(super) fn prepare_windows_tun_plan<R, S>(
    inputs: SystemTunPlanInputs<R, S>,
    options: &crate::WindowsSystemTunOptions,
) -> Result<PreparedCorePlan, CorePrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let SystemTunPlanInputs {
        config,
        resolver,
        selector,
        platform,
        policy,
        vless_client,
        network_notifications,
    } = inputs;
    let policy = policy
        .with_config_limits(&config)
        .with_windows_tun_teardown_allowance();
    let notifications = if config
        .tuns()
        .iter()
        .any(|tun| tun.route().auto_detect_interface())
    {
        None
    } else {
        network_notifications
    };
    let host = crate::tun_runtime_bridge::RuntimeSystemTunHost::new(
        resolver,
        selector,
        policy,
        vless_client,
    );
    let out = crate::windows_wintun_runtime::prepare_windows_tun_core_parts(
        config,
        platform.clone(),
        options,
        host,
    )
    .map_err(|err| match err {
        weneed_tun_platform::tun_hooks::SystemTunPrepareError::Platform(msg)
        | weneed_tun_platform::tun_hooks::SystemTunPrepareError::NetworkNamespace(msg) => {
            CorePrepareError::WindowsTun(msg)
        }
        weneed_tun_platform::tun_hooks::SystemTunPrepareError::Host(err) => {
            CorePrepareError::NativeRawSocks(err)
        }
    })?;
    let ntp_clock = out.live_reload.ntp_clock();
    let shared = Arc::new(
        CoreShared::new()
            .with_tun_startup(out.host_meta.startup)
            .with_stats(out.host_meta.stats)
            .with_event_bus(out.event_bus)
            .with_resource_budgets(out.resource_budgets, out.configured_limits),
    );
    shared.install_ntp_clock(Some(Arc::clone(&ntp_clock)));
    shared.install_route_mode(Some(Arc::clone(&out.host_meta.route_mode)));
    shared.install_api_bridge(Some(Arc::clone(&out.host_meta.api_bridge)));
    shared.set_api_addrs(&out.api_addrs);
    shared.set_live_reload(out.live_reload);
    let mut plan = PreparedCorePlan::new_empty(platform, policy, shared);
    plan.network_notifications = notifications;
    plan.local_addrs = out.local_addrs;
    plan.api_addrs = out.api_addrs;
    plan.acme_addrs = out.acme_addrs;
    plan.bind_inventory = out.host_meta.bind_inventory;
    plan.system_tun = Some(Box::new(out.prepared));
    plan.state_plan = out.state_plan;
    plan.route_mode = Some(out.host_meta.route_mode);
    plan.log_runtime = Some(out.log_runtime);
    plan.system_proxy = out.system_proxy;
    plan.ntp_clock = Some(ntp_clock);
    Ok(plan)
}

#[cfg(all(unix, feature = "tun-tcp"))]
pub(super) struct SystemTunPlanMeta {
    pub(super) startup: crate::tun_runtime_bridge::TunStartup,
    pub(super) local_addrs: Box<[SocketAddr]>,
    pub(super) api_addrs: Box<[SocketAddr]>,
    pub(super) acme_addrs: Box<[SocketAddr]>,
    pub(super) bind_inventory: super::ReloadBindInventory,
    pub(super) api_bridge: Arc<crate::api_runtime::ApiControlBridge>,
    pub(super) route_mode: Arc<crate::RouteModeController>,
    pub(super) stats: Arc<crate::StatsCollector>,
    pub(super) event_bus: Arc<crate::EventBus>,
    pub(super) resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    pub(super) configured_limits: weneed_config_adapter::GeneralLimits,
    pub(super) log_runtime: Arc<crate::LogRuntime>,
    pub(super) live_reload: Arc<crate::live_reload::LiveReloadRegistry>,
    pub(super) system_proxy: Option<weneed_config_adapter::NativeSystemProxyPlan>,
    pub(super) state_plan: Option<weneed_config_adapter::NativeStatePlan>,
}

#[cfg(all(unix, feature = "tun-tcp"))]
pub(super) fn assemble_unix_system_tun_plan(
    notifications: Option<Arc<dyn crate::NetworkChangeSource>>,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    meta: SystemTunPlanMeta,
    set_slot: impl FnOnce(&mut PreparedCorePlan),
) -> PreparedCorePlan {
    let ntp_clock = meta.live_reload.ntp_clock();
    let shared = Arc::new(
        CoreShared::new()
            .with_tun_startup(meta.startup)
            .with_stats(meta.stats)
            .with_event_bus(meta.event_bus)
            .with_resource_budgets(meta.resource_budgets, meta.configured_limits),
    );
    shared.install_ntp_clock(Some(Arc::clone(&ntp_clock)));
    shared.install_route_mode(Some(Arc::clone(&meta.route_mode)));
    shared.install_api_bridge(Some(Arc::clone(&meta.api_bridge)));
    shared.set_api_addrs(&meta.api_addrs);
    shared.set_live_reload(meta.live_reload);
    let mut plan = PreparedCorePlan::new_empty(platform, policy, shared);
    plan.network_notifications = notifications;
    plan.local_addrs = meta.local_addrs;
    plan.api_addrs = meta.api_addrs;
    plan.acme_addrs = meta.acme_addrs;
    plan.bind_inventory = meta.bind_inventory;
    plan.state_plan = meta.state_plan;
    plan.route_mode = Some(meta.route_mode);
    plan.log_runtime = Some(meta.log_runtime);
    plan.system_proxy = meta.system_proxy;
    plan.ntp_clock = Some(ntp_clock);
    set_slot(&mut plan);
    plan
}

#[cfg(all(unix, feature = "tun-tcp"))]
pub(super) fn filter_tun_notifications(
    config: &CoreConfigPlan,
    network_notifications: Option<Arc<dyn crate::NetworkChangeSource>>,
) -> Option<Arc<dyn crate::NetworkChangeSource>> {
    if config.tuns().iter().any(|tun| tun.route().auto_detect_interface()) {
        None
    } else {
        network_notifications
    }
}

#[cfg(all(target_os = "linux", feature = "tun-tcp"))]
pub(super) fn prepare_linux_tun_plan<R, S>(
    inputs: SystemTunPlanInputs<R, S>,
    options: &crate::LinuxSystemTunOptions,
) -> Result<PreparedCorePlan, CorePrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let SystemTunPlanInputs {
        config,
        resolver,
        selector,
        platform,
        policy,
        vless_client,
        network_notifications,
    } = inputs;
    let policy = policy.with_config_limits(&config);
    let notifications = filter_tun_notifications(&config, network_notifications);
    let host = crate::tun_runtime_bridge::RuntimeSystemTunHost::new(
        resolver,
        selector,
        policy,
        vless_client,
    );
    let out = crate::linux_tun_runtime::prepare_linux_tun_core_parts(
        config,
        platform.clone(),
        options,
        host,
    )
    .map_err(|err| match err {
        weneed_tun_platform::tun_hooks::SystemTunPrepareError::Platform(msg) => {
            CorePrepareError::LinuxTun(msg)
        }
        weneed_tun_platform::tun_hooks::SystemTunPrepareError::NetworkNamespace(msg) => {
            CorePrepareError::NetworkNamespace(msg)
        }
        weneed_tun_platform::tun_hooks::SystemTunPrepareError::Host(err) => {
            CorePrepareError::NativeRawSocks(err)
        }
    })?;
    let prepared = out.prepared;
    Ok(assemble_unix_system_tun_plan(
        notifications,
        platform,
        policy,
        SystemTunPlanMeta {
            startup: out.host_meta.startup,
            local_addrs: out.local_addrs,
            api_addrs: out.api_addrs,
            acme_addrs: out.acme_addrs,
            bind_inventory: out.host_meta.bind_inventory,
            api_bridge: out.host_meta.api_bridge,
            route_mode: out.host_meta.route_mode,
            stats: out.host_meta.stats,
            event_bus: out.event_bus,
            resource_budgets: out.resource_budgets,
            configured_limits: out.configured_limits,
            log_runtime: out.log_runtime,
            live_reload: out.live_reload,
            system_proxy: out.system_proxy,
            state_plan: out.state_plan,
        },
        move |plan| plan.system_tun = Some(Box::new(prepared)),
    ))
}

#[cfg(all(target_os = "android", feature = "tun-tcp"))]
pub(super) fn prepare_android_tun_plan<R, S>(
    inputs: SystemTunPlanInputs<R, S>,
    options: &crate::AndroidSystemTunOptions,
) -> Result<PreparedCorePlan, CorePrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let SystemTunPlanInputs {
        config,
        resolver,
        selector,
        platform,
        policy,
        vless_client,
        network_notifications,
    } = inputs;
    let policy = policy.with_config_limits(&config);
    let notifications = filter_tun_notifications(&config, network_notifications);
    let host = crate::tun_runtime_bridge::RuntimeSystemTunHost::new(
        resolver,
        selector,
        policy,
        vless_client,
    );
    let out = crate::android_tun_runtime::prepare_android_tun_core_parts(
        config,
        platform.clone(),
        options,
        host,
    )
    .map_err(|err| match err {
        weneed_tun_platform::tun_hooks::SystemTunPrepareError::Platform(msg)
        | weneed_tun_platform::tun_hooks::SystemTunPrepareError::NetworkNamespace(msg) => {
            CorePrepareError::AndroidTun(msg)
        }
        weneed_tun_platform::tun_hooks::SystemTunPrepareError::Host(err) => {
            CorePrepareError::NativeRawSocks(err)
        }
    })?;
    let prepared = out.prepared;
    Ok(assemble_unix_system_tun_plan(
        notifications,
        platform,
        policy,
        SystemTunPlanMeta {
            startup: out.host_meta.startup,
            local_addrs: out.local_addrs,
            api_addrs: out.api_addrs,
            acme_addrs: out.acme_addrs,
            bind_inventory: out.host_meta.bind_inventory,
            api_bridge: out.host_meta.api_bridge,
            route_mode: out.host_meta.route_mode,
            stats: out.host_meta.stats,
            event_bus: out.event_bus,
            resource_budgets: out.resource_budgets,
            configured_limits: out.configured_limits,
            log_runtime: out.log_runtime,
            live_reload: out.live_reload,
            system_proxy: out.system_proxy,
            state_plan: out.state_plan,
        },
        move |plan| plan.system_tun = Some(Box::new(prepared)),
    ))
}

#[cfg(all(target_os = "macos", feature = "tun-tcp"))]
pub(super) fn prepare_darwin_tun_plan<R, S>(
    inputs: SystemTunPlanInputs<R, S>,
    options: &crate::DarwinSystemTunOptions,
) -> Result<PreparedCorePlan, CorePrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let SystemTunPlanInputs {
        config,
        resolver,
        selector,
        platform,
        policy,
        vless_client,
        network_notifications,
    } = inputs;
    let policy = policy.with_config_limits(&config);
    let notifications = filter_tun_notifications(&config, network_notifications);
    let host = crate::tun_runtime_bridge::RuntimeSystemTunHost::new(
        resolver,
        selector,
        policy,
        vless_client,
    );
    let out = crate::darwin_tun_runtime::prepare_darwin_tun_core_parts(
        config,
        platform.clone(),
        options,
        host,
    )
    .map_err(|err| match err {
        weneed_tun_platform::tun_hooks::SystemTunPrepareError::Platform(msg)
        | weneed_tun_platform::tun_hooks::SystemTunPrepareError::NetworkNamespace(msg) => {
            CorePrepareError::DarwinTun(msg)
        }
        weneed_tun_platform::tun_hooks::SystemTunPrepareError::Host(err) => {
            CorePrepareError::NativeRawSocks(err)
        }
    })?;
    let prepared = out.prepared;
    Ok(assemble_unix_system_tun_plan(
        notifications,
        platform,
        policy,
        SystemTunPlanMeta {
            startup: out.host_meta.startup,
            local_addrs: out.local_addrs,
            api_addrs: out.api_addrs,
            acme_addrs: out.acme_addrs,
            bind_inventory: out.host_meta.bind_inventory,
            api_bridge: out.host_meta.api_bridge,
            route_mode: out.host_meta.route_mode,
            stats: out.host_meta.stats,
            event_bus: out.event_bus,
            resource_budgets: out.resource_budgets,
            configured_limits: out.configured_limits,
            log_runtime: out.log_runtime,
            live_reload: out.live_reload,
            system_proxy: out.system_proxy,
            state_plan: out.state_plan,
        },
        move |plan| plan.system_tun = Some(Box::new(prepared)),
    ))
}

#[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
pub(super) fn prepare_freebsd_tun_plan<R, S>(
    inputs: SystemTunPlanInputs<R, S>,
    options: &crate::FreeBsdSystemTunOptions,
) -> Result<PreparedCorePlan, CorePrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let SystemTunPlanInputs {
        config,
        resolver,
        selector,
        platform,
        policy,
        vless_client,
        network_notifications,
    } = inputs;
    let policy = policy.with_config_limits(&config);
    let notifications = filter_tun_notifications(&config, network_notifications);
    let host = crate::tun_runtime_bridge::RuntimeSystemTunHost::new(
        resolver,
        selector,
        policy,
        vless_client,
    );
    let out = crate::freebsd_tun_runtime::prepare_freebsd_tun_core_parts(
        config,
        platform.clone(),
        options,
        host,
    )
    .map_err(|err| match err {
        weneed_tun_platform::tun_hooks::SystemTunPrepareError::Platform(msg)
        | weneed_tun_platform::tun_hooks::SystemTunPrepareError::NetworkNamespace(msg) => {
            CorePrepareError::FreeBsdTun(msg)
        }
        weneed_tun_platform::tun_hooks::SystemTunPrepareError::Host(err) => {
            CorePrepareError::NativeRawSocks(err)
        }
    })?;
    let prepared = out.prepared;
    Ok(assemble_unix_system_tun_plan(
        notifications,
        platform,
        policy,
        SystemTunPlanMeta {
            startup: out.host_meta.startup,
            local_addrs: out.local_addrs,
            api_addrs: out.api_addrs,
            acme_addrs: out.acme_addrs,
            bind_inventory: out.host_meta.bind_inventory,
            api_bridge: out.host_meta.api_bridge,
            route_mode: out.host_meta.route_mode,
            stats: out.host_meta.stats,
            event_bus: out.event_bus,
            resource_budgets: out.resource_budgets,
            configured_limits: out.configured_limits,
            log_runtime: out.log_runtime,
            live_reload: out.live_reload,
            system_proxy: out.system_proxy,
            state_plan: out.state_plan,
        },
        move |plan| plan.system_tun = Some(Box::new(prepared)),
    ))
}

impl<S> fmt::Debug for ConfiguredCoreInstanceBuilder<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConfiguredCoreInstanceBuilder")
            .field("state", &CoreLifecycleState::Parsed)
            .field("inbound_count", &self.config.inbounds().len())
            .field("outbound_count", &self.config.outbounds().len())
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "tun-tcp"))]
mod tun_ntp_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::CoreShared;
    use crate::{
        AllowAllSocketPolicy, CoreHostPolicy, PlatformNetwork,
        PlatformNetworkCoverage, PreparedCorePlan, SocksHandshakePolicy, SocksListenerPolicy,
        SocksSessionPolicy,
    };

    #[test]
    fn tun_plan_installs_live_reload_ntp_clock_and_inherits_synced_offset_on_reload() {
        let poll = Duration::from_millis(10);
        let handshake = SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
        let session = SocksSessionPolicy::new(handshake, Duration::from_secs(3), poll).unwrap();
        let listener =
            SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(5), session).unwrap();
        let policy = CoreHostPolicy::new(4, listener, poll, poll, Duration::from_secs(5)).unwrap();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );

        let prev_live =
            crate::live_reload::LiveReloadRegistry::new(&weneed_config_adapter::NativeTrustPlan::default())
                .unwrap();
        prev_live.set_ntp_enabled(true);
        let prev_clock = prev_live.ntp_clock();
        prev_clock.apply_sample(4_321, 1_700_000_000_000, 10);
        assert_eq!(prev_clock.offset_ms(), 4_321);

        let next_live =
            crate::live_reload::LiveReloadRegistry::new(&weneed_config_adapter::NativeTrustPlan::default())
                .unwrap();
        next_live.set_ntp_enabled(true);
        let next_clock = next_live.ntp_clock();
        let shared = Arc::new(CoreShared::new());
        shared.install_ntp_clock(Some(Arc::clone(&next_clock)));
        shared.set_live_reload(Arc::clone(&next_live));
        let mut candidate = PreparedCorePlan::new_empty(platform, policy, Arc::clone(&shared));
        candidate.ntp_clock = Some(Arc::clone(&next_clock));

        // Simulates CoreReloadHost::reload_with calling candidate.inherit_ntp_from(prev_ntp_clock).
        candidate.inherit_ntp_from(Some(&prev_clock));
        assert_eq!(next_clock.offset_ms(), 4_321);
        assert_eq!(
            shared.ntp_clock().as_deref().map(crate::ntp_sync::NtpClock::offset_ms),
            Some(4_321)
        );
    }
}
