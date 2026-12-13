// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::{Arc, OnceLock};

use weneed_config_adapter::CoreConfigPlan;
use weneed_routing_core::{AddressSelector, Resolver};

use crate::cert_manager::PreparedCertificateManagerRuntimeExt as _;
use crate::config_driven_dns::{
    configured_network_cancellation_bound, prepare_dns_plan_with_remote_and_quic_limits,
};
use crate::{
    ConfiguredDnsResolver, CoreHostPolicy, CoreVlessClientConfig, PlatformNetwork,
};

use super::plan_prepare::{
    NativeNoDnsResolver, select_ws_execution, validate_core_topology,
};
use super::plan_raw_and_dispatch::{
    ConfiguredCoreNetworkStarter, InboundlessCorePlanInputs, DeferredConfiguredResolver,
    NoopCoreNetworkStarter, prepare_configured_vless_server_core_plan, prepare_inboundless_core_plan,
    prepare_native_raw_core_plan, prepare_native_vless_server_core_plan,
};
#[cfg(feature = "experimental-vless-raw-async")]
use super::plan_raw_and_dispatch::prepare_configured_raw_core_plan;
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
use super::tun_plans::SystemTunPlanInputs;
#[cfg(all(target_os = "android", feature = "tun-tcp"))]
use super::tun_plans::prepare_android_tun_plan;
#[cfg(all(target_os = "macos", feature = "tun-tcp"))]
use super::tun_plans::prepare_darwin_tun_plan;
#[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
use super::tun_plans::prepare_freebsd_tun_plan;
#[cfg(all(target_os = "linux", feature = "tun-tcp"))]
use super::tun_plans::prepare_linux_tun_plan;
#[cfg(all(windows, feature = "tun-tcp"))]
use super::tun_plans::prepare_windows_tun_plan;
use super::{
    CoreLifecycleState, CorePrepareError, CoreSocksExecutionMode, PreparedCorePlan,
    pending_network_authority, prepare_outbound_socket_budget,
};

fn bind_cert_manager_network(
    cert_manager: &mut crate::cert_manager::PreparedCertificateManager,
    config: &CoreConfigPlan,
    platform: &PlatformNetwork,
    vless_client: Option<&CoreVlessClientConfig>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
) -> Result<(), CorePrepareError> {
    cert_manager
        .bind_network(config, platform, vless_client, dns_slot, None)
        .map_err(|_| CorePrepareError::CertificateProvider {
            reason: "certificate provider outbound detour binding failed",
        })
}

fn needs_proxy_runtime(config: &CoreConfigPlan) -> bool {
    !config.inbounds().is_empty() || !config.endpoints().is_empty()
        || config.outbounds().iter().any(|outbound| !matches!(outbound.protocol(),
            weneed_config_adapter::OutboundProtocolPlan::Freedom(_)
                | weneed_config_adapter::OutboundProtocolPlan::Blackhole
                | weneed_config_adapter::OutboundProtocolPlan::Group(_)))
}

fn prepare_configured_inboundless_plan(
    config: CoreConfigPlan,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    vless_client: Option<CoreVlessClientConfig>,
    cert_manager: &mut crate::cert_manager::PreparedCertificateManager,
) -> Result<PreparedCorePlan, CorePrepareError>
{
    validate_core_topology(&config, policy)?;
    let mut prepared_dns = prepare_dns_plan_with_remote_and_quic_limits(
        config.dns(),
        config.quic(),
        config.quic_limits(),
    )
    .map_err(CorePrepareError::ConfiguredDns)?;
    let resolver = DeferredConfiguredResolver::new();
    let resolver_slot = Arc::clone(&resolver.slot);
    prepared_dns
        .attach_remote_dispatcher_for_config(&config, &platform, Some(&resolver_slot), None)
        .map_err(CorePrepareError::ConfiguredDns)?;
    if !prepared_dns.is_effective() {
        return Err(CorePrepareError::ConfiguredDnsNotEffective);
    }
    let resolver_cancellation_bound = configured_network_cancellation_bound();
    if resolver_cancellation_bound > policy.listener().shutdown_timeout() {
        return Err(CorePrepareError::ConfiguredDnsCancellationExceedsListener);
    }
    platform
        .validate_coverage(&prepared_dns.required_platform_purposes())
        .map_err(CorePrepareError::ConfiguredDnsPlatformCoverage)?;
    bind_cert_manager_network(
        cert_manager,
        &config,
        &platform,
        vless_client.as_ref(),
        Some(Arc::clone(&resolver_slot)),
    )?;
    let starter = ConfiguredCoreNetworkStarter::new(
        prepared_dns,
        Arc::clone(&resolver_slot),
        &config,
        &platform,
        policy,
    )?;
    prepare_inboundless_core_plan(InboundlessCorePlanInputs {
        config,
        platform,
        policy,
        vless_client,
        network_starter: Box::new(starter),
        dns_slot: Some(resolver_slot),
    })
}

/// Parsed Core plus injected instance-local execution dependencies.
pub struct CoreInstanceBuilder<R, S> {
    pub(super) config: CoreConfigPlan,
    pub(super) resolver: R,
    pub(super) selector: S,
    pub(super) platform: PlatformNetwork,
    pub(super) policy: CoreHostPolicy,
    pub(super) vless_client: Option<CoreVlessClientConfig>,
    pub(super) socks_execution_mode: CoreSocksExecutionMode,
    pub(super) network_notifications: Option<Arc<dyn crate::NetworkChangeSource>>,
    #[cfg(all(windows, feature = "tun-tcp"))]
    pub(super) windows_tun: Option<crate::WindowsSystemTunOptions>,
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    pub(super) linux_tun: Option<crate::LinuxSystemTunOptions>,
    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    pub(super) android_tun: Option<crate::AndroidSystemTunOptions>,
    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    pub(super) darwin_tun: Option<crate::DarwinSystemTunOptions>,
    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    pub(super) freebsd_tun: Option<crate::FreeBsdSystemTunOptions>,
}

impl<R, S> CoreInstanceBuilder<R, S> {
    /// Construct a side-effect-free builder around one parsed configuration.
    #[must_use]
    pub const fn new(
        config: CoreConfigPlan,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
    ) -> Self {
        Self {
            config,
            resolver,
            selector,
            platform,
            policy,
            vless_client: None,
            socks_execution_mode: CoreSocksExecutionMode::NativeVlessRawExperimental,
            network_notifications: None,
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
        }
    }

    /// Attach the explicit per-instance VLESS/Reality client dependencies.
    #[must_use]
    pub fn with_vless_client(mut self, vless_client: CoreVlessClientConfig) -> Self {
        self.vless_client = Some(vless_client);
        self
    }

    /// Select an execution mode explicitly; preparation checks its feature and
    /// capabilities before any owner or socket can exist.
    #[must_use]
    pub const fn with_socks_execution_mode(mut self, mode: CoreSocksExecutionMode) -> Self {
        self.socks_execution_mode = mode;
        self
    }

    /// Enable one instance-owned notification source. Registration and the
    /// initial observation occur at `start`, before any business owner starts.
    /// This replaces the supplied platform's authority with a fresh, empty
    /// authority; use the prepared plan's `network_authority` to observe it.
    #[must_use]
    pub fn with_network_notifications(
        mut self,
        source: Arc<dyn crate::NetworkChangeSource>,
    ) -> Self {
        self.platform = self
            .platform
            .with_network_authority(pending_network_authority());
        self.network_notifications = Some(source);
        self
    }

    /// Enable the built-in Windows OS notifications and fact collector.
    #[cfg(windows)]
    #[must_use]
    pub fn with_windows_network_notifications(self) -> Self {
        self.with_network_notifications(crate::WindowsNetworkSource::new())
    }

    /// Enable Windows self-built Wintun lifecycle management for native `tun` configs.
    #[cfg(all(windows, feature = "tun-tcp"))]
    #[must_use]
    pub fn with_windows_system_tun(mut self, options: crate::WindowsSystemTunOptions) -> Self {
        self.windows_tun = Some(options);
        self
    }

    /// Enable Linux TUN lifecycle management for native `tun` configs.
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    #[must_use]
    pub fn with_linux_system_tun(mut self, options: crate::LinuxSystemTunOptions) -> Self {
        self.linux_tun = Some(options);
        self
    }

    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    #[must_use]
    pub fn with_android_system_tun(mut self, options: crate::AndroidSystemTunOptions) -> Self {
        self.android_tun = Some(options);
        self
    }

    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    #[must_use]
    pub fn with_darwin_system_tun(mut self, options: crate::DarwinSystemTunOptions) -> Self {
        self.darwin_tun = Some(options);
        self
    }

    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    #[must_use]
    pub fn with_freebsd_system_tun(mut self, options: crate::FreeBsdSystemTunOptions) -> Self {
        self.freebsd_tun = Some(options);
        self
    }

    /// Builders represent the parsed lifecycle phase.
    #[must_use]
    pub const fn lifecycle_state(&self) -> CoreLifecycleState {
        CoreLifecycleState::Parsed
    }
}

/// Collects every Linux `netns` reference across TUNs, inbounds, DNS inbounds, outbounds,
/// `WireGuard` endpoints, and DNS resolvers.
#[cfg(any(target_os = "linux", test))]
pub(super) fn collect_referenced_netns(config: &CoreConfigPlan) -> Vec<&str> {
    let mut out = Vec::new();
    for tun in config.tuns() {
        if let Some(ns) = tun.netns() {
            out.push(ns);
        }
    }
    for inbound in config.inbounds() {
        if let Some(ns) = inbound.socket_options().netns.as_deref() {
            out.push(ns);
        }
        for sock in inbound.additional_tcp_listeners() {
            if let Some(ns) = sock.options.netns.as_deref() {
                out.push(ns);
            }
        }
        for sock in inbound.additional_udp_listeners() {
            if let Some(ns) = sock.options.netns.as_deref() {
                out.push(ns);
            }
        }
    }
    for dns_in in config.dns_inbounds() {
        for sock in dns_in.tcp() {
            if let Some(ns) = sock.options.netns.as_deref() {
                out.push(ns);
            }
        }
        for sock in dns_in.udp() {
            if let Some(ns) = sock.options.netns.as_deref() {
                out.push(ns);
            }
        }
        for hs in dns_in.host_selections() {
            if let Some(ns) = hs.options.netns.as_deref() {
                out.push(ns);
            }
        }
        for unix_sock in dns_in.unix_listeners() {
            if let Some(ns) = unix_sock.options().netns.as_deref() {
                out.push(ns);
            }
        }
    }
    for outbound in config.outbounds() {
        if let Some(ns) = outbound.dial_options().netns.as_deref() {
            out.push(ns);
        }
    }
    for ep in config.wireguard_endpoints() {
        if let Some(ns) = ep.dial.options.netns.as_deref() {
            out.push(ns);
        }
    }
    if let Some(native_dns) = config.dns().and_then(weneed_config_adapter::DnsPlan::native) {
        for resolver in native_dns.resolvers() {
            if let Some(ns) = resolver
                .server()
                .and_then(weneed_config_adapter::NativeDnsServer::netns)
            {
                out.push(ns);
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
pub(super) fn validate_linux_netns_on_prepare(config: &CoreConfigPlan) -> Result<(), CorePrepareError> {
    use std::os::fd::AsFd as _;
    use weneed_config_adapter::{NativeNetworkNamespaceKind, resolve_linux_netns_path};
    let declared = config.network_namespaces();
    let validate_ref = |spec: &str| -> Result<(), CorePrepareError> {
        if let Some(found) = declared.iter().find(|entry| entry.tag.as_ref() == spec) {
            match &found.kind {
                NativeNetworkNamespaceKind::Existing { .. }
                | NativeNetworkNamespaceKind::Unshare { .. } => return Ok(()),
            }
        }
        let path = resolve_linux_netns_path(spec);
        let fd = weneed_network_source::linux::open_netns_file(&path)
            .map_err(|_| CorePrepareError::NetworkNamespace("referenced Linux netns unavailable"))?;
        weneed_network_source::linux::verify_netns_compatible_with_current_userns(fd.as_fd())
            .map_err(|_| CorePrepareError::NetworkNamespace("referenced Linux netns incompatible with current user namespace"))?;
        Ok(())
    };
    let mut saw_unshare = false;
    for ns in declared {
        match &ns.kind {
            NativeNetworkNamespaceKind::Existing { path } => {
                let fd = weneed_network_source::linux::open_netns_file(path).map_err(|_| {
                    CorePrepareError::NetworkNamespace("declared existing Linux netns unavailable")
                })?;
                weneed_network_source::linux::verify_netns_compatible_with_current_userns(fd.as_fd()).map_err(|_| {
                    CorePrepareError::NetworkNamespace("declared existing Linux netns incompatible with current user namespace")
                })?;
            }
            NativeNetworkNamespaceKind::Unshare { pid_file } => {
                saw_unshare = true;
                if let Some(pid_file) = pid_file {
                    let parent = std::path::Path::new(pid_file.as_ref()).parent();
                    if let Some(dir) = parent
                        && !dir.as_os_str().is_empty()
                        && !dir.is_dir()
                    {
                        return Err(CorePrepareError::NetworkNamespace(
                            "declared unshare Linux netns pidFile directory unavailable",
                        ));
                    }
                }
            }
        }
    }
    if saw_unshare {
        let priv_state = weneed_network_source::linux::probe_linux_userns_state().map_err(|_| {
            CorePrepareError::NetworkNamespace("failed probing Linux user namespace privileges")
        })?;
        crate::netns_runtime::evaluate_unshare_privilege(
            crate::netns_runtime::UnsharePrivilegeInput::from_linux_state(&priv_state),
        )
        .map_err(CorePrepareError::NetworkNamespace)?;
    }
    for ns in collect_referenced_netns(config) {
        validate_ref(ns)?;
    }
    Ok(())
}

impl<R, S> CoreInstanceBuilder<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    /// Link every supported listener, tag, route, outbound, and platform
    /// requirement without creating a socket or thread.
    ///
    /// # Errors
    ///
    /// Returns the first stable capability/reference/resource failure.
    pub fn prepare(self) -> Result<PreparedCorePlan, CorePrepareError> {
        let diagnostics = self.config.quic_capacity_diagnostics();
        let mut plan = self.prepare_inner()?;
        plan.quic_diagnostics = diagnostics;
        Ok(plan)
    }

    fn prepare_inner(mut self) -> Result<PreparedCorePlan, CorePrepareError> {
        crate::protocols_runtime_bridge::ensure_protocols_runtime_hooks_installed();
        let _budget_scope = crate::connection_budget::enter_resource_budget_scope(
            crate::connection_budget::current_or_new_resource_budgets(&self.config),
        );
        #[cfg(target_os = "linux")]
        validate_linux_netns_on_prepare(&self.config)?;
        #[cfg(all(windows, feature = "tun-tcp"))]
        if !self.config.tuns().is_empty()
            && let Some(windows_tun) = self.windows_tun.take()
        {
            return self.prepare_windows_tun(&windows_tun);
        }
        #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
        if !self.config.tuns().is_empty()
            && let Some(linux_tun) = self.linux_tun.take()
        {
            return self.prepare_linux_tun(&linux_tun);
        }
        #[cfg(all(target_os = "android", feature = "tun-tcp"))]
        if !self.config.tuns().is_empty()
            && let Some(android_tun) = self.android_tun.take()
        {
            return self.prepare_android_tun(&android_tun);
        }
        #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
        if !self.config.tuns().is_empty()
            && let Some(darwin_tun) = self.darwin_tun.take()
        {
            return self.prepare_darwin_tun(&darwin_tun);
        }
        #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
        if !self.config.tuns().is_empty()
            && let Some(freebsd_tun) = self.freebsd_tun.take()
        {
            return self.prepare_freebsd_tun(&freebsd_tun);
        }
        let live_reload = crate::live_reload::LiveReloadRegistry::new(self.config.trust())
            .map_err(CorePrepareError::TlsTrust)?;
        live_reload.set_ntp_enabled(self.config.ntp().enabled);
        live_reload.register_dns_plan(self.config.dns());
        let _live_scope = crate::live_reload::enter_prepare_scope(&live_reload);
        let source = self.network_notifications.take();
        let mut cert_manager =
            crate::cert_manager::PreparedCertificateManager::prepare_registry(&self.config, &live_reload)
                .map_err(|_| CorePrepareError::CertificateProvider {
                    reason: "certificate provider preparation failed",
                })?;
        self.prepare_without_notifications(&mut cert_manager)
            .map(|mut plan| {
                cert_manager.set_outbound_groups(plan.outbound_groups.as_ref());
                plan.acme_addrs = cert_manager.planned_challenge_addrs().to_vec().into_boxed_slice();
                plan.cert_manager = Some(cert_manager);
                plan.network_notifications = source;
                plan.shared.set_live_reload(live_reload);
                plan
            })
    }

    pub(super) fn prepare_without_notifications(
        self,
        cert_manager: &mut crate::cert_manager::PreparedCertificateManager,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        let Self {
            config,
            resolver,
            selector,
            platform,
            policy,
            vless_client,
            socks_execution_mode,
            network_notifications: _,
            #[cfg(all(windows, feature = "tun-tcp"))]
            windows_tun: _,
            #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
            linux_tun: _,
            #[cfg(all(target_os = "android", feature = "tun-tcp"))]
            android_tun: _,
            #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
            darwin_tun: _,
            #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
            freebsd_tun: _,
        } = self;
        let policy = policy.with_config_limits(&config);
        if !config.dns_inbounds().is_empty() {
            return Err(CorePrepareError::ConfiguredDnsOwnerRequired);
        }
        let socks_execution_mode = select_ws_execution(&config, socks_execution_mode, policy)?;
        let platform = prepare_outbound_socket_budget(&config, platform);
        bind_cert_manager_network(cert_manager, &config, &platform, vless_client.as_ref(), None)?;
        if socks_execution_mode == CoreSocksExecutionMode::NativeVlessRawExperimental && needs_proxy_runtime(&config) {
            return prepare_native_raw_core_plan(
                config,
                resolver,
                selector,
                platform,
                policy,
                vless_client.as_ref(),
            );
        }
        if socks_execution_mode == CoreSocksExecutionMode::NativeVlessRawServerExperimental {
            return prepare_native_vless_server_core_plan(
                &config, resolver, selector, platform, policy,
            );
        }
        validate_core_topology(&config, policy)?;
        let mut prepared_dns = prepare_dns_plan_with_remote_and_quic_limits(
            config.dns(),
            config.quic(),
            config.quic_limits(),
        )
            .map_err(CorePrepareError::ConfiguredDns)?;
        prepared_dns
            .attach_remote_dispatcher_for_config(&config, &platform, None, None)
            .map_err(CorePrepareError::ConfiguredDns)?;
        if prepared_dns.is_explicit_effective() {
            return Err(CorePrepareError::ConfiguredDnsOwnerRequired);
        }
        prepare_inboundless_core_plan(InboundlessCorePlanInputs {
            config,
            platform,
            policy,
            vless_client,
            network_starter: Box::new(NoopCoreNetworkStarter),
            dns_slot: None,
        })
    }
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
    fn into_system_tun_inputs(self) -> SystemTunPlanInputs<R, S> {
        SystemTunPlanInputs {
            config: self.config,
            resolver: self.resolver,
            selector: self.selector,
            platform: self.platform,
            policy: self.policy,
            vless_client: self.vless_client,
            network_notifications: self.network_notifications,
        }
    }

    #[cfg(all(windows, feature = "tun-tcp"))]
    pub(super) fn prepare_windows_tun(
        self,
        options: &crate::WindowsSystemTunOptions,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        prepare_windows_tun_plan(self.into_system_tun_inputs(), options)
    }

    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    pub(super) fn prepare_linux_tun(
        self,
        options: &crate::LinuxSystemTunOptions,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        prepare_linux_tun_plan(self.into_system_tun_inputs(), options)
    }

    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    pub(super) fn prepare_android_tun(
        self,
        options: &crate::AndroidSystemTunOptions,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        prepare_android_tun_plan(self.into_system_tun_inputs(), options)
    }

    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    pub(super) fn prepare_darwin_tun(
        self,
        options: &crate::DarwinSystemTunOptions,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        prepare_darwin_tun_plan(self.into_system_tun_inputs(), options)
    }

    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    pub(super) fn prepare_freebsd_tun(
        self,
        options: &crate::FreeBsdSystemTunOptions,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        prepare_freebsd_tun_plan(self.into_system_tun_inputs(), options)
    }
}

/// Parsed Core that explicitly owns its effective configured-DNS runtime.
pub struct ConfiguredCoreInstanceBuilder<S> {
    pub(super) config: CoreConfigPlan,
    pub(super) selector: S,
    pub(super) platform: PlatformNetwork,
    pub(super) policy: CoreHostPolicy,
    pub(super) vless_client: Option<CoreVlessClientConfig>,
    pub(super) socks_execution_mode: CoreSocksExecutionMode,
    pub(super) network_notifications: Option<Arc<dyn crate::NetworkChangeSource>>,
    #[cfg(all(windows, feature = "tun-tcp"))]
    pub(super) windows_tun: Option<crate::WindowsSystemTunOptions>,
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    pub(super) linux_tun: Option<crate::LinuxSystemTunOptions>,
    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    pub(super) android_tun: Option<crate::AndroidSystemTunOptions>,
    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    pub(super) darwin_tun: Option<crate::DarwinSystemTunOptions>,
    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    pub(super) freebsd_tun: Option<crate::FreeBsdSystemTunOptions>,
}

impl<S> ConfiguredCoreInstanceBuilder<S> {
    /// Construct a side-effect-free configured-network Core builder.
    #[must_use]
    pub const fn new(
        config: CoreConfigPlan,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
    ) -> Self {
        Self {
            config,
            selector,
            platform,
            policy,
            vless_client: None,
            socks_execution_mode: CoreSocksExecutionMode::NativeVlessRawExperimental,
            network_notifications: None,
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
        }
    }

    /// Attach explicit per-instance VLESS/Reality client dependencies.
    #[must_use]
    pub fn with_vless_client(mut self, vless_client: CoreVlessClientConfig) -> Self {
        self.vless_client = Some(vless_client);
        self
    }

    /// Select the same explicit execution policy as the injected-resolver
    /// builder. Native preparation precedes configured-DNS owner preparation.
    #[must_use]
    pub const fn with_socks_execution_mode(mut self, mode: CoreSocksExecutionMode) -> Self {
        self.socks_execution_mode = mode;
        self
    }

    /// Enable an instance-owned notification source using the same startup and
    /// shutdown ownership contract as `CoreInstanceBuilder`.
    #[must_use]
    pub fn with_network_notifications(
        mut self,
        source: Arc<dyn crate::NetworkChangeSource>,
    ) -> Self {
        self.platform = self
            .platform
            .with_network_authority(pending_network_authority());
        self.network_notifications = Some(source);
        self
    }

    /// Enable the built-in Windows OS notifications and fact collector.
    #[cfg(windows)]
    #[must_use]
    pub fn with_windows_network_notifications(self) -> Self {
        self.with_network_notifications(crate::WindowsNetworkSource::new())
    }

    /// Enable Windows self-built Wintun lifecycle management for native `tun` configs.
    #[cfg(all(windows, feature = "tun-tcp"))]
    #[must_use]
    pub fn with_windows_system_tun(mut self, options: crate::WindowsSystemTunOptions) -> Self {
        self.windows_tun = Some(options);
        self
    }

    /// Enable Linux TUN lifecycle management for native `tun` configs.
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    #[must_use]
    pub fn with_linux_system_tun(mut self, options: crate::LinuxSystemTunOptions) -> Self {
        self.linux_tun = Some(options);
        self
    }

    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    #[must_use]
    pub fn with_android_system_tun(mut self, options: crate::AndroidSystemTunOptions) -> Self {
        self.android_tun = Some(options);
        self
    }

    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    #[must_use]
    pub fn with_darwin_system_tun(mut self, options: crate::DarwinSystemTunOptions) -> Self {
        self.darwin_tun = Some(options);
        self
    }

    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    #[must_use]
    pub fn with_freebsd_system_tun(mut self, options: crate::FreeBsdSystemTunOptions) -> Self {
        self.freebsd_tun = Some(options);
        self
    }

    /// Builders represent the parsed lifecycle phase.
    #[must_use]
    pub const fn lifecycle_state(&self) -> CoreLifecycleState {
        CoreLifecycleState::Parsed
    }
}

impl<S> ConfiguredCoreInstanceBuilder<S>
where
    S: AddressSelector + Send + Sync + 'static,
{
    /// Close configured-DNS capabilities and the complete Core graph without
    /// starting the owner thread or opening a socket.
    ///
    /// # Errors
    ///
    /// Returns the first stable capability/reference/resource failure.
    pub fn prepare(self) -> Result<PreparedCorePlan, CorePrepareError> {
        let diagnostics = self.config.quic_capacity_diagnostics();
        let mut plan = self.prepare_inner()?;
        plan.quic_diagnostics = diagnostics;
        Ok(plan)
    }

    fn prepare_inner(mut self) -> Result<PreparedCorePlan, CorePrepareError> {
        crate::protocols_runtime_bridge::ensure_protocols_runtime_hooks_installed();
        let _budget_scope = crate::connection_budget::enter_resource_budget_scope(
            crate::connection_budget::current_or_new_resource_budgets(&self.config),
        );
        #[cfg(target_os = "linux")]
        validate_linux_netns_on_prepare(&self.config)?;
        #[cfg(all(windows, feature = "tun-tcp"))]
        if !self.config.tuns().is_empty()
            && let Some(windows_tun) = self.windows_tun.take()
        {
            return self.prepare_windows_tun(&windows_tun);
        }
        #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
        if !self.config.tuns().is_empty()
            && let Some(linux_tun) = self.linux_tun.take()
        {
            return self.prepare_linux_tun(&linux_tun);
        }
        #[cfg(all(target_os = "android", feature = "tun-tcp"))]
        if !self.config.tuns().is_empty()
            && let Some(android_tun) = self.android_tun.take()
        {
            return self.prepare_android_tun(&android_tun);
        }
        #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
        if !self.config.tuns().is_empty()
            && let Some(darwin_tun) = self.darwin_tun.take()
        {
            return self.prepare_darwin_tun(&darwin_tun);
        }
        #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
        if !self.config.tuns().is_empty()
            && let Some(freebsd_tun) = self.freebsd_tun.take()
        {
            return self.prepare_freebsd_tun(&freebsd_tun);
        }
        let live_reload = crate::live_reload::LiveReloadRegistry::new(self.config.trust())
            .map_err(CorePrepareError::TlsTrust)?;
        live_reload.set_ntp_enabled(self.config.ntp().enabled);
        live_reload.register_dns_plan(self.config.dns());
        let _live_scope = crate::live_reload::enter_prepare_scope(&live_reload);
        let source = self.network_notifications.take();
        let mut cert_manager =
            crate::cert_manager::PreparedCertificateManager::prepare_registry(&self.config, &live_reload)
                .map_err(|_| CorePrepareError::CertificateProvider {
                    reason: "certificate provider preparation failed",
                })?;
        self.prepare_without_notifications(&mut cert_manager)
            .map(|mut plan| {
                cert_manager.set_outbound_groups(plan.outbound_groups.as_ref());
                plan.acme_addrs = cert_manager.planned_challenge_addrs().to_vec().into_boxed_slice();
                plan.cert_manager = Some(cert_manager);
                plan.network_notifications = source;
                plan.shared.set_live_reload(live_reload);
                plan
            })
    }

    pub(super) fn prepare_without_notifications(
        self,
        cert_manager: &mut crate::cert_manager::PreparedCertificateManager,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        let Self {
            config,
            selector,
            platform,
            policy,
            vless_client,
            socks_execution_mode,
            network_notifications: _,
            #[cfg(all(windows, feature = "tun-tcp"))]
            windows_tun: _,
            #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
            linux_tun: _,
            #[cfg(all(target_os = "android", feature = "tun-tcp"))]
            android_tun: _,
            #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
            darwin_tun: _,
            #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
            freebsd_tun: _,
        } = self;
        let policy = policy.with_config_limits(&config);
        let socks_execution_mode = select_ws_execution(&config, socks_execution_mode, policy)?;
        let platform = prepare_outbound_socket_budget(&config, platform);
        if socks_execution_mode == CoreSocksExecutionMode::NativeVlessRawExperimental && needs_proxy_runtime(&config) {
            #[cfg(feature = "experimental-vless-raw-async")]
            return prepare_configured_raw_core_plan(
                config,
                selector,
                platform,
                policy,
                vless_client.as_ref(),
                Some(cert_manager),
            );
            #[cfg(not(feature = "experimental-vless-raw-async"))]
            {
                bind_cert_manager_network(
                    cert_manager,
                    &config,
                    &platform,
                    vless_client.as_ref(),
                    None,
                )?;
                return prepare_native_raw_core_plan(
                    config,
                    NativeNoDnsResolver,
                    selector,
                    platform,
                    policy,
                    vless_client.as_ref(),
                );
            }
        }
        if socks_execution_mode == CoreSocksExecutionMode::NativeVlessRawServerExperimental {
            return prepare_configured_vless_server_core_plan(
                &config,
                selector,
                platform,
                policy,
                Some(cert_manager),
            );
        }
        prepare_configured_inboundless_plan(config, platform, policy, vless_client, cert_manager)
    }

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
    fn into_system_tun_inputs(self) -> SystemTunPlanInputs<NativeNoDnsResolver, S> {
        SystemTunPlanInputs {
            config: self.config,
            resolver: NativeNoDnsResolver,
            selector: self.selector,
            platform: self.platform,
            policy: self.policy,
            vless_client: self.vless_client,
            network_notifications: self.network_notifications,
        }
    }

    #[cfg(all(windows, feature = "tun-tcp"))]
    pub(super) fn prepare_windows_tun(
        self,
        options: &crate::WindowsSystemTunOptions,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        prepare_windows_tun_plan(self.into_system_tun_inputs(), options)
    }

    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    pub(super) fn prepare_linux_tun(
        self,
        options: &crate::LinuxSystemTunOptions,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        prepare_linux_tun_plan(self.into_system_tun_inputs(), options)
    }

    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    pub(super) fn prepare_android_tun(
        self,
        options: &crate::AndroidSystemTunOptions,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        prepare_android_tun_plan(self.into_system_tun_inputs(), options)
    }

    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    pub(super) fn prepare_darwin_tun(
        self,
        options: &crate::DarwinSystemTunOptions,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        prepare_darwin_tun_plan(self.into_system_tun_inputs(), options)
    }

    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    pub(super) fn prepare_freebsd_tun(
        self,
        options: &crate::FreeBsdSystemTunOptions,
    ) -> Result<PreparedCorePlan, CorePrepareError> {
        prepare_freebsd_tun_plan(self.into_system_tun_inputs(), options)
    }
}

#[cfg(test)]
mod network_namespace_preparation_tests {
    use serde_json::json;
    use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

    use super::collect_referenced_netns;

    #[test]
    fn collect_referenced_netns_includes_wireguard_endpoints_and_dns_resolvers() {
        let cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "networkNamespaces": [
                    {"tag": "ns-wg", "type": "existing", "settings": {"path": "/run/netns/ns-wg"}},
                    {"tag": "ns-dns-remote", "type": "existing", "settings": {"path": "/run/netns/ns-dns-remote"}},
                    {"tag": "ns-dns-https", "type": "existing", "settings": {"path": "/run/netns/ns-dns-https"}}
                ]
            },
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18975},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "endpoints": [{
                "tag": "wg0",
                "type": "wireguard",
                "dial": {"netns": "ns-wg"},
                "settings": {
                    "privateKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "address": ["10.200.0.2/32"],
                    "peers": [{
                        "publicKey": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                        "endpoint": {"address": "203.0.113.55", "port": 51820},
                        "allowedIps": ["0.0.0.0/0"]
                    }]
                }
            }],
            "dns": {
                "resolvers": [
                    {
                        "tag": "r-udp",
                        "type": "udp",
                        "server": {"address": "1.1.1.1"},
                        "dial": {"netns": "ns-dns-remote"}
                    },
                    {
                        "tag": "r-https",
                        "type": "https",
                        "server": {"address": "1.0.0.1"},
                        "dial": {"netns": "ns-dns-https"}
                    }
                ],
                "rules": [
                    {"when": {"domain": ["doh.test"]}, "action": {"type": "route", "resolver": "r-https"}}
                ],
                "final": "r-udp"
            },
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json_for_platform(
            &cfg.to_string(),
            None,
            TunHostPlatform::Linux,
        )
        .unwrap();
        let refs = collect_referenced_netns(&plan);
        assert!(
            refs.contains(&"ns-wg"),
            "WireGuard endpoint dial.netns must be scanned during Linux prepare: {refs:?}"
        );
        assert!(
            refs.contains(&"ns-dns-remote"),
            "remote UDP DNS resolver dial.netns must be scanned during Linux prepare: {refs:?}"
        );
        assert!(
            refs.contains(&"ns-dns-https"),
            "remote DoH DNS resolver dial.netns must be scanned during Linux prepare: {refs:?}"
        );
    }
}
