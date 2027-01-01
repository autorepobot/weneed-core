// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::sync::{Arc, OnceLock};

use weneed_config_adapter::CoreConfigPlan;
use weneed_routing_core::{AddressSelector, DomainName, ResolveError, ResolveQuery, Resolver};

use crate::cert_manager::PreparedCertificateManagerRuntimeExt as _;
use crate::config_driven_dns::{
    configured_network_cancellation_bound, prepare_dns_plan_with_remote_and_quic_limits,
};
use crate::config_driven_dns::{ConfiguredNetworkParts, ConfiguredNetworkStartup};
use crate::core_host_raw_native::PreparedNativeRawCore;
use crate::dial_detour::PlatformNetworkDetourExt as _;
use crate::{
    ConfiguredDnsResolver, CoreHostPolicy, CoreVlessClientConfig, PlatformNetwork, PreparedDnsPlan,
    TcpDispatcherReport,
};

use super::plan_prepare::{NativeNoDnsResolver, validate_core_topology};
use super::plan_prepare::{
    CoreApiPlaneInputs, CoreApiPlaneParts, attach_api_ui_network,
    log_runtime_for_config, prepare_core_api_plane,
};
use super::shared::CoreShared;
use super::{
    CoreInstanceBuilder, CoreLifecycleState, CoreOwned, CorePrepareError,
    CoreStartFailure, PreparedCorePlan,
};

fn prepare_ntp_clock(config: &CoreConfigPlan) -> Arc<crate::ntp_sync::NtpClock> {
    let ntp_clock = crate::live_reload::current_registry().map_or_else(
        || Arc::new(crate::ntp_sync::NtpClock::new(config.ntp().enabled)),
        |reg| reg.ntp_clock(),
    );
    ntp_clock.set_enabled(config.ntp().enabled);
    ntp_clock
}

fn prepare_inboundless_health_check(
    config: &CoreConfigPlan,
    outbound_groups: &Arc<crate::OutboundGroupRegistry>,
    platform: &PlatformNetwork,
) -> Option<crate::outbound_group::PreparedHealthCheck> {
    outbound_groups.needs_health_check().then(|| {
        let empty_raw = std::collections::BTreeMap::new();
        crate::outbound_group::PreparedHealthCheck::from_config(
            config,
            crate::outbound_group::HealthCheckConfigInputs {
                registry: Arc::clone(outbound_groups),
                platform,
                live_reload: crate::live_reload::current_registry(),
                raw_endpoints: &empty_raw,
                resolution_backend: None,
                fallback_resolver: None,
                dns_slot: None,
            },
        )
    })
}

struct NativeRawNetworkInputs {
    backend: Option<crate::server_resolution::ServerResolutionBackend>,
    network_starter: Option<Box<ConfiguredCoreNetworkStarter>>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
}

pub(super) fn prepare_native_raw_core_plan<R, S>(
    config: CoreConfigPlan,
    resolver: R,
    selector: S,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    client: Option<&CoreVlessClientConfig>,
) -> Result<PreparedCorePlan, CorePrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    prepare_native_raw_core_plan_with_network(
        config,
        resolver,
        selector,
        platform,
        policy,
        client,
        NativeRawNetworkInputs {
            backend: None,
            network_starter: None,
            dns_slot: None,
        },
    )
}

fn prepare_native_raw_api_plane(
    native: &PreparedNativeRawCore,
    platform: &PlatformNetwork,
    client: Option<&CoreVlessClientConfig>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    outbound_groups: Option<&Arc<crate::OutboundGroupRegistry>>,
) -> Result<CoreApiPlaneParts, CorePrepareError> {
    let api_parts = prepare_core_api_plane(CoreApiPlaneInputs {
        config: native.config(),
        event_bus: native.event_bus(),
        stats: native.stats(),
        route_mode: Some(native.route_mode()),
        outbound_groups: outbound_groups.cloned(),
        ntp_clock: Some(native.ntp_clock()),
        live_reload: crate::live_reload::current_registry(),
        policy_enforcer: Some(native.policy_enforcer()),
        log_runtime: Some(native.log_runtime()),
        runtimes: native.account_runtimes(),
    })?;
    attach_api_ui_network(
        &api_parts.bridge,
        native.config(),
        platform,
        client,
        dns_slot,
        outbound_groups,
    )?;
    Ok(api_parts)
}

struct NativeRawPlanAssembly<'a> {
    native: PreparedNativeRawCore,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    client: Option<&'a CoreVlessClientConfig>,
    resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    configured_limits: weneed_config_adapter::GeneralLimits,
    network_starter: Option<Box<ConfiguredCoreNetworkStarter>>,
    rule_sets: Option<crate::rule_set_manager::PreparedRuleSets>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    state_plan: Option<weneed_config_adapter::NativeStatePlan>,
    ntp_sync: Option<crate::ntp_sync::PreparedNtpSync>,
    system_proxy: Option<weneed_config_adapter::NativeSystemProxyPlan>,
}

fn build_planned_bind_inventory(
    base: super::ReloadBindInventory,
    network_starter: Option<&ConfiguredCoreNetworkStarter>,
    config: &CoreConfigPlan,
) -> super::ReloadBindInventory {
    let mut inventory = base;
    if let Some(starter) = network_starter {
        inventory.extend_from_dns_planned(&starter.dns_ingress.planned_bind_endpoints());
    }
    inventory.extend_from_api_plan(config);
    inventory
}

fn assemble_native_raw_plan(a: NativeRawPlanAssembly<'_>) -> Result<PreparedCorePlan, CorePrepareError> {
    let NativeRawPlanAssembly {
        mut native,
        platform,
        policy,
        client,
        resource_budgets,
        configured_limits,
        mut network_starter,
        mut rule_sets,
        dns_slot,
        state_plan,
        ntp_sync,
        system_proxy,
    } = a;
    let outbound_groups = native.outbound_groups();
    if let Some(rs) = rule_sets.as_ref() {
        rs.bind_outbound_groups(outbound_groups.as_ref())
            .map_err(CorePrepareError::RuleSets)?;
    }
    if let Some(starter) = network_starter.as_mut() {
        starter.bind_outbound_groups(outbound_groups.as_ref())?;
        #[cfg(target_os = "linux")]
        starter.set_linux_netns_map(native.linux_netns_map());
    }
    let route_mode = native.route_mode();
    let log_runtime = native.log_runtime();
    let ntp_clock = native.ntp_clock();
    let ntp_sync = ntp_sync.map(|ntp| {
        ntp.with_clock_and_groups(Arc::clone(&ntp_clock), outbound_groups.clone())
            .with_log_runtime(Some(Arc::clone(&log_runtime)))
    });
    let health_check = native.take_health_check();
    if let Some(rs) = rule_sets.as_mut() {
        rs.attach_event_bus(native.event_bus());
    }
    let api_parts = prepare_native_raw_api_plane(
        &native,
        &platform,
        client,
        dns_slot.clone(),
        outbound_groups.as_ref(),
    )?;
    crate::rule_set_manager::attach_management(native.config(), rule_sets.as_ref(), &api_parts.bridge);
    let local_addrs = native.bind_addrs().to_vec().into_boxed_slice();
    let api_addrs = api_parts.server.listener_addrs().to_vec().into_boxed_slice();
    let bind_inventory = build_planned_bind_inventory(
        native.planned_reload_binds(),
        network_starter.as_deref(),
        native.config(),
    );
    let shared = Arc::new(
        CoreShared::new()
            .with_stats(native.stats())
            .with_event_bus(api_parts.event_bus)
            .with_resource_budgets(resource_budgets, configured_limits),
    );
    shared.install_outbound_groups(outbound_groups.clone());
    shared.install_ntp_clock(Some(Arc::clone(&ntp_clock)));
    shared.install_route_mode(Some(Arc::clone(&route_mode)));
    shared.install_api_bridge(Some(api_parts.bridge));
    shared.install_reverse_handoff(Some(native.reverse_handoff_handle()));
    shared.set_api_addrs(&api_addrs);
    let mut plan = PreparedCorePlan::new_empty(platform, policy, shared);
    plan.local_time = crate::local_timezone::PreparedLocalTime::prepare(native.config());
    plan.local_addrs = local_addrs;
    plan.api_addrs = api_addrs;
    plan.bind_inventory = bind_inventory;
    plan.network_starter = network_starter;
    plan.rule_sets = rule_sets;
    plan.dns_slot = dns_slot;
    plan.native_raw = Some(native);
    plan.state_plan = state_plan;
    plan.outbound_groups = outbound_groups;
    plan.health_check = health_check;
    plan.ntp_clock = Some(ntp_clock);
    plan.ntp_sync = ntp_sync;
    plan.route_mode = Some(route_mode);
    plan.log_runtime = Some(log_runtime);
    plan.api_server = Some(api_parts.server);
    plan.system_proxy = system_proxy;
    Ok(plan)
}

fn prepare_native_raw_core_plan_with_network<R, S>(
    config: CoreConfigPlan,
    resolver: R,
    selector: S,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    client: Option<&CoreVlessClientConfig>,
    network: NativeRawNetworkInputs,
) -> Result<PreparedCorePlan, CorePrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let NativeRawNetworkInputs {
        backend,
        network_starter,
        dns_slot,
    } = network;
    validate_core_topology(&config, policy)?;
    let platform = if platform.detour_hub().is_none() {
        platform.with_detour_hub(Some(crate::dial_detour::DetourHub::new()))
    } else {
        platform
    };
    let resource_budgets = crate::connection_budget::current_or_new_resource_budgets(&config);
    let _budget_scope =
        crate::connection_budget::enter_resource_budget_scope(Arc::clone(&resource_budgets));
    let configured_limits = config.limits();
    let rule_sets = crate::rule_set_manager::PreparedRuleSets::from_config(
        &config,
        &platform,
        client,
        dns_slot.clone(),
    )
    .map_err(CorePrepareError::RuleSets)?;
    // An injected resolver must not silently replace explicitly configured DNS.
    let dns = prepare_dns_plan_with_remote_and_quic_limits(
        config.dns(),
        config.quic(),
        config.quic_limits(),
    )
    .map_err(CorePrepareError::ConfiguredDns)?;
    if backend.is_none() && dns.is_explicit_effective() {
        return Err(CorePrepareError::ConfiguredDnsOwnerRequired);
    }
    let state_plan = config.state().cloned();
    let system_proxy = config.system_proxy().cloned();
    let ntp_sync = crate::ntp_sync::PreparedNtpSync::from_config(
        &config,
        Arc::new(crate::ntp_sync::NtpClock::new(false)),
        None,
        &platform,
        None,
        dns_slot.clone(),
    );
    let native = if let Some(backend) = backend {
        PreparedNativeRawCore::prepare_with_resolution_backend(
            config,
            resolver,
            selector,
            platform.clone(),
            policy,
            client,
            Some(backend),
        )
    } else {
        PreparedNativeRawCore::prepare(config, resolver, selector, platform.clone(), policy, client)
    }
    .map_err(CorePrepareError::NativeRawSocks)?;
    assemble_native_raw_plan(NativeRawPlanAssembly {
        native,
        platform,
        policy,
        client,
        resource_budgets,
        configured_limits,
        network_starter,
        rule_sets,
        dns_slot,
        state_plan,
        ntp_sync,
        system_proxy,
    })
}

pub(super) fn prepare_configured_raw_core_plan<S: AddressSelector + Send + Sync + 'static>(
    config: CoreConfigPlan,
    selector: S,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    client: Option<&CoreVlessClientConfig>,
    cert_manager: Option<&mut crate::cert_manager::PreparedCertificateManager>,
) -> Result<PreparedCorePlan, CorePrepareError> {
    let platform = if platform.detour_hub().is_none() {
        platform.with_detour_hub(Some(crate::dial_detour::DetourHub::new()))
    } else {
        platform
    };
    let mut dns = prepare_dns_plan_with_remote_and_quic_limits(
        config.dns(),
        config.quic(),
        config.quic_limits(),
    )
        .map_err(CorePrepareError::ConfiguredDns)?;
    let resolver = DeferredConfiguredResolver::new();
    let slot = Arc::clone(&resolver.slot);
    dns.attach_remote_dispatcher_for_config(&config, &platform, Some(&slot), None)
        .map_err(CorePrepareError::ConfiguredDns)?;
    if !dns.is_effective() {
        if let Some(cm) = cert_manager {
            cm.bind_network(&config, &platform, client, None)
                .map_err(|_| CorePrepareError::CertificateProvider {
                    reason: "certificate provider outbound detour binding failed",
                })?;
        }
        return prepare_native_raw_core_plan(
            config,
            NativeNoDnsResolver,
            selector,
            platform,
            policy,
            client,
        );
    }
    if configured_network_cancellation_bound() > policy.listener().shutdown_timeout() {
        return Err(CorePrepareError::ConfiguredDnsCancellationExceedsListener);
    }
    platform
        .validate_coverage(&dns.required_platform_purposes())
        .map_err(CorePrepareError::ConfiguredDnsPlatformCoverage)?;
    if let Some(cm) = cert_manager {
        cm.bind_network(&config, &platform, client, Some(Arc::clone(&slot)))
            .map_err(|_| CorePrepareError::CertificateProvider {
                reason: "certificate provider outbound detour binding failed",
            })?;
    }
    let backend = crate::server_resolution::ServerResolutionBackend::configured(Arc::clone(&slot));
    let starter = Box::new(ConfiguredCoreNetworkStarter::new(
        dns,
        Arc::clone(&slot),
        &config,
        &platform,
        policy,
    )?);
    prepare_native_raw_core_plan_with_network(
        config,
        resolver,
        selector,
        platform,
        policy,
        client,
        NativeRawNetworkInputs {
            backend: Some(backend),
            network_starter: Some(starter),
            dns_slot: Some(slot),
        },
    )
}

pub(super) struct InboundlessCorePlanInputs {
    pub(super) config: CoreConfigPlan,
    pub(super) platform: PlatformNetwork,
    pub(super) policy: CoreHostPolicy,
    pub(super) vless_client: Option<CoreVlessClientConfig>,
    pub(super) network_starter: Option<Box<ConfiguredCoreNetworkStarter>>,
    pub(super) dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
}

// DNS and API listeners do not need a proxy accept loop or authentication workers.
pub(super) fn prepare_inboundless_core_plan(
    inputs: InboundlessCorePlanInputs,
) -> Result<PreparedCorePlan, CorePrepareError> {
    let InboundlessCorePlanInputs {
        config,
        platform,
        policy,
        vless_client,
        network_starter,
        dns_slot,
    } = inputs;
    let resource_budgets = crate::connection_budget::current_or_new_resource_budgets(&config);
    let _budget_scope =
        crate::connection_budget::enter_resource_budget_scope(Arc::clone(&resource_budgets));
    let configured_limits = config.limits();
    let mut rule_sets = crate::rule_set_manager::PreparedRuleSets::from_config(
        &config,
        &platform,
        vless_client.as_ref(),
        dns_slot.clone(),
    )
    .map_err(CorePrepareError::RuleSets)?;
    let stats = Arc::new(crate::stats_runtime::StatsCollector::from_plan(config.stats()));
    let route_mode = Arc::new(crate::RouteModeController::from_config(&config));
    let log_runtime = log_runtime_for_config(&config);
    let outbound_groups = crate::OutboundGroupRegistry::for_plan(&config);
    if let Some(rs) = rule_sets.as_ref() {
        rs.bind_outbound_groups(outbound_groups.as_ref())
            .map_err(CorePrepareError::RuleSets)?;
    }
    if let Some(starter) = &network_starter {
        starter.bind_outbound_groups(outbound_groups.as_ref())?;
    }
    let ntp_clock = prepare_ntp_clock(&config);
    let ntp_sync = crate::ntp_sync::PreparedNtpSync::from_config(
        &config,
        Arc::clone(&ntp_clock),
        outbound_groups.clone(),
        &platform,
        None,
        dns_slot.clone(),
    )
    .map(|p| p.with_log_runtime(Some(Arc::clone(&log_runtime))));
    let health_check = outbound_groups
        .as_ref()
        .and_then(|og| prepare_inboundless_health_check(&config, og, &platform));
    let api_parts = prepare_core_api_plane(CoreApiPlaneInputs {
        config: &config,
        event_bus: crate::api_runtime::event_bus_for_config(&config),
        stats: Arc::clone(&stats),
        route_mode: Some(Arc::clone(&route_mode)),
        outbound_groups: outbound_groups.clone(),
        ntp_clock: Some(Arc::clone(&ntp_clock)),
        live_reload: crate::live_reload::current_registry(),
        policy_enforcer: None,
        log_runtime: Some(Arc::clone(&log_runtime)),
        runtimes: crate::inbound_accounts::InboundAccountRuntimes::default(),
    })?;
    crate::rule_set_manager::attach_management(&config, rule_sets.as_ref(), &api_parts.bridge);
    if let Some(rs) = rule_sets.as_mut() {
        rs.attach_event_bus(Arc::clone(&api_parts.event_bus));
    }
    attach_api_ui_network(
        &api_parts.bridge,
        &config,
        &platform,
        vless_client.as_ref(),
        dns_slot.clone(),
        outbound_groups.as_ref(),
    )?;
    let api_addrs = api_parts.server.listener_addrs().to_vec().into_boxed_slice();
    let bind_inventory = build_planned_bind_inventory(
        super::ReloadBindInventory::default(),
        network_starter.as_deref(),
        &config,
    );
    let shared = Arc::new(
        CoreShared::new()
            .with_stats(stats)
            .with_event_bus(api_parts.event_bus)
            .with_resource_budgets(resource_budgets, configured_limits),
    );
    shared.install_outbound_groups(outbound_groups.clone());
    shared.install_ntp_clock(Some(Arc::clone(&ntp_clock)));
    shared.install_route_mode(Some(Arc::clone(&route_mode)));
    shared.install_api_bridge(Some(api_parts.bridge));
    shared.set_api_addrs(&api_addrs);
    let mut plan = PreparedCorePlan::new_empty(platform, policy, shared);
    plan.local_time = crate::local_timezone::PreparedLocalTime::prepare(&config);
    plan.api_addrs = api_addrs;
    plan.bind_inventory = bind_inventory;
    plan.network_starter = network_starter;
    plan.rule_sets = rule_sets;
    plan.dns_slot = dns_slot;
    plan.state_plan = config.state().cloned();
    plan.outbound_groups = outbound_groups;
    plan.health_check = health_check;
    plan.ntp_clock = Some(ntp_clock);
    plan.ntp_sync = ntp_sync;
    plan.route_mode = Some(route_mode);
    plan.log_runtime = Some(log_runtime);
    plan.api_server = Some(api_parts.server);
    plan.system_proxy = config.system_proxy().cloned();
    Ok(plan)
}

impl<R, S> fmt::Debug for CoreInstanceBuilder<R, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoreInstanceBuilder")
            .field("state", &CoreLifecycleState::Parsed)
            .field("inbound_count", &self.config.inbounds().len())
            .field("outbound_count", &self.config.outbounds().len())
            .finish_non_exhaustive()
    }
}

pub(super) fn validate_inbound_tags(config: &CoreConfigPlan) -> Result<(), CorePrepareError> {
    for (inbound_index, inbound) in config.inbounds().iter().enumerate() {
        if inbound.tag().is_empty() {
            return Err(CorePrepareError::EmptyInboundTag { inbound_index });
        }
        if let Some(first_index) = config
            .inbounds()
            .iter()
            .take(inbound_index)
            .position(|candidate| candidate.tag() == inbound.tag())
        {
            return Err(CorePrepareError::DuplicateInboundTag {
                first_index,
                duplicate_index: inbound_index,
            });
        }
    }
    Ok(())
}

#[derive(Clone)]
pub(super) struct DeferredConfiguredResolver {
    pub(super) slot: Arc<OnceLock<ConfiguredDnsResolver>>,
}

impl DeferredConfiguredResolver {
    pub(super) fn new() -> Self {
        Self {
            slot: Arc::new(OnceLock::new()),
        }
    }

    pub(super) fn ready(&self) -> Result<&ConfiguredDnsResolver, ResolveError> {
        self.slot
            .get()
            .ok_or_else(|| ResolveError::failed("configured Core resolver is unavailable"))
    }
}

impl Resolver for DeferredConfiguredResolver {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        self.ready()?.lookup(domain, query)
    }

    fn lookup_named(
        &self,
        resolver: weneed_routing_core::DnsResolverId,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        self.ready()?.lookup_named(resolver, domain, query)
    }

    fn lookup_with_options(
        &self,
        resolver: Option<weneed_routing_core::DnsResolverId>,
        domain: &DomainName,
        query: ResolveQuery,
        options: weneed_routing_core::DnsQueryOptions,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        self.ready()?.lookup_with_options(resolver, domain, query, options)
    }
}

pub(super) struct ConfiguredCoreNetworkStarter {
    pub(super) plan: PreparedDnsPlan,
    pub(super) resolver: Arc<OnceLock<ConfiguredDnsResolver>>,
    pub(super) dns_ingress: crate::dns_inbound::PreparedDnsIngress,
    pub(super) escape_platform: PlatformNetwork,
}

impl ConfiguredCoreNetworkStarter {
    pub(super) fn new(
        plan: PreparedDnsPlan,
        resolver: Arc<OnceLock<ConfiguredDnsResolver>>,
        config: &CoreConfigPlan,
        platform: &PlatformNetwork,
        policy: CoreHostPolicy,
    ) -> Result<Self, CorePrepareError> {
        let dns_ingress = crate::dns_inbound::PreparedDnsIngress::new_with_policy_and_quic(
            config.dns_inbounds(),
            policy.listener(),
            plan.query_timeout(),
            config.quic(),
            Some(config.connection_policy()),
        )?;
        #[cfg(target_os = "linux")]
        let dns_ingress = {
            let needs_netns = config.dns_inbounds().iter().any(|plan| {
                plan.tcp().iter().any(|s| s.options.netns.is_some())
                    || plan.udp().iter().any(|s| s.options.netns.is_some())
                    || plan.host_selections().iter().any(|hs| hs.options.netns.is_some())
                    || plan
                        .unix_listeners()
                        .iter()
                        .any(|u| u.options().netns.is_some())
            });
            if let Some(scoped) = crate::netns_runtime::current_linux_netns_map() {
                dns_ingress.with_linux_netns_map(Some(scoped), false)
            } else if needs_netns {
                let map = crate::netns_runtime::LinuxNetnsMap::from_config(config)
                    .map_err(|err| CorePrepareError::NetworkNamespace(err.0))?;
                dns_ingress.with_linux_netns_map(Some(map), true)
            } else {
                dns_ingress
            }
        };
        let escape_platform = crate::outbound_group::build_internal_escape_platform(config, platform);
        Ok(Self {
            plan,
            resolver,
            dns_ingress,
            escape_platform,
        })
    }

    fn bind_outbound_groups(
        &self,
        groups: Option<&Arc<crate::OutboundGroupRegistry>>,
    ) -> Result<(), CorePrepareError> {
        self.plan
            .bind_detour_groups(crate::outbound_group::detour_selector(groups))
            .map_err(CorePrepareError::ConfiguredDns)
    }

    #[cfg(target_os = "linux")]
    fn set_linux_netns_map(&mut self, map: crate::netns_runtime::LinuxNetnsMap) {
        self.dns_ingress.set_linux_netns_map(map, false);
    }

    pub(super) fn start(
        self,
        startup: ConfiguredNetworkStartup,
        shared: &CoreShared,
        owned: &mut CoreOwned,
    ) -> Result<(), CoreStartFailure> {
        if shared.cancellation.is_cancelled() {
            return Err(CoreStartFailure::Cancelled);
        }
        let parts = startup.start()
            .map_err(|source| CoreStartFailure::ConfiguredNetwork { source })?;
        let ConfiguredNetworkParts {
            resolver,
            dialer,
            owner,
            ..
        } = parts;
        drop(dialer);
        if let Some(log) = shared.log_runtime() {
            owner.set_log_runtime(log);
        }
        let cancellation = owner.cancellation_handle();
        let observer = owner.observer();
        if let Some(bridge) = shared.api_bridge() {
            bridge.set_dns_observer(observer);
        }
        owned.configured_network = Some(owner);
        shared.install_fake_ip_registry(resolver.fake_ip_registry().cloned());
        shared.install_network_cancellation(&cancellation, owned.shutdown_timeout);
        if self.resolver.set(resolver.clone()).is_err() {
            return Err(CoreStartFailure::ConfiguredResolverInstall);
        }
        if let Some(live_reload) = shared.live_reload() {
            live_reload.set_ech_dns_backend(Arc::new(resolver.clone()));
        }
        if shared.cancellation.is_cancelled() {
            return Err(CoreStartFailure::Cancelled);
        }
        if !self.dns_ingress.is_empty() {
            let dns_owner = self
                .dns_ingress
                .start(
                    &resolver,
                    owned.platform.network_authority(),
                    shared.service_cancellation.clone(),
                )
                .map_err(|error| CoreStartFailure::DnsListener { kind: error.kind() })?;
            shared.listeners.register(dns_owner.accept_stop_signal());
            owned.dns_ingress = Some(dns_owner);
        }
        Ok(())
    }
}

pub(super) trait DispatcherReportSource: Send + Sync {
    fn report(&self) -> TcpDispatcherReport;
}





pub(super) struct NativeRawCoreDispatcherReportSource(pub(super) Arc<crate::tcp_dispatcher::DispatcherCounters>);

impl DispatcherReportSource for NativeRawCoreDispatcherReportSource {
    fn report(&self) -> TcpDispatcherReport {
        self.0.snapshot()
    }
}

pub(super) struct EmptyCoreDispatcherReportSource;

impl DispatcherReportSource for EmptyCoreDispatcherReportSource {
    fn report(&self) -> TcpDispatcherReport {
        TcpDispatcherReport::default()
    }
}
