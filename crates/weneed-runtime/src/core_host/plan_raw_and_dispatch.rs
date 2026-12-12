// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use weneed_config_adapter::CoreConfigPlan;
use weneed_routing_core::{AddressSelector, DomainName, ResolveError, ResolveQuery, Resolver};

#[cfg(feature = "experimental-vless-raw-async")]
use crate::cert_manager::PreparedCertificateManagerRuntimeExt as _;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::config_driven_dns::{
    configured_network_cancellation_bound, prepare_dns_plan_with_remote_and_quic_limits,
};
use crate::config_driven_dns::{ConfiguredNetworkParts, spawn_configured_network_with_platform};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::core_host_raw_native::PreparedNativeRawCore;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::core_host_raw_server::CoreVlessServerPrepareError;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::dial_detour::PlatformNetworkDetourExt as _;
use crate::{
    ConfiguredDnsResolver, CoreHostPolicy, CoreVlessClientConfig, PlatformNetwork, PreparedDnsPlan,
    PreparedSocksListener, SocksSessionDispatcher, TcpDispatcher, TcpDispatcherReport,
    prepare_socks_listener,
};

#[cfg(feature = "experimental-vless-raw-async")]
use super::plan_prepare::{NativeNoDnsResolver, validate_core_topology};
use super::plan_prepare::{
    CoreApiInboundRuntimes, CoreApiPlaneInputs, CoreApiPlaneParts, attach_api_ui_network,
    log_runtime_for_config, prepare_core_api_plane,
};
use super::prepared_plan::PreparedSyncListeners;
use super::shared::CoreShared;
use super::{
    CoreInstanceBuilder, CoreLifecycleState, CoreOwned, CorePrepareError, CoreSocksExecutionMode,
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

fn prepare_sync_health_check(
    config: &CoreConfigPlan,
    outbound_groups: &Arc<crate::OutboundGroupRegistry>,
    platform: &PlatformNetwork,
    resolver: Option<Arc<dyn weneed_routing_core::Resolver + Send + Sync>>,
) -> Option<crate::outbound_group::PreparedHealthCheck> {
    outbound_groups.needs_health_check().then(|| {
        #[cfg(feature = "experimental-vless-raw-async")]
        let empty_raw = std::collections::BTreeMap::new();
        crate::outbound_group::PreparedHealthCheck::from_config(
            config,
            crate::outbound_group::HealthCheckConfigInputs {
                registry: Arc::clone(outbound_groups),
                platform,
                live_reload: crate::live_reload::current_registry(),
                #[cfg(feature = "experimental-vless-raw-async")]
                raw_endpoints: &empty_raw,
                #[cfg(feature = "experimental-vless-raw-async")]
                resolution_backend: None,
                fallback_resolver: resolver,
                dns_slot: None,
            },
        )
    })
}

#[cfg(not(feature = "experimental-vless-raw-async"))]
pub(super) fn prepare_native_raw_core_plan<R, S>(
    _config: CoreConfigPlan,
    _resolver: R,
    _selector: S,
    _platform: PlatformNetwork,
    _policy: CoreHostPolicy,
    _client: Option<&CoreVlessClientConfig>,
) -> Result<PreparedCorePlan, CorePrepareError> {
    Err(CorePrepareError::NativeRawSocksFeatureUnavailable)
}
#[cfg(not(feature = "experimental-vless-raw-async"))]
pub(super) fn prepare_native_vless_server_core_plan<R, S>(
    _config: &CoreConfigPlan,
    _resolver: R,
    _selector: S,
    _platform: PlatformNetwork,
    _policy: CoreHostPolicy,
) -> Result<PreparedCorePlan, CorePrepareError> {
    Err(CorePrepareError::NativeVlessServerFeatureUnavailable)
}
#[cfg(feature = "experimental-vless-raw-async")]
pub(super) fn prepare_native_vless_server_core_plan<R, S>(
    config: &CoreConfigPlan,
    resolver: R,
    selector: S,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
) -> Result<PreparedCorePlan, CorePrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    validate_server_core_network(config, &platform, policy)?;
    let _dns = prepare_dns_plan_with_remote_and_quic_limits(
        config.dns(),
        config.quic(),
        config.quic_limits(),
    )
        .map_err(CorePrepareError::ConfiguredDns)?;
    if config
        .dns()
        .is_some_and(weneed_config_adapter::DnsPlan::is_explicit_config)
    {
        return Err(CorePrepareError::ConfiguredDnsOwnerRequired);
    }
    let backend = crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(resolver));
    prepare_server_core_with_backend(config, backend, selector, platform, policy, None, None)
}

#[cfg(not(feature = "experimental-vless-raw-async"))]
pub(super) fn prepare_configured_vless_server_core_plan<S>(
    _config: &CoreConfigPlan,
    _selector: S,
    _platform: PlatformNetwork,
    _policy: CoreHostPolicy,
    _cert_manager: Option<&mut crate::cert_manager::PreparedCertificateManager>,
) -> Result<PreparedCorePlan, CorePrepareError> {
    Err(CorePrepareError::NativeVlessServerFeatureUnavailable)
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) fn prepare_configured_vless_server_core_plan<S: AddressSelector + Send + Sync + 'static>(
    config: &CoreConfigPlan,
    selector: S,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    cert_manager: Option<&mut crate::cert_manager::PreparedCertificateManager>,
) -> Result<PreparedCorePlan, CorePrepareError> {
    if config.dns().is_none() {
        if let Some(cm) = cert_manager {
            cm.bind_network(config, &platform, None, None, None)
                .map_err(|_| CorePrepareError::CertificateProvider {
                    reason: "certificate provider outbound detour binding failed",
                })?;
        }
        return prepare_native_vless_server_core_plan(
            config,
            NativeNoDnsResolver,
            selector,
            platform,
            policy,
        );
    }
    validate_server_core_network(config, &platform, policy)?;
    let mut plan = prepare_dns_plan_with_remote_and_quic_limits(
        config.dns(),
        config.quic(),
        config.quic_limits(),
    )
        .map_err(CorePrepareError::ConfiguredDns)?;
    let slot = Arc::new(OnceLock::new());
    plan.attach_remote_dispatcher_for_config(config, &platform, Some(&slot), None)
        .map_err(CorePrepareError::ConfiguredDns)?;
    if !plan.is_effective() {
        return Err(CorePrepareError::ConfiguredDnsNotEffective);
    }
    if configured_network_cancellation_bound() > policy.listener().shutdown_timeout() {
        return Err(CorePrepareError::ConfiguredDnsCancellationExceedsListener);
    }
    platform
        .validate_coverage(&plan.required_platform_purposes())
        .map_err(CorePrepareError::ConfiguredDnsPlatformCoverage)?;
    if let Some(cm) = cert_manager {
        cm.bind_network(config, &platform, None, Some(Arc::clone(&slot)), None)
            .map_err(|_| CorePrepareError::CertificateProvider {
                reason: "certificate provider outbound detour binding failed",
            })?;
    }
    let backend = crate::server_resolution::ServerResolutionBackend::configured(Arc::clone(&slot));
    let starter = Box::new(ConfiguredCoreNetworkStarter::new(
        plan,
        Arc::clone(&slot),
        config,
        &platform,
        policy,
    )?);
    prepare_server_core_with_backend(
        config,
        backend,
        selector,
        platform,
        policy,
        Some(starter),
        Some(slot),
    )
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) fn validate_server_core_network(
    config: &CoreConfigPlan,
    platform: &PlatformNetwork,
    policy: CoreHostPolicy,
) -> Result<(), CorePrepareError> {
    // The explicit topology rule fires before the generic SOCKS-shaped
    // topology bound so mixed client/server configurations get the typed
    // server-mode rejection.
    let supports_group = config.inbounds().iter().any(|inbound| {
        inbound.stream().is_some_and(|stream| {
            cfg!(feature = "transport-ws")
                && stream.network() == weneed_config_adapter::StreamNetwork::Ws
                || cfg!(feature = "transport-grpc")
                    && stream.network() == weneed_config_adapter::StreamNetwork::Grpc
                || cfg!(feature = "transport-httpupgrade")
                    && stream.network() == weneed_config_adapter::StreamNetwork::HttpUpgrade
                || cfg!(feature = "transport-legacy-http") && stream.network().is_legacy_http()
                || cfg!(feature = "transport-mkcp") && stream.mkcp().is_some()
                || cfg!(feature = "transport-xhttp") && stream.xhttp().is_some()
                || cfg!(feature = "transport-quic") && stream.quic().is_some()
        })
    });
    if config.inbounds().len() != 1 && !supports_group {
        return Err(CorePrepareError::NativeVlessServer(
            CoreVlessServerPrepareError::InboundCount {
                count: config.inbounds().len(),
            },
        ));
    }
    validate_core_topology(config, policy)?;
    platform
        .validate_coverage(&[crate::PlatformNetworkPurpose::FreedomTcp])
        .map_err(|_| {
            CorePrepareError::NativeVlessServer(CoreVlessServerPrepareError::PlatformCoverage)
        })?;
    if config.inbounds().iter().any(|inbound| {
        inbound
            .stream()
            .is_some_and(|stream| stream.network().is_legacy_http() || stream.xhttp().is_some())
    }) {
        platform
            .validate_coverage(&[crate::PlatformNetworkPurpose::FreedomUdp])
            .map_err(|_| {
                CorePrepareError::NativeVlessServer(CoreVlessServerPrepareError::PlatformCoverage)
            })?;
    }
    if config.inbounds().iter().any(|inbound| {
        matches!(
            inbound
                .stream()
                .map(weneed_config_adapter::StreamPlan::security),
            Some(weneed_config_adapter::StreamSecurityPlan::Reality(_))
        )
    }) {
        platform
            .validate_coverage(&[crate::PlatformNetworkPurpose::RealityTcp])
            .map_err(|_| {
                CorePrepareError::NativeVlessServer(CoreVlessServerPrepareError::PlatformCoverage)
            })?;
    }
    Ok(())
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) fn prepare_server_core_with_backend<S: AddressSelector + Send + Sync + 'static>(
    config: &CoreConfigPlan,
    backend: crate::server_resolution::ServerResolutionBackend,
    selector: S,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    network_starter: Option<Box<dyn CoreNetworkStarter>>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
) -> Result<PreparedCorePlan, CorePrepareError> {
    let resource_budgets = crate::connection_budget::current_or_new_resource_budgets(config);
    let _budget_scope =
        crate::connection_budget::enter_resource_budget_scope(Arc::clone(&resource_budgets));
    let mut rule_sets = crate::rule_set_manager::PreparedRuleSets::from_config(
        config,
        &platform,
        None,
        dns_slot.clone(),
    )
    .map_err(CorePrepareError::RuleSets)?;
    let ntp_clock = prepare_ntp_clock(config);
    let policy_enforcer = Arc::new(crate::PolicyEnforcer::new(
        config.connection_policy().clone(),
        Arc::clone(&ntp_clock),
    ));
    let log_runtime = log_runtime_for_config(config);
    let ntp_sync = crate::ntp_sync::PreparedNtpSync::from_config(
        config,
        Arc::clone(&ntp_clock),
        None,
        &platform,
        None,
        dns_slot.clone(),
    )
    .map(|p| p.with_log_runtime(Some(Arc::clone(&log_runtime))));
    let stats = Arc::new(crate::stats_runtime::StatsCollector::from_plan(config.stats()));
    let route_mode = Arc::new(crate::RouteModeController::from_config(config));
    let event_bus = crate::api_runtime::current_or_new_event_bus();
    if let Some(rs) = rule_sets.as_mut() {
        rs.attach_event_bus(Arc::clone(&event_bus));
    }
    let network = Arc::new(
        crate::server_network::ServerNetwork::new(
            backend,
            crate::outbound_group::build_internal_escape_platform(config, &platform),
            policy.listener().session().establishment_timeout(),
            policy.connect_poll_interval(),
        )
        .with_stream_budget(resource_budgets.streams.clone())
        .with_resource_budgets(Arc::clone(&resource_budgets))
        .with_policy_enforcer(Arc::clone(&policy_enforcer))
        .with_stats(Arc::clone(&stats) as crate::stats_runtime::DynStatsCollector)
        .with_log_runtime(Arc::clone(&log_runtime))
        .with_event_bus(Arc::clone(&event_bus)),
    );
    let prepared = crate::core_host_raw_server::prepare_vless_server_core(
        config,
        NativeNoDnsResolver,
        selector,
        policy,
        Arc::clone(&network),
    )
    .map_err(CorePrepareError::NativeVlessServer)?;
    let api_parts = prepare_core_api_plane(CoreApiPlaneInputs {
        config,
        event_bus,
        stats: Arc::clone(&stats),
        route_mode: Some(Arc::clone(&route_mode)),
        outbound_groups: None,
        ntp_clock: Some(Arc::clone(&ntp_clock)),
        live_reload: crate::live_reload::current_registry(),
        policy_enforcer: Some(policy_enforcer),
        log_runtime: Some(Arc::clone(&log_runtime)),
        runtimes: CoreApiInboundRuntimes {
            vless: network.vless_inbounds_snapshot(),
            ..CoreApiInboundRuntimes::default()
        },
    })?;
    attach_api_ui_network(&api_parts.bridge, config, &platform, None, dns_slot.clone(), None)?;
    let local_addrs = prepared.local_addrs();
    let api_addrs = api_parts.server.listener_addrs().to_vec().into_boxed_slice();
    let shared = Arc::new(
        CoreShared::new(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
            .with_stats(stats)
            .with_event_bus(api_parts.event_bus)
            .with_resource_budgets(resource_budgets, config.limits()),
    );
    shared.install_ntp_clock(Some(Arc::clone(&ntp_clock)));
    shared.install_route_mode(Some(Arc::clone(&route_mode)));
    shared.install_api_bridge(Some(api_parts.bridge));
    shared.set_api_addrs(&api_addrs);
    let mut plan = PreparedCorePlan::new_empty(platform, policy, shared);
    (plan.local_addrs, plan.api_addrs, plan.network_starter, plan.rule_sets, plan.dns_slot) =
        (local_addrs, api_addrs, network_starter, rule_sets, dns_slot);
    (plan.native_vless_server, plan.state_plan, plan.ntp_clock, plan.ntp_sync) =
        (Some(prepared), config.state().cloned(), Some(ntp_clock), ntp_sync);
    (plan.route_mode, plan.log_runtime, plan.api_server, plan.system_proxy) = (
        Some(route_mode),
        Some(log_runtime),
        Some(api_parts.server),
        config.system_proxy().cloned(),
    );
    Ok(plan)
}
#[cfg(feature = "experimental-vless-raw-async")]
struct NativeRawNetworkInputs {
    backend: Option<crate::server_resolution::ServerResolutionBackend>,
    network_starter: Option<Box<dyn CoreNetworkStarter>>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
}

#[cfg(feature = "experimental-vless-raw-async")]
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

#[cfg(feature = "experimental-vless-raw-async")]
fn prepare_native_raw_api_plane(
    native: &PreparedNativeRawCore,
    platform: &PlatformNetwork,
    client: Option<&CoreVlessClientConfig>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    outbound_groups: &Arc<crate::OutboundGroupRegistry>,
) -> Result<CoreApiPlaneParts, CorePrepareError> {
    let api_parts = prepare_core_api_plane(CoreApiPlaneInputs {
        config: native.config(),
        event_bus: native.event_bus(),
        stats: native.stats(),
        route_mode: Some(native.route_mode()),
        outbound_groups: Some(Arc::clone(outbound_groups)),
        ntp_clock: Some(native.ntp_clock()),
        live_reload: crate::live_reload::current_registry(),
        policy_enforcer: Some(native.policy_enforcer()),
        log_runtime: Some(native.log_runtime()),
        runtimes: CoreApiInboundRuntimes {
            vless: native.vless_inbounds_snapshot(),
            anytls: native.anytls_inbounds_snapshot(),
            hysteria2: native.hysteria2_inbounds_snapshot(),
            hysteria_realm: native.hysteria_realm_inbounds_snapshot(),
            trojan: native.trojan_inbounds_snapshot(),
            vmess: native.vmess_inbounds_snapshot(),
            shadowsocks: native.shadowsocks_inbounds_snapshot(),
            tuic: native.tuic_inbounds_snapshot(),
            wireguard_endpoints: native.wireguard_endpoints_snapshot(),
        },
    })?;
    attach_api_ui_network(
        &api_parts.bridge,
        native.config(),
        platform,
        client,
        dns_slot,
        Some(outbound_groups),
    )?;
    Ok(api_parts)
}

#[cfg(feature = "experimental-vless-raw-async")]
struct NativeRawPlanAssembly<'a> {
    native: PreparedNativeRawCore,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    client: Option<&'a CoreVlessClientConfig>,
    resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    configured_limits: weneed_config_adapter::GeneralLimits,
    network_starter: Option<Box<dyn CoreNetworkStarter>>,
    rule_sets: Option<crate::rule_set_manager::PreparedRuleSets>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    state_plan: Option<weneed_config_adapter::NativeStatePlan>,
    ntp_sync: Option<crate::ntp_sync::PreparedNtpSync>,
    system_proxy: Option<weneed_config_adapter::NativeSystemProxyPlan>,
}

#[cfg(feature = "experimental-vless-raw-async")]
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
        rs.set_outbound_groups(Arc::clone(&outbound_groups));
    }
    if let Some(starter) = network_starter.as_mut() {
        starter.set_outbound_groups(&outbound_groups);
        #[cfg(target_os = "linux")]
        starter.set_linux_netns_map(native.linux_netns_map());
    }
    let route_mode = native.route_mode();
    let log_runtime = native.log_runtime();
    let ntp_clock = native.ntp_clock();
    let ntp_sync = ntp_sync.map(|ntp| {
        ntp.with_clock_and_groups(Arc::clone(&ntp_clock), Some(Arc::clone(&outbound_groups)))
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
        &outbound_groups,
    )?;
    let local_addrs = native.bind_addrs().to_vec().into_boxed_slice();
    let api_addrs = api_parts.server.listener_addrs().to_vec().into_boxed_slice();
    let shared = Arc::new(
        CoreShared::new(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .with_stats(native.stats())
            .with_event_bus(api_parts.event_bus)
            .with_resource_budgets(resource_budgets, configured_limits),
    );
    shared.install_outbound_groups(Some(Arc::clone(&outbound_groups)));
    shared.install_ntp_clock(Some(Arc::clone(&ntp_clock)));
    shared.install_route_mode(Some(Arc::clone(&route_mode)));
    shared.install_api_bridge(Some(api_parts.bridge));
    shared.install_reverse_handoff(Some(native.reverse_handoff_handle()));
    shared.set_api_addrs(&api_addrs);
    let mut plan = PreparedCorePlan::new_empty(platform, policy, shared);
    plan.local_addrs = local_addrs;
    plan.api_addrs = api_addrs;
    plan.network_starter = network_starter;
    plan.rule_sets = rule_sets;
    plan.dns_slot = dns_slot;
    plan.native_raw = Some(native);
    plan.state_plan = state_plan;
    plan.outbound_groups = Some(outbound_groups);
    plan.health_check = health_check;
    plan.ntp_clock = Some(ntp_clock);
    plan.ntp_sync = ntp_sync;
    plan.route_mode = Some(route_mode);
    plan.log_runtime = Some(log_runtime);
    plan.api_server = Some(api_parts.server);
    plan.system_proxy = system_proxy;
    Ok(plan)
}

#[cfg(feature = "experimental-vless-raw-async")]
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
    // Preserve original DNS validation before rejecting otherwise-valid local
    // resolver configuration for this domain-forwarding-only Native mode.
    let _dns = prepare_dns_plan_with_remote_and_quic_limits(
        config.dns(),
        config.quic(),
        config.quic_limits(),
    )
    .map_err(CorePrepareError::ConfiguredDns)?;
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

#[cfg(feature = "experimental-vless-raw-async")]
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
            cm.bind_network(&config, &platform, client, None, None)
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
        cm.bind_network(&config, &platform, client, Some(Arc::clone(&slot)), None)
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

pub(super) struct CorePlanInputs<R, S> {
    pub(super) config: CoreConfigPlan,
    pub(super) resolver: R,
    pub(super) selector: S,
    pub(super) platform: PlatformNetwork,
    pub(super) policy: CoreHostPolicy,
    pub(super) vless_client: Option<CoreVlessClientConfig>,
    pub(super) resolver_cancellation_bound: Duration,
    pub(super) network_starter: Box<dyn CoreNetworkStarter>,
    pub(super) dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
}

struct InboundlessCorePlanInputs {
    config: CoreConfigPlan,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    vless_client: Option<CoreVlessClientConfig>,
    network_starter: Box<dyn CoreNetworkStarter>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    configured_limits: weneed_config_adapter::GeneralLimits,
    rule_sets: Option<crate::rule_set_manager::PreparedRuleSets>,
}

fn prepare_inboundless_core_plan(
    inputs: InboundlessCorePlanInputs,
) -> Result<PreparedCorePlan, CorePrepareError> {
    let InboundlessCorePlanInputs {
        config,
        platform,
        policy,
        vless_client,
        network_starter,
        dns_slot,
        resource_budgets,
        configured_limits,
        mut rule_sets,
    } = inputs;
    let stats = Arc::new(crate::stats_runtime::StatsCollector::from_plan(config.stats()));
    let route_mode = Arc::new(crate::RouteModeController::from_config(&config));
    let log_runtime = log_runtime_for_config(&config);
    let outbound_groups = (!config.outbounds().is_empty())
        .then(|| Arc::new(crate::OutboundGroupRegistry::from_config(&config)));
    if let (Some(rs), Some(og)) = (rule_sets.as_ref(), outbound_groups.as_ref()) {
        rs.set_outbound_groups(Arc::clone(og));
    }
    if let Some(og) = outbound_groups.as_ref() {
        network_starter.set_outbound_groups(og);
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
        .and_then(|og| prepare_sync_health_check(&config, og, &platform, None));
    let api_parts = prepare_core_api_plane(CoreApiPlaneInputs {
        config: &config,
        event_bus: crate::api_runtime::current_or_new_event_bus(),
        stats: Arc::clone(&stats),
        route_mode: Some(Arc::clone(&route_mode)),
        outbound_groups: outbound_groups.clone(),
        ntp_clock: Some(Arc::clone(&ntp_clock)),
        live_reload: crate::live_reload::current_registry(),
        policy_enforcer: None,
        log_runtime: Some(Arc::clone(&log_runtime)),
        runtimes: CoreApiInboundRuntimes::default(),
    })?;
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
    let shared = Arc::new(
        CoreShared::new(CoreSocksExecutionMode::Sync)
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
    plan.api_addrs = api_addrs;
    plan.report_source = Some(Arc::new(EmptyCoreDispatcherReportSource));
    plan.network_starter = Some(network_starter);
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

struct SyncCoreAuxState {
    stats: Arc<crate::stats_runtime::StatsCollector>,
    route_mode: Arc<crate::RouteModeController>,
    log_runtime: Arc<crate::LogRuntime>,
    ntp_clock: Arc<crate::ntp_sync::NtpClock>,
    policy_enforcer: Arc<crate::PolicyEnforcer>,
    ntp_sync: Option<crate::ntp_sync::PreparedNtpSync>,
    health_check: Option<crate::outbound_group::PreparedHealthCheck>,
    api_parts: CoreApiPlaneParts,
}

fn prepare_sync_core_aux(
    config: &CoreConfigPlan,
    platform: &PlatformNetwork,
    vless_client: Option<&CoreVlessClientConfig>,
    outbound_groups: &Arc<crate::OutboundGroupRegistry>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    rule_sets: &mut Option<crate::rule_set_manager::PreparedRuleSets>,
    dispatcher_resolver: Arc<dyn weneed_routing_core::Resolver + Send + Sync>,
) -> Result<SyncCoreAuxState, CorePrepareError> {
    let stats = Arc::new(crate::stats_runtime::StatsCollector::from_plan(config.stats()));
    let route_mode = Arc::new(crate::RouteModeController::from_config(config));
    let log_runtime = log_runtime_for_config(config);
    let ntp_clock = prepare_ntp_clock(config);
    let policy_enforcer = Arc::new(crate::PolicyEnforcer::new(
        config.connection_policy().clone(),
        Arc::clone(&ntp_clock),
    ));
    let ntp_sync = crate::ntp_sync::PreparedNtpSync::from_config(
        config,
        Arc::clone(&ntp_clock),
        Some(Arc::clone(outbound_groups)),
        platform,
        Some(Arc::clone(&dispatcher_resolver)),
        dns_slot.clone(),
    )
    .map(|p| p.with_log_runtime(Some(Arc::clone(&log_runtime))));
    let health_check =
        prepare_sync_health_check(config, outbound_groups, platform, Some(dispatcher_resolver));
    let api_parts = prepare_core_api_plane(CoreApiPlaneInputs {
        config,
        event_bus: crate::api_runtime::current_or_new_event_bus(),
        stats: Arc::clone(&stats),
        route_mode: Some(Arc::clone(&route_mode)),
        outbound_groups: Some(Arc::clone(outbound_groups)),
        ntp_clock: Some(Arc::clone(&ntp_clock)),
        live_reload: crate::live_reload::current_registry(),
        policy_enforcer: Some(Arc::clone(&policy_enforcer)),
        log_runtime: Some(Arc::clone(&log_runtime)),
        runtimes: CoreApiInboundRuntimes::default(),
    })?;
    if let Some(rs) = rule_sets.as_mut() {
        rs.attach_event_bus(Arc::clone(&api_parts.event_bus));
    }
    attach_api_ui_network(
        &api_parts.bridge,
        config,
        platform,
        vless_client,
        dns_slot,
        Some(outbound_groups),
    )?;
    Ok(SyncCoreAuxState {
        stats,
        route_mode,
        log_runtime,
        ntp_clock,
        policy_enforcer,
        ntp_sync,
        health_check,
        api_parts,
    })
}

struct SyncPlanAssembly {
    config: Arc<CoreConfigPlan>,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    configured_limits: weneed_config_adapter::GeneralLimits,
    listeners: Vec<PreparedCoreListener>,
    local_addrs: Vec<SocketAddr>,
    session_dispatcher: Arc<dyn SocksSessionDispatcher>,
    report_source: Arc<dyn DispatcherReportSource>,
    network_starter: Box<dyn CoreNetworkStarter>,
    rule_sets: Option<crate::rule_set_manager::PreparedRuleSets>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    outbound_groups: Arc<crate::OutboundGroupRegistry>,
    aux: SyncCoreAuxState,
    base_shared: CoreShared,
}

fn assemble_sync_core_plan(a: SyncPlanAssembly) -> PreparedCorePlan {
    let api_addrs = a.aux.api_parts.server.listener_addrs().to_vec().into_boxed_slice();
    let shared = Arc::new(
        a.base_shared
            .with_stats(a.aux.stats)
            .with_event_bus(a.aux.api_parts.event_bus)
            .with_resource_budgets(a.resource_budgets, a.configured_limits),
    );
    shared.install_outbound_groups(Some(Arc::clone(&a.outbound_groups)));
    shared.install_ntp_clock(Some(Arc::clone(&a.aux.ntp_clock)));
    shared.install_route_mode(Some(Arc::clone(&a.aux.route_mode)));
    shared.install_api_bridge(Some(a.aux.api_parts.bridge));
    shared.set_api_addrs(&api_addrs);

    let mut plan = PreparedCorePlan::new_empty(a.platform, a.policy, shared);
    plan.listeners = Some(PreparedSyncListeners {
        listeners: a.listeners,
        dispatcher: a.session_dispatcher,
    });
    plan.local_addrs = a.local_addrs.into_boxed_slice();
    plan.api_addrs = api_addrs;
    plan.report_source = Some(a.report_source);
    plan.network_starter = Some(a.network_starter);
    plan.rule_sets = a.rule_sets;
    plan.dns_slot = a.dns_slot;
    plan.state_plan = a.config.state().cloned();
    plan.outbound_groups = Some(a.outbound_groups);
    plan.health_check = a.aux.health_check;
    plan.ntp_clock = Some(a.aux.ntp_clock);
    plan.ntp_sync = a.aux.ntp_sync;
    plan.route_mode = Some(a.aux.route_mode);
    plan.log_runtime = Some(a.aux.log_runtime);
    plan.api_server = Some(a.aux.api_parts.server);
    plan.system_proxy = a.config.system_proxy().cloned();
    plan
}

struct SyncDispatcherInputs<'a, R, S> {
    config: &'a Arc<CoreConfigPlan>,
    resolver: R,
    selector: S,
    platform: &'a PlatformNetwork,
    policy: CoreHostPolicy,
    vless_client: Option<&'a CoreVlessClientConfig>,
    resolver_cancellation_bound: Duration,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    resource_budgets: &'a Arc<crate::connection_budget::CoreResourceBudgets>,
    outbound_groups: &'a Arc<crate::OutboundGroupRegistry>,
    rule_sets: &'a mut Option<crate::rule_set_manager::PreparedRuleSets>,
}

fn build_sync_dispatcher_and_aux<R, S>(
    inputs: SyncDispatcherInputs<'_, R, S>,
) -> Result<(Arc<TcpDispatcher<R, S>>, SyncCoreAuxState), CorePrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let SyncDispatcherInputs {
        config,
        resolver,
        selector,
        platform,
        policy,
        vless_client,
        resolver_cancellation_bound,
        dns_slot,
        resource_budgets,
        outbound_groups,
        rule_sets,
    } = inputs;
    let dispatcher = TcpDispatcher::from_plans(
        config.outbounds(),
        config.routing(),
        resolver,
        selector,
        platform.clone(),
        policy.connect_poll_interval(),
    )
    .map_err(CorePrepareError::Dispatcher)?;
    let dispatcher_resolver: Arc<dyn weneed_routing_core::Resolver + Send + Sync> =
        Arc::new(dispatcher.resolver_clone());
    let aux = prepare_sync_core_aux(
        config,
        platform,
        vless_client,
        outbound_groups,
        dns_slot.clone(),
        rule_sets,
        dispatcher_resolver,
    )?;
    let dispatcher = dispatcher
        .with_fake_ip_backend(
            dns_slot.map(crate::server_resolution::ServerResolutionBackend::Configured),
        )
        .with_groups(Some(Arc::clone(outbound_groups)))
        .with_policy_enforcer(config, Arc::clone(&aux.policy_enforcer))
        .with_log_runtime(Some(Arc::clone(&aux.log_runtime)))
        .with_stream_budget(resource_budgets.streams.clone())
        .with_stats(Arc::clone(&aux.stats))
        .with_event_bus(Some(Arc::clone(&aux.api_parts.event_bus)))
        .with_ntp_clock(Some(Arc::clone(&aux.ntp_clock)))
        .with_cancellation_bound(resolver_cancellation_bound)
        .map_err(CorePrepareError::Dispatcher)?;
    debug_assert!(
        dispatcher
            .cancellation_bound()
            .is_some_and(|bound| bound <= policy.listener().shutdown_timeout())
    );
    Ok((Arc::new(dispatcher), aux))
}

pub(super) fn prepare_core_plan<R, S>(
    inputs: CorePlanInputs<R, S>,
) -> Result<PreparedCorePlan, CorePrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let CorePlanInputs {
        config,
        resolver,
        selector,
        platform,
        policy,
        vless_client,
        resolver_cancellation_bound,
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
    if config.inbounds().is_empty() && (!config.dns_inbounds().is_empty() || config.api().enabled) {
        return prepare_inboundless_core_plan(InboundlessCorePlanInputs {
            config,
            platform,
            policy,
            vless_client,
            network_starter,
            dns_slot,
            resource_budgets,
            configured_limits,
            rule_sets,
        });
    }
    let config = Arc::new(config);
    let outbound_groups = Arc::new(crate::OutboundGroupRegistry::from_config(&config));
    if let Some(rs) = rule_sets.as_ref() {
        rs.set_outbound_groups(Arc::clone(&outbound_groups));
    }
    network_starter.set_outbound_groups(&outbound_groups);
    let (listeners, local_addrs) = prepare_core_listeners(&config)?;
    let (dispatcher, aux) = build_sync_dispatcher_and_aux(SyncDispatcherInputs {
        config: &config,
        resolver,
        selector,
        platform: &platform,
        policy,
        vless_client: vless_client.as_ref(),
        resolver_cancellation_bound,
        dns_slot: dns_slot.clone(),
        resource_budgets: &resource_budgets,
        outbound_groups: &outbound_groups,
        rule_sets: &mut rule_sets,
    })?;
    let base_shared = CoreShared::new(CoreSocksExecutionMode::Sync);
    let session_dispatcher: Arc<dyn SocksSessionDispatcher> = dispatcher.clone();
    let report_source: Arc<dyn DispatcherReportSource> = dispatcher;
    Ok(assemble_sync_core_plan(SyncPlanAssembly {
        config,
        platform,
        policy,
        resource_budgets,
        configured_limits,
        listeners,
        local_addrs,
        session_dispatcher,
        report_source,
        network_starter,
        rule_sets,
        dns_slot,
        outbound_groups,
        aux,
        base_shared,
    }))
}

impl<R, S> fmt::Debug for CoreInstanceBuilder<R, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoreInstanceBuilder")
            .field("state", &CoreLifecycleState::Parsed)
            .field("socks_execution_mode", &self.socks_execution_mode)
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

pub(super) fn prepare_core_listeners(
    config: &Arc<CoreConfigPlan>,
) -> Result<(Vec<PreparedCoreListener>, Vec<SocketAddr>), CorePrepareError> {
    let mut listeners = Vec::with_capacity(config.inbounds().len());
    let mut local_addrs = Vec::with_capacity(config.inbounds().len());
    for inbound_index in 0..config.inbounds().len() {
        let prepared = prepare_socks_listener(Arc::clone(config), inbound_index)
            .map_err(CorePrepareError::Listener)?;
        let local_addr = prepared.bind_addr();
        if let Some(first_index) = local_addrs
            .iter()
            .position(|address| *address == local_addr)
        {
            return Err(CorePrepareError::DuplicateListenerAddress {
                first_index,
                duplicate_index: inbound_index,
            });
        }
        local_addrs.push(local_addr);
        listeners.push(PreparedCoreListener {
            inbound_index,
            prepared,
        });
    }
    Ok((listeners, local_addrs))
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

pub(super) trait CoreNetworkStarter: Send {
    fn set_outbound_groups(&self, _groups: &Arc<crate::OutboundGroupRegistry>) {}

    #[cfg(target_os = "linux")]
    fn set_linux_netns_map(&mut self, _map: crate::netns_runtime::LinuxNetnsMap) {}

    fn start(
        self: Box<Self>,
        shared: &CoreShared,
        owned: &mut CoreOwned,
    ) -> Result<(), CoreStartFailure>;
}

pub(super) struct NoopCoreNetworkStarter;

impl CoreNetworkStarter for NoopCoreNetworkStarter {
    fn start(
        self: Box<Self>,
        shared: &CoreShared,
        _owned: &mut CoreOwned,
    ) -> Result<(), CoreStartFailure> {
        if shared.cancellation.is_cancelled() {
            Err(CoreStartFailure::Cancelled)
        } else {
            Ok(())
        }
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
            config.is_native().then_some(config.connection_policy()),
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
}

impl CoreNetworkStarter for ConfiguredCoreNetworkStarter {
    fn set_outbound_groups(&self, groups: &Arc<crate::OutboundGroupRegistry>) {
        let any_groups: Arc<dyn std::any::Any + Send + Sync> =
            Arc::clone(groups) as Arc<dyn std::any::Any + Send + Sync>;
        self.plan.set_detour_outbound_groups(&any_groups);
    }

    #[cfg(target_os = "linux")]
    fn set_linux_netns_map(&mut self, map: crate::netns_runtime::LinuxNetnsMap) {
        self.dns_ingress.set_linux_netns_map(map, false);
    }

    fn start(
        self: Box<Self>,
        shared: &CoreShared,
        owned: &mut CoreOwned,
    ) -> Result<(), CoreStartFailure> {
        if shared.cancellation.is_cancelled() {
            return Err(CoreStartFailure::Cancelled);
        }
        let parts = spawn_configured_network_with_platform(&self.plan, self.escape_platform.clone())
            .map_err(|source| CoreStartFailure::ConfiguredNetwork { source })?;
        let ConfiguredNetworkParts {
            resolver,
            dialer,
            owner,
            state_store,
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
        owned.state_store.clone_from(&state_store);
        shared.install_state_store(state_store);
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
            owned.dns_ingress = Some(self.dns_ingress.start(
                &resolver, owned.platform.network_authority(), shared.cancellation.clone(),
            ).map_err(|error| CoreStartFailure::DnsListener { kind: error.kind() })?);
        }
        Ok(())
    }
}

pub(super) struct PreparedCoreListener {
    pub(super) inbound_index: usize,
    pub(super) prepared: PreparedSocksListener,
}

pub(super) trait DispatcherReportSource: Send + Sync {
    fn report(&self) -> TcpDispatcherReport;
}





#[cfg(feature = "experimental-vless-raw-async")]
pub(super) struct NativeRawCoreDispatcherReportSource(pub(super) Arc<crate::tcp_dispatcher::DispatcherCounters>);

#[cfg(feature = "experimental-vless-raw-async")]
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

impl<R, S> DispatcherReportSource for TcpDispatcher<R, S>
where
    R: Resolver + Send + Sync,
    S: AddressSelector + Send + Sync,
{
    fn report(&self) -> TcpDispatcherReport {
        self.report()
    }
}
