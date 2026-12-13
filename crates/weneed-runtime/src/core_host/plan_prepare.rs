// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::{Arc, OnceLock};

use weneed_config_adapter::{CoreConfigPlan, OutboundProtocolPlan};
use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};

use crate::{ConfiguredDnsResolver, CoreHostPolicy, CoreVlessClientConfig, PlatformNetwork};

use super::plan_raw_and_dispatch::validate_inbound_tags;
use super::{CorePrepareError, CoreSocksExecutionMode};

/// Validate protocol feature gates and resource bounds before allocating owners.
#[allow(
    clippy::too_many_lines,
    reason = "protocol and inbound mode conflicts are checked together before any preparation effects"
)]
pub(super) fn select_ws_execution(
    config: &CoreConfigPlan,
    selected: CoreSocksExecutionMode,
    policy: CoreHostPolicy,
) -> Result<CoreSocksExecutionMode, CorePrepareError> {
    if config.tun().is_some() {
        return Err(CorePrepareError::ExternalTunPacketChannelRequired);
    }
    let inbound_anytls = config.inbounds().iter().any(|inbound| {
        matches!(
            inbound.protocol(),
            weneed_config_adapter::InboundProtocolPlan::AnyTls(_)
        )
    });
    let outbound_anytls = config.outbounds().iter().any(|outbound| {
        matches!(
            outbound.protocol(),
            weneed_config_adapter::OutboundProtocolPlan::AnyTls(_)
        )
    });
    let inbound_hysteria2 = config.inbounds().iter().any(|inbound| {
        matches!(
            inbound.protocol(),
            weneed_config_adapter::InboundProtocolPlan::Hysteria2(_)
                | weneed_config_adapter::InboundProtocolPlan::HysteriaRealm(_)
        )
    });
    let outbound_hysteria2 = config.outbounds().iter().any(|outbound| {
        matches!(
            outbound.protocol(),
            weneed_config_adapter::OutboundProtocolPlan::Hysteria2(_)
        )
    });
    let inbound_tuic = config.inbounds().iter().any(|inbound| {
        matches!(
            inbound.protocol(),
            weneed_config_adapter::InboundProtocolPlan::Tuic(_)
        )
    });
    let outbound_tuic = config.outbounds().iter().any(|outbound| {
        matches!(
            outbound.protocol(),
            weneed_config_adapter::OutboundProtocolPlan::Tuic(_)
        )
    });
    let has_trojan_inbound = config.inbounds().iter().any(|inbound| inbound.trojan().is_some());
    let has_trojan_outbound = config.outbounds().iter().any(|outbound| {
        matches!(
            outbound.protocol(),
            weneed_config_adapter::OutboundProtocolPlan::Trojan(_)
        )
    });
    let has_shadowsocks_inbound = config
        .inbounds()
        .iter()
        .any(|inbound| inbound.shadowsocks().is_some());
    let has_shadowsocks_outbound = config.outbounds().iter().any(|outbound| {
        matches!(
            outbound.protocol(),
            weneed_config_adapter::OutboundProtocolPlan::Shadowsocks(_)
        )
    });
    let has_proxy_outbound = config.is_native()
        && ((!config.inbounds().is_empty() && config.outbounds().is_empty())
            || config.outbounds().iter().any(|outbound| match outbound.protocol() {
                OutboundProtocolPlan::Http(_)
                | OutboundProtocolPlan::Socks(_)
                | OutboundProtocolPlan::Wireguard(_) => true,
                OutboundProtocolPlan::Freedom(freedom) => freedom.proxy_protocol() > 0,
                _ => false,
            }));
    if has_proxy_outbound
        && selected != CoreSocksExecutionMode::NativeVlessRawExperimental
    {
        return Err(CorePrepareError::NativeVlessExecutionModeConflict);
    }
    if inbound_anytls || outbound_anytls {
        if !cfg!(feature = "transport-anytls") {
            return Err(CorePrepareError::AnyTlsFeatureUnavailable);
        }
        if selected != CoreSocksExecutionMode::NativeVlessRawExperimental
        {
            return Err(CorePrepareError::AnyTlsExecutionModeConflict);
        }
    }
    if inbound_hysteria2 || outbound_hysteria2 {
        if !cfg!(feature = "transport-hysteria2") {
            return Err(CorePrepareError::Hysteria2FeatureUnavailable);
        }
        if selected != CoreSocksExecutionMode::NativeVlessRawExperimental
        {
            return Err(CorePrepareError::Hysteria2ExecutionModeConflict);
        }
    }
    if inbound_tuic || outbound_tuic {
        if !cfg!(feature = "transport-tuic") {
            return Err(CorePrepareError::TuicFeatureUnavailable);
        }
        if selected != CoreSocksExecutionMode::NativeVlessRawExperimental
        {
            return Err(CorePrepareError::TuicExecutionModeConflict);
        }
    }
    let has_trojan = has_trojan_inbound || has_trojan_outbound;
    if has_trojan
        && selected != CoreSocksExecutionMode::NativeVlessRawExperimental
    {
        return Err(CorePrepareError::TrojanExecutionModeConflict);
    }
    let has_shadowsocks = has_shadowsocks_inbound || has_shadowsocks_outbound;
    if has_shadowsocks
        && selected != CoreSocksExecutionMode::NativeVlessRawExperimental
    {
        return Err(CorePrepareError::ShadowsocksExecutionModeConflict);
    }
    let has_vmess = config.inbounds().iter().any(|inbound| inbound.vmess().is_some())
        || config
            .outbounds()
            .iter()
            .any(|outbound| matches!(outbound.protocol(), OutboundProtocolPlan::Vmess(_)));
    if has_vmess
        && selected != CoreSocksExecutionMode::NativeVlessRawExperimental
    {
        return Err(CorePrepareError::VmessExecutionModeConflict);
    }
    let inbound_grpc = config.inbounds().iter().any(|inbound| {
        inbound
            .stream()
            .is_some_and(|stream| stream.network() == weneed_config_adapter::StreamNetwork::Grpc)
    });
    let outbound_grpc = config.outbounds().iter().any(|outbound| {
        outbound
            .stream()
            .is_some_and(|stream| stream.network() == weneed_config_adapter::StreamNetwork::Grpc)
    });
    if inbound_grpc || outbound_grpc {
        if !cfg!(feature = "transport-grpc") {
            return Err(CorePrepareError::GrpcFeatureUnavailable);
        }
        if !policy.grpc().valid() {
            return Err(CorePrepareError::GrpcConfiguration(
                "invalid resource or deadline bound",
            ));
        }
        if policy.grpc().response == crate::GrpcResponsePolicy::TunLegacyMissingStatus
            && config
                .outbounds()
                .iter()
                .filter_map(|outbound| {
                    outbound
                        .stream()
                        .and_then(weneed_config_adapter::StreamPlan::grpc)
                })
                .any(|plan| plan.mode() == weneed_config_adapter::GrpcMode::TunMulti)
        {
            return Err(CorePrepareError::GrpcConfiguration(
                "response legacy policy is limited to ordinary Tun",
            ));
        }
    }
    let inbound_ws = config.inbounds().iter().any(|inbound| {
        inbound
            .stream()
            .is_some_and(|stream| stream.network() == weneed_config_adapter::StreamNetwork::Ws)
    });
    let outbound_ws = config.outbounds().iter().any(|outbound| {
        outbound
            .stream()
            .is_some_and(|stream| stream.network() == weneed_config_adapter::StreamNetwork::Ws)
    });
    let http_upgrade = |stream: Option<&weneed_config_adapter::StreamPlan>| {
        stream.is_some_and(|stream| {
            stream.network() == weneed_config_adapter::StreamNetwork::HttpUpgrade
        })
    };
    let inbound_http_upgrade = config
        .inbounds()
        .iter()
        .any(|inbound| http_upgrade(inbound.stream()));
    let outbound_http_upgrade = config
        .outbounds()
        .iter()
        .any(|outbound| http_upgrade(outbound.stream()));
    if (inbound_http_upgrade || outbound_http_upgrade) && !cfg!(feature = "transport-httpupgrade") {
        return Err(CorePrepareError::HttpUpgradeFeatureUnavailable);
    }
    let inbound_http = config.inbounds().iter().any(|inbound| {
        inbound
            .stream()
            .is_some_and(|stream| stream.network().is_legacy_http())
    });
    let outbound_http = config.outbounds().iter().any(|outbound| {
        outbound
            .stream()
            .is_some_and(|stream| stream.network().is_legacy_http())
    });
    if (inbound_http || outbound_http) && !cfg!(feature = "transport-legacy-http") {
        return Err(CorePrepareError::LegacyHttpFeatureUnavailable);
    }
    let inbound_mkcp = config.inbounds().iter().any(|inbound| {
        inbound
            .stream()
            .and_then(weneed_config_adapter::StreamPlan::mkcp)
            .is_some()
    });
    let outbound_mkcp = config.outbounds().iter().any(|outbound| {
        outbound
            .stream()
            .and_then(weneed_config_adapter::StreamPlan::mkcp)
            .is_some()
    });
    let has_mkcp = inbound_mkcp || outbound_mkcp;
    if has_mkcp && !cfg!(feature = "transport-mkcp") {
        return Err(CorePrepareError::MkcpFeatureUnavailable);
    }
    let has_xhttp_inbound = config.inbounds().iter().any(|inbound| {
        inbound
            .stream()
            .is_some_and(|stream| stream.xhttp().is_some())
    });
    if has_xhttp_inbound && !cfg!(feature = "transport-xhttp") {
        return Err(CorePrepareError::XhttpInboundFeatureUnavailable);
    }
    let inbound_quic_transport = config.inbounds().iter().any(|inbound| {
        inbound.stream().and_then(weneed_config_adapter::StreamPlan::quic).is_some()
    });
    let outbound_quic_transport = config.outbounds().iter().any(|outbound| {
        outbound.stream().and_then(weneed_config_adapter::StreamPlan::quic).is_some()
    });
    let has_quic = inbound_quic_transport || outbound_quic_transport;
    if has_quic && !cfg!(feature = "transport-quic") {
        return Err(CorePrepareError::QuicFeatureUnavailable);
    }
    if (inbound_ws || outbound_ws) && !cfg!(feature = "transport-ws") {
        return Err(CorePrepareError::WebSocketFeatureUnavailable);
    }
    if selected == CoreSocksExecutionMode::NativeVlessRawServerExperimental
        && config.outbounds().iter().any(|outbound| matches!(outbound.protocol(), OutboundProtocolPlan::Vless(_)))
        && config.inbounds().iter().all(|inbound| inbound.vless().is_none())
    {
        return Err(CorePrepareError::NativeVlessExecutionModeConflict);
    }
    Ok(selected)
}

pub(super) fn validate_core_topology(
    config: &CoreConfigPlan,
    policy: CoreHostPolicy,
) -> Result<(), CorePrepareError> {
    if config.inbounds().is_empty()
        && config.endpoints().is_empty()
        && config.dns_inbounds().is_empty()
        && !config.api().enabled
    {
        return Err(CorePrepareError::NoInbounds);
    }
    if config.inbounds().len() > policy.max_socks_inbounds() {
        return Err(CorePrepareError::TooManyInbounds {
            count: config.inbounds().len(),
            limit: policy.max_socks_inbounds(),
        });
    }
    validate_inbound_tags(config)
}

pub(super) struct CoreApiPlaneParts {
    pub(super) event_bus: Arc<crate::EventBus>,
    pub(super) bridge: Arc<crate::api_runtime::ApiControlBridge>,
    pub(super) server: crate::api_runtime::PreparedApiServer,
}

#[derive(Default)]
pub(super) struct CoreApiInboundRuntimes {
    pub(super) vless: std::collections::BTreeMap<Box<str>, crate::VlessInboundRuntime>,
    pub(super) anytls: std::collections::BTreeMap<Box<str>, crate::AnyTlsInboundRuntime>,
    pub(super) hysteria2: std::collections::BTreeMap<Box<str>, crate::Hysteria2InboundRuntime>,
    pub(super) hysteria_realm:
        std::collections::BTreeMap<Box<str>, crate::HysteriaRealmInboundRuntime>,
    pub(super) trojan: std::collections::BTreeMap<Box<str>, crate::TrojanInboundRuntime>,
    pub(super) vmess: std::collections::BTreeMap<Box<str>, crate::VmessInboundRuntime>,
    pub(super) shadowsocks: std::collections::BTreeMap<Box<str>, crate::ShadowsocksInboundRuntime>,
    pub(super) tuic: std::collections::BTreeMap<Box<str>, crate::TuicInboundRuntime>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) wireguard_endpoints:
        std::collections::BTreeMap<Box<str>, Arc<crate::wireguard::WireguardEndpointRuntime>>,
}

pub(super) struct CoreApiPlaneInputs<'a> {
    pub(super) config: &'a CoreConfigPlan,
    pub(super) event_bus: Arc<crate::EventBus>,
    pub(super) stats: Arc<crate::stats_runtime::StatsCollector>,
    pub(super) route_mode: Option<Arc<crate::RouteModeController>>,
    pub(super) outbound_groups: Option<Arc<crate::OutboundGroupRegistry>>,
    pub(super) ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
    pub(super) live_reload: Option<Arc<crate::live_reload::LiveReloadRegistry>>,
    pub(super) policy_enforcer: Option<Arc<crate::PolicyEnforcer>>,
    pub(super) log_runtime: Option<Arc<crate::LogRuntime>>,
    pub(super) runtimes: CoreApiInboundRuntimes,
}

pub(super) fn prepare_core_api_plane(
    inputs: CoreApiPlaneInputs<'_>,
) -> Result<CoreApiPlaneParts, CorePrepareError> {
    if let Some(rm) = &inputs.route_mode {
        rm.set_event_bus(Arc::clone(&inputs.event_bus));
    }
    if let Some(og) = &inputs.outbound_groups {
        og.set_event_bus(Arc::clone(&inputs.event_bus));
    }
    if let Some(lr) = &inputs.live_reload {
        lr.set_event_bus(Arc::clone(&inputs.event_bus));
    }
    let account_runtimes = crate::inbound_accounts::InboundAccountRuntimes {
        vless: inputs.runtimes.vless,
        anytls: inputs.runtimes.anytls,
        hysteria2: inputs.runtimes.hysteria2,
        hysteria_realm: inputs.runtimes.hysteria_realm,
        trojan: inputs.runtimes.trojan,
        vmess: inputs.runtimes.vmess,
        shadowsocks: inputs.runtimes.shadowsocks,
        tuic: inputs.runtimes.tuic,
        #[cfg(feature = "experimental-vless-raw-async")]
        wireguard_endpoints: inputs.runtimes.wireguard_endpoints,
    };
    let inbound_accounts = Some(crate::inbound_accounts::InboundAccountManager::from_config(
        inputs.config,
        crate::inbound_accounts::InboundAccountServices {
            policy_enforcer: inputs.policy_enforcer,
            stats: Arc::clone(&inputs.stats) as crate::stats_runtime::DynStatsCollector,
            event_bus: Arc::clone(&inputs.event_bus),
            ntp_clock: inputs.ntp_clock.clone(),
            log_runtime: inputs.log_runtime.clone(),
        },
        &account_runtimes,
    ));
    let handles = crate::api_runtime::ApiBackendHandles {
        stats: inputs.stats,
        route_mode: inputs
            .route_mode
            .map(|r| r as Arc<dyn weneed_api::api_hooks::ApiRouteModeController>),
        outbound_groups: inputs
            .outbound_groups
            .map(|g| g as Arc<dyn weneed_api::api_hooks::ApiOutboundGroupController>),
        ntp_clock: inputs.ntp_clock,
        live_reload: inputs.live_reload,
        rule_sets: crate::api_runtime::api_rule_set_entries(inputs.config),
        inbound_accounts,
        clash_summary: crate::api_runtime::ApiClashConfigSummary::from_config(inputs.config),
        dns_observer: Arc::new(std::sync::OnceLock::new()),
        log_runtime: inputs.log_runtime,
        ui_network: None,
        resource_budgets: crate::connection_budget::current_resource_budgets(),
    };
    let bridge = crate::api_runtime::ApiControlBridge::new_inheriting(
        Arc::clone(&inputs.event_bus),
        handles,
    );
    let server =
        crate::api_runtime::PreparedApiServer::prepare(inputs.config, Arc::clone(&bridge))
            .map_err(|err| match err {
                crate::api_runtime::ApiPrepareError::Tls(e) => CorePrepareError::ApiTls(e),
                crate::api_runtime::ApiPrepareError::StrictPipeDaclUnavailable => {
                    CorePrepareError::ApiPipeDaclUnavailable
                }
            })?;
    Ok(CoreApiPlaneParts {
        event_bus: inputs.event_bus,
        bridge,
        server,
    })
}

pub(super) fn attach_api_ui_network(
    bridge: &crate::api_runtime::ApiControlBridge,
    config: &CoreConfigPlan,
    platform: &PlatformNetwork,
    client: Option<&CoreVlessClientConfig>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    outbound_groups: Option<&Arc<crate::OutboundGroupRegistry>>,
) -> Result<(), CorePrepareError> {
    if let Some(ui_net) =
        crate::api_runtime::build_api_ui_network(config, platform, client, dns_slot, outbound_groups)
            .map_err(|_| {
                CorePrepareError::RuleSets(
                    crate::rule_set_manager::RuleSetStartupError::DetourUnavailable,
                )
            })?
    {
        bridge.set_ui_network(ui_net);
    }
    Ok(())
}

/// A configured native Core has no DNS owner at all. This resolver makes an
/// accidental future DNS path fail instead of introducing a blocking default.
pub(super) struct NativeNoDnsResolver;

impl Resolver for NativeNoDnsResolver {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        Err(ResolveError::failed("the selected Core path has no DNS owner"))
    }
}

#[cfg(target_os = "linux")]
pub(super) fn warn_if_brutal_unavailable(config: &CoreConfigPlan, log: &crate::LogRuntime) {
    use weneed_config_adapter::{InboundProtocolPlan, NativeLogLevel, OutboundProtocolPlan};

    let inbound_brutal = config.inbounds().iter().any(|handler| {
        let mpx = match handler.protocol() {
            InboundProtocolPlan::Vless(v) => v.multiplex(),
            InboundProtocolPlan::Vmess(v) => v.multiplex(),
            InboundProtocolPlan::Trojan(t) => t.multiplex(),
            InboundProtocolPlan::Shadowsocks(s) => s.multiplex(),
            _ => None,
        };
        mpx.is_some_and(|m| m.enabled && m.brutal.is_some_and(|b| b.enabled))
    });
    let outbound_brutal = config.outbounds().iter().any(|handler| {
        let mpx = match handler.protocol() {
            OutboundProtocolPlan::Vless(v) => v.multiplex(),
            OutboundProtocolPlan::Vmess(v) => v.native().and_then(|n| n.multiplex()),
            OutboundProtocolPlan::Trojan(t) => t.native().and_then(|n| n.multiplex()),
            OutboundProtocolPlan::Shadowsocks(s) => s.multiplex(),
            _ => None,
        };
        mpx.is_some_and(|m| m.enabled && m.brutal.is_some_and(|b| b.enabled))
    });
    if (inbound_brutal || outbound_brutal)
        && let Err(err) = weneed_network_source::probe_tcp_brutal_available()
    {
        log.emit_runtime(
            NativeLogLevel::Warn,
            "network",
            &format!(
                "TCP Brutal kernel module unavailable ({err}); falling back to default TCP congestion control"
            ),
        );
    }
}

pub(super) fn log_runtime_for_config(config: &CoreConfigPlan) -> Arc<crate::LogRuntime> {
    if config.is_native() {
        let rt = crate::LogRuntime::new_prepared(config.log());
        crate::log_runtime::set_active_log_runtime(&rt);
        #[cfg(target_os = "linux")]
        warn_if_brutal_unavailable(config, &rt);
        rt
    } else {
        crate::LogRuntime::disabled()
    }
}
