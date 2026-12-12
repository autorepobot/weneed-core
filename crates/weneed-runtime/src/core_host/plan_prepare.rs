// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::{Arc, OnceLock};

use weneed_config_adapter::{CoreConfigPlan, OutboundProtocolPlan};
use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};

use crate::{ConfiguredDnsResolver, CoreHostPolicy, CoreVlessClientConfig, PlatformNetwork};

use super::plan_raw_and_dispatch::validate_inbound_tags;
use super::{CorePrepareError, CoreSocksExecutionMode};

/// WS/gRPC and native proxy protocols select their shared implemented executor.
/// Existing VLESS RAW/XHTTP defaults retain their previous meaning.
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
    let has_sni_router = config.is_native()
        && config
            .inbounds()
            .iter()
            .any(|inbound| inbound.sni_router().is_some());
    let has_vless_reverse = config.is_native()
        && (config.inbounds().iter().any(|inbound| {
            matches!(
                inbound.protocol(),
                weneed_config_adapter::InboundProtocolPlan::VlessReverse(_)
            )
        }) || config.outbounds().iter().any(|outbound| {
            matches!(outbound.protocol(), OutboundProtocolPlan::VlessReverse(_))
        }));
    let has_cohosted_non_vless = config.is_native()
        && config.inbounds().iter().any(|inbound| {
            !matches!(
                inbound.protocol(),
                weneed_config_adapter::InboundProtocolPlan::Vless(_)
            )
        });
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
    let has_vless_reality_inbound = config.is_native()
        && config.inbounds().iter().any(|inbound| {
            inbound.vless().is_some()
                && inbound.stream().is_some_and(|stream| {
                    matches!(
                        stream.security(),
                        weneed_config_adapter::StreamSecurityPlan::Reality(_)
                    )
                })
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
    let is_vless_d2_featured = |inbound: &weneed_config_adapter::InboundHandlerPlan| {
        inbound.vless().is_some()
            && inbound
                .stream()
                .is_none_or(|s| s.network() == weneed_config_adapter::StreamNetwork::Tcp)
            && (inbound.stream().is_some_and(|s| {
                s.tcp_header().is_some()
                    || matches!(
                        s.security(),
                        weneed_config_adapter::StreamSecurityPlan::Reality(
                            weneed_config_adapter::RealityPlan::Server(real)
                        ) if real.target().is_unix()
                            || real.detour_index().is_some()
                            || real.domain_resolver().is_some()
                            || real.proxy_protocol() > 0
                    )
            }) || !inbound.unix_listeners().is_empty()
                || !inbound.host_selections().is_empty()
                || inbound.detour().is_some()
                || *inbound.socket_options()
                    != weneed_config_adapter::InboundSocketOptions::default()
                || !inbound.additional_tcp_listeners().is_empty())
    };
    let has_vless_d2_features = config.is_native()
        && config.inbounds().iter().any(is_vless_d2_featured);
    let native_vless_server = config.is_native()
        && !has_sni_router
        && !has_vless_reverse
        && !has_cohosted_non_vless
        && !has_vless_d2_features
        && (!outbound_anytls || has_vless_reality_inbound)
        && (!has_trojan_outbound || has_vless_reality_inbound)
        && (!has_shadowsocks_outbound || has_vless_reality_inbound)
        && config.inbounds().iter().any(|inbound| {
            inbound
                .vless()
                .is_some_and(|v| !v.multiplex().is_some_and(|m| m.enabled))
                && inbound.has_listener()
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
        && selected != CoreSocksExecutionMode::Sync
        && selected != CoreSocksExecutionMode::NativeVlessRawExperimental
    {
        return Err(CorePrepareError::NativeVlessExecutionModeConflict);
    }
    let native_vless_client = config.is_native()
        && config
            .outbounds()
            .iter()
            .any(|outbound| matches!(outbound.protocol(), OutboundProtocolPlan::Vless(_)));
    if inbound_anytls || outbound_anytls {
        if !cfg!(feature = "transport-anytls") {
            return Err(CorePrepareError::AnyTlsFeatureUnavailable);
        }
        if selected != CoreSocksExecutionMode::Sync
            && selected != CoreSocksExecutionMode::NativeVlessRawExperimental
        {
            return Err(CorePrepareError::AnyTlsExecutionModeConflict);
        }
    }
    if inbound_hysteria2 || outbound_hysteria2 {
        if !cfg!(feature = "transport-hysteria2") {
            return Err(CorePrepareError::Hysteria2FeatureUnavailable);
        }
        if selected != CoreSocksExecutionMode::Sync
            && selected != CoreSocksExecutionMode::NativeVlessRawExperimental
        {
            return Err(CorePrepareError::Hysteria2ExecutionModeConflict);
        }
    }
    if inbound_tuic || outbound_tuic {
        if !cfg!(feature = "transport-tuic") {
            return Err(CorePrepareError::TuicFeatureUnavailable);
        }
        if selected != CoreSocksExecutionMode::Sync
            && selected != CoreSocksExecutionMode::NativeVlessRawExperimental
        {
            return Err(CorePrepareError::TuicExecutionModeConflict);
        }
    }
    let has_trojan = has_trojan_inbound || has_trojan_outbound;
    if has_trojan
        && selected != CoreSocksExecutionMode::Sync
        && selected != CoreSocksExecutionMode::NativeVlessRawExperimental
    {
        return Err(CorePrepareError::TrojanExecutionModeConflict);
    }
    let has_shadowsocks = has_shadowsocks_inbound || has_shadowsocks_outbound;
    if has_shadowsocks
        && selected != CoreSocksExecutionMode::Sync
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
        && selected != CoreSocksExecutionMode::Sync
        && selected != CoreSocksExecutionMode::NativeVlessRawExperimental
    {
        return Err(CorePrepareError::VmessExecutionModeConflict);
    }
    let is_vless_server_inbound = |inbound: &weneed_config_adapter::InboundHandlerPlan| {
        !config.is_native() || inbound.vless().is_some()
    };
    let inbound_grpc = config.inbounds().iter().any(|inbound| {
        inbound
            .stream()
            .is_some_and(|stream| stream.network() == weneed_config_adapter::StreamNetwork::Grpc)
    });
    let vless_inbound_grpc = config.inbounds().iter().any(|inbound| {
        is_vless_server_inbound(inbound)
            && inbound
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
    let vless_inbound_ws = config.inbounds().iter().any(|inbound| {
        is_vless_server_inbound(inbound)
            && inbound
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
    let vless_inbound_http_upgrade = config
        .inbounds()
        .iter()
        .any(|inbound| is_vless_server_inbound(inbound) && http_upgrade(inbound.stream()));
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
    let vless_inbound_http = config.inbounds().iter().any(|inbound| {
        is_vless_server_inbound(inbound)
            && inbound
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
    let vless_inbound_mkcp = config.inbounds().iter().any(|inbound| {
        is_vless_server_inbound(inbound)
            && inbound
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
    let vless_xhttp_inbound = config.inbounds().iter().any(|inbound| {
        is_vless_server_inbound(inbound)
            && inbound
                .stream()
                .is_some_and(|stream| stream.xhttp().is_some())
    });
    if has_xhttp_inbound && !cfg!(feature = "transport-xhttp") {
        return Err(CorePrepareError::XhttpInboundFeatureUnavailable);
    }
    #[cfg(feature = "transport-xhttp-h3")]
    let outbound_xhttp_h3 = config.outbounds().iter().any(|outbound| {
        outbound.stream().is_some_and(crate::xhttp_h3_outbound::is_h3)
    });
    #[cfg(not(feature = "transport-xhttp-h3"))]
    let outbound_xhttp_h3 = false;
    let inbound_quic_transport = config.inbounds().iter().any(|inbound| {
        inbound.stream().and_then(weneed_config_adapter::StreamPlan::quic).is_some()
    });
    let vless_inbound_quic = config.inbounds().iter().any(|inbound| {
        is_vless_server_inbound(inbound)
            && inbound.stream().and_then(weneed_config_adapter::StreamPlan::quic).is_some()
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
    let vless_server = native_vless_server
        || (config.is_native() && config.inbounds().iter().any(|ib| ib.vless().is_some()))
        || vless_inbound_ws
        || vless_inbound_grpc
        || vless_inbound_http_upgrade
        || vless_inbound_http
        || vless_inbound_mkcp
        || vless_xhttp_inbound
        || vless_inbound_quic;
    let legacy_vless_server = vless_server
        && (!config.is_native()
            || selected == CoreSocksExecutionMode::NativeVlessRawServerExperimental);
    let native_proxy_features = config.is_native()
        && (has_vless_reverse
            || !config.endpoints().is_empty()
            || config.inbounds().iter().any(|inbound| {
                inbound.http().is_some()
                    || inbound.vmess().is_some()
                    || inbound.mixed().is_some()
                    || inbound.direct().is_some()
                    || inbound.redirect().is_some()
                    || inbound.tproxy().is_some()
                    || inbound.sni_router().is_some()
                    || is_vless_d2_featured(inbound)
                    || !inbound.has_listener()
                    || !inbound.additional_tcp_listeners().is_empty()
                    || !inbound.additional_udp_listeners().is_empty()
                    || inbound.vless().is_some_and(|v| {
                        v.multiplex().is_some_and(|m| m.enabled)
                    })
                    || (inbound.socks().is_some()
                        && (inbound.stream().is_some()
                            || !inbound.unix_listeners().is_empty()
                            || !inbound.host_selections().is_empty()
                            || inbound.detour().is_some()
                            || *inbound.socket_options()
                                != weneed_config_adapter::InboundSocketOptions::default()
                            || matches!(
                                inbound.listen(),
                                weneed_config_adapter::InboundListenPlan::Any
                            )
                            || matches!(
                                inbound.listen(),
                                weneed_config_adapter::InboundListenPlan::Ip(ip)
                                    if ip.is_unspecified()
                            )
                            || inbound.ports().len() != 1
                            || inbound.ports().first().is_some_and(|p| {
                                (selected == CoreSocksExecutionMode::Sync && p.from() == 0)
                                    || p.from() != p.to()
                            })
                            || inbound.socks().is_some_and(|s| {
                                s.connect_reply() == weneed_config_adapter::ConnectReplyMode::OnRoute
                                    || s.bind().enabled
                                    || (selected == CoreSocksExecutionMode::Sync && s.udp_relay())
                            })))
            }));
    if !vless_server
        && !native_vless_client
        && !outbound_ws
        && !outbound_grpc
        && !outbound_http_upgrade
        && !outbound_http
        && !outbound_mkcp
        && !outbound_quic_transport
        && !outbound_xhttp_h3
    {
        return Ok(if inbound_anytls
            || outbound_anytls
            || inbound_hysteria2
            || outbound_hysteria2
            || inbound_tuic
            || outbound_tuic
            || has_trojan
            || has_shadowsocks
            || has_vmess
            || native_proxy_features
            || has_proxy_outbound
        {
            CoreSocksExecutionMode::NativeVlessRawExperimental
        } else {
            selected
        });
    }
    if has_vmess && legacy_vless_server {
        return Err(CorePrepareError::VmessExecutionModeConflict);
    }
    if has_trojan && legacy_vless_server {
        return Err(CorePrepareError::TrojanExecutionModeConflict);
    }
    if has_shadowsocks && legacy_vless_server {
        return Err(CorePrepareError::ShadowsocksExecutionModeConflict);
    }
    if (inbound_anytls || outbound_anytls) && legacy_vless_server {
        return Err(CorePrepareError::AnyTlsExecutionModeConflict);
    }
    if (inbound_hysteria2 || outbound_hysteria2) && legacy_vless_server {
        return Err(CorePrepareError::Hysteria2ExecutionModeConflict);
    }
    if (inbound_tuic || outbound_tuic) && legacy_vless_server {
        return Err(CorePrepareError::TuicExecutionModeConflict);
    }
    let required = if legacy_vless_server {
        CoreSocksExecutionMode::NativeVlessRawServerExperimental
    } else {
        CoreSocksExecutionMode::NativeVlessRawExperimental
    };
    if has_vmess && required != CoreSocksExecutionMode::NativeVlessRawExperimental {
        return Err(CorePrepareError::VmessExecutionModeConflict);
    }
    if selected != CoreSocksExecutionMode::Sync && selected != required {
        return Err(if native_vless_server || native_vless_client {
            CorePrepareError::NativeVlessExecutionModeConflict
        } else if has_xhttp_inbound {
            CorePrepareError::XhttpInboundExecutionModeConflict
        } else if outbound_xhttp_h3 {
            CorePrepareError::XhttpH3OutboundExecutionModeConflict
        } else if inbound_grpc || outbound_grpc {
            CorePrepareError::GrpcExecutionModeConflict
        } else if inbound_http_upgrade || outbound_http_upgrade {
            CorePrepareError::HttpUpgradeExecutionModeConflict
        } else if inbound_http || outbound_http {
            CorePrepareError::LegacyHttpExecutionModeConflict
        } else if has_mkcp {
            CorePrepareError::MkcpExecutionModeConflict
        } else if has_quic {
            CorePrepareError::QuicExecutionModeConflict
        } else {
            CorePrepareError::WebSocketExecutionModeConflict
        });
    }
    Ok(required)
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
