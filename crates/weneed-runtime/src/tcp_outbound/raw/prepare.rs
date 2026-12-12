// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use weneed_config_adapter::{
    AddressPlan, CoreConfigPlan, OutboundHandlerPlan, OutboundProtocolPlan, RoutingDomainStrategy,
    StreamNetwork,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, DomainName, InboundIdentity, InboundProtocol, Resolver,
};

#[cfg(feature = "transport-anytls")]
use crate::anytls_native::AnyTlsRegistry;
use crate::dial_detour::PlatformNetworkDetourExt as _;
#[cfg(feature = "transport-hysteria2")]
use crate::hysteria2::Hysteria2Registry;
use crate::native_socks_transport::NativeSocksDispatcher;
use crate::raw_native::{RawNativeEndpoint, RawNativePrepareError};
use crate::routing_resolution::NativeRoutePlanner;
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_raw_async_session::RawUploadReady;
use crate::tcp_dispatcher::DispatcherCounters;
use crate::trojan_raw_native::TrojanEndpoint;
#[cfg(feature = "transport-tuic")]
use crate::tuic::TuicRegistry;
use crate::vless_raw_native::{VlessRawPrepareError, WsDomainResolutionMode};
use crate::vless_raw_state::{RawCounters, RawRegistry};
use crate::ws_resolution::{SharedWsResolver, SharedWsSelector, WsPhysicalResolution};
use crate::{CoreHostPolicy, CoreVlessClientConfig, PlatformNetwork, TcpDispatcher};

#[cfg(feature = "tun-tcp")]
use super::ActiveTunSubnets;
use super::dispatcher::{RawDispatcher, RawDispatcherCapabilities};
use super::platforms::{
    build_outbound_platforms, build_wireguard_endpoint_platform, build_xhttp_download_platforms,
    outbound_explicit_handshake_timeout_secs,
};
use super::{
    CoreNativeRawSocksPrepareError, InboundPolicyMeta, MAX_NATIVE_OUTBOUNDS, OutboundPolicyMeta,
    RawDispatchBundle, ResolutionContext, raw_physical_target,
};

#[allow(
    clippy::too_many_lines,
    reason = "One preparation transaction takes owned capability snapshots and installs endpoint-owned clones across feature-specific routes"
)]
pub(super) fn prepare_inner<R, S>(
    config: &CoreConfigPlan,
    resolver: R,
    selector: S,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    client: Option<&CoreVlessClientConfig>,
    resolution: ResolutionContext,
) -> Result<RawDispatchBundle, CoreNativeRawSocksPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let resource_budgets = crate::connection_budget::current_or_new_resource_budgets(config);
    let _budget_scope =
        crate::connection_budget::enter_resource_budget_scope(Arc::clone(&resource_budgets));
    let ResolutionContext {
        backend: resolution_backend,
        packet_frontend,
    } = resolution;
    let ws_domain_mode = if config.is_native() || packet_frontend {
        WsDomainResolutionMode::Scoped
    } else {
        WsDomainResolutionMode::Startup
    };
    #[cfg(feature = "tun-tcp")]
    let has_direct_udp = config.is_native()
        && (!config.endpoints().is_empty()
            || config
                .outbounds()
                .iter()
                .any(|ob| ob.dial_options().detour_index.is_some())
            || config
                .dns()
                .and_then(weneed_config_adapter::DnsPlan::native)
                .is_some_and(|dns| {
                    dns.resolvers()
                        .any(|r| r.server().is_some_and(|s| s.detour_index.is_some()))
                })
            || config.inbounds().iter().any(|inbound| {
            inbound
                .direct()
                .is_some_and(weneed_config_adapter::DirectInboundPlan::owns_udp)
                || inbound
                    .tproxy()
                    .is_some_and(weneed_config_adapter::TproxyInboundPlan::owns_udp)
                || inbound
                    .vless()
                    .is_some_and(|v| v.udp_relay() || !inbound.has_listener())
                || inbound
                    .vmess()
                    .is_some_and(|v| v.udp_relay() || !inbound.has_listener())
                || inbound
                    .anytls()
                    .is_some_and(weneed_config_adapter::NativeAnyTlsInboundPlan::udp_relay)
                || inbound
                    .hysteria2()
                    .is_some_and(weneed_config_adapter::NativeHysteria2InboundPlan::udp_relay)
                || inbound
                    .tuic()
                    .is_some_and(weneed_config_adapter::NativeTuicInboundPlan::udp_relay)
                || inbound
                    .trojan()
                    .is_some_and(weneed_config_adapter::NativeTrojanInboundPlan::udp_relay)
                || inbound
                    .shadowsocks()
                    .is_some_and(weneed_config_adapter::NativeShadowsocksInboundPlan::udp_relay)
                || inbound
                    .http()
                    .is_some_and(weneed_config_adapter::HttpInboundPlan::udp_relay)
                || inbound
                    .socks()
                    .is_some_and(weneed_config_adapter::SocksInboundPlan::udp_relay)
                || inbound
                    .mixed()
                    .is_some_and(weneed_config_adapter::MixedInboundPlan::udp_relay)
                || matches!(
                    inbound.protocol(),
                    weneed_config_adapter::InboundProtocolPlan::VlessReverse(_)
                )
        }) || config.outbounds().iter().any(|outbound| {
            matches!(
                outbound.protocol(),
                OutboundProtocolPlan::VlessReverse(rev) if rev.udp_relay()
            )
        }));
    #[cfg(feature = "tun-tcp")]
    let tun_udp_enabled = (packet_frontend
        && config
            .tun()
            .is_none_or(weneed_config_adapter::NativeTunPlan::udp_enabled))
        || has_direct_udp;
    let unsupported = CoreNativeRawSocksPrepareError::Unsupported;
    if config
        .dns()
        .is_some_and(weneed_config_adapter::DnsPlan::is_explicit_config)
        && !resolution_backend
            .as_ref()
            .is_some_and(ServerResolutionBackend::is_configured)
    {
        return Err(unsupported(
            "configured native DNS requires its Core network owner",
        ));
    }
    if config.outbounds().len() > MAX_NATIVE_OUTBOUNDS {
        return Err(CoreNativeRawSocksPrepareError::TooManyOutbounds {
            count: config.outbounds().len(),
            limit: MAX_NATIVE_OUTBOUNDS,
        });
    }
    let ntp_clock = crate::live_reload::current_registry().map_or_else(
        || Arc::new(crate::ntp_sync::NtpClock::new(config.ntp().enabled)),
        |reg| reg.ntp_clock(),
    );
    ntp_clock.set_enabled(config.ntp().enabled);
    let policy_enforcer = Arc::new(crate::PolicyEnforcer::new(
        config.connection_policy().clone(),
        Arc::clone(&ntp_clock),
    ));
    let event_bus = crate::api_runtime::current_or_new_event_bus();
    let groups = Arc::new(crate::OutboundGroupRegistry::from_config(config));
    groups.set_event_bus(Arc::clone(&event_bus));
    let route_mode = Arc::new(crate::RouteModeController::from_config(config));
    route_mode.set_event_bus(Arc::clone(&event_bus));
    let stats = Arc::new(crate::stats_runtime::StatsCollector::from_plan(config.stats()));
    let log_runtime = if config.is_native() {
        let rt = crate::LogRuntime::new_prepared(config.log());
        crate::log_runtime::set_active_log_runtime(&rt);
        rt
    } else {
        crate::LogRuntime::disabled()
    };
    let resolver = Arc::new(resolver);
    let selector = Arc::new(selector);
    let resolution_backend =
        resolution_backend.unwrap_or_else(|| ServerResolutionBackend::legacy(resolver.clone()));
    let fallback_blackhole;
    let effective_outbounds: &[OutboundHandlerPlan] =
        if config.is_native() && config.outbounds().is_empty() {
            fallback_blackhole = [OutboundHandlerPlan::blackhole("__unused_blackhole__")];
            &fallback_blackhole
        } else {
            config.outbounds()
        };
    let fallback_client;
    let client = if client.is_none() && config.is_native() {
        let roots = crate::live_reload::current_registry()
            .map(|reg| (*reg.default_roots_snapshot()).clone());
        fallback_client = crate::CoreVlessClientConfig::standard(roots).ok();
        fallback_client.as_ref()
    } else {
        client
    };
    let detour_hub = platform.detour_hub().unwrap_or_default();
    let platform = platform
        .with_detour_hub(Some(Arc::clone(&detour_hub)))
        .with_log_runtime(Some(Arc::clone(&log_runtime)));
    let outbound_platforms: Arc<[PlatformNetwork]> =
        build_outbound_platforms(config, effective_outbounds, &platform)?;
    let mut download_platforms: Vec<Option<PlatformNetwork>> =
        build_xhttp_download_platforms(config, effective_outbounds, &platform)?;
    let outbound_netns: Arc<[Option<Box<str>>]> = effective_outbounds
        .iter()
        .map(|outbound| outbound.dial_options().netns.as_deref().map(Box::from))
        .collect();
    #[cfg(feature = "tun-tcp")]
    let active_tun_subnets = ActiveTunSubnets::from_config(config);
    let (routes, native_indices) = TcpDispatcher::from_native_plans(
        effective_outbounds,
        config.routing(),
        SharedWsResolver(Arc::clone(&resolver)),
        SharedWsSelector(Arc::clone(&selector)),
        platform.clone(),
        policy.connect_poll_interval(),
    )
    .map_err(CoreNativeRawSocksPrepareError::Dispatcher)?;
    let inbound = config.tun().map(|tun| Arc::new(InboundIdentity::new(tun.tag(), InboundProtocol::Tun)));
    let tun_inbound_tag: Option<Box<str>> = inbound.as_ref().map(|id| id.tag().into());
    let routes = Arc::new(
        routes
            .with_inbound(inbound.clone())
            .with_fake_ip_backend(Some(resolution_backend.clone()))
            .with_groups(Some(Arc::clone(&groups)))
            .with_policy_enforcer(config, Arc::clone(&policy_enforcer))
            .with_log_runtime(Some(Arc::clone(&log_runtime)))
            .with_stats(Arc::clone(&stats))
            .with_event_bus(Some(Arc::clone(&event_bus)))
            .with_ntp_clock(Some(Arc::clone(&ntp_clock))),
    );
    let outbound_tags: Arc<[Box<str>]> = config.outbounds().iter().map(|o| o.tag().into()).collect();
    let io_counters = Arc::new(RawCounters::default());
    let mut endpoints: BTreeMap<usize, RawNativeEndpoint> = BTreeMap::new();
    let mut trojan_endpoints = BTreeMap::new();
    let mut direct: BTreeMap<usize, u8> = BTreeMap::new();
    let mut blackholes = BTreeSet::new();
    if config.is_native() && config.outbounds().is_empty() {
        blackholes.insert(0);
    }
    for (index, outbound) in config.outbounds().iter().enumerate() {
        match outbound.protocol() {
            OutboundProtocolPlan::Freedom(freedom) => {
                direct.insert(index, freedom.proxy_protocol());
            }
            OutboundProtocolPlan::Blackhole => {
                blackholes.insert(index);
            }
            OutboundProtocolPlan::Vless(_)
            | OutboundProtocolPlan::Trojan(_)
            | OutboundProtocolPlan::Shadowsocks(_)
            | OutboundProtocolPlan::Vmess(_)
            | OutboundProtocolPlan::Http(_)
            | OutboundProtocolPlan::Socks(_)
            | OutboundProtocolPlan::VlessReverse(_)
            | OutboundProtocolPlan::Wireguard(_)
            | OutboundProtocolPlan::Group(_) => {}
            OutboundProtocolPlan::AnyTls(_) => {
                #[cfg(not(feature = "transport-anytls"))]
                return Err(unsupported("AnyTLS transport is disabled"));
            }
            OutboundProtocolPlan::Hysteria2(_) => {
                #[cfg(not(feature = "transport-hysteria2"))]
                return Err(unsupported("Hysteria 2 transport is disabled"));
            }
            OutboundProtocolPlan::Tuic(_) => {
                #[cfg(not(feature = "transport-tuic"))]
                return Err(unsupported("TUIC transport is disabled"));
            }
        }
    }
    let native_vless_ipv6 = config.is_native();
    let allow_ipv6_direct = native_vless_ipv6 && !direct.is_empty();
    let accepts_ipv6 = allow_ipv6_direct
        || config.outbounds().iter().any(|outbound| {
            matches!(
                outbound.protocol(),
                OutboundProtocolPlan::AnyTls(_)
                    | OutboundProtocolPlan::Hysteria2(_)
                    | OutboundProtocolPlan::Tuic(_)
                    | OutboundProtocolPlan::Trojan(_)
                    | OutboundProtocolPlan::Shadowsocks(_)
                    | OutboundProtocolPlan::Vmess(_)
            ) || (native_vless_ipv6
                && (matches!(
                    outbound.protocol(),
                    OutboundProtocolPlan::Vless(_)
                    | OutboundProtocolPlan::Http(_)
                    | OutboundProtocolPlan::VlessReverse(_)
                    | OutboundProtocolPlan::Wireguard(_)
                ) || matches!(
                    outbound.protocol(),
                    OutboundProtocolPlan::Socks(socks)
                        if socks.version() == weneed_config_adapter::SocksOutboundVersion::V5
                            && socks.tcp_relay()
                )))
        });
    let mut physical_resolution = Vec::new();
    #[cfg(feature = "transport-anytls")]
    let mut anytls = AnyTlsRegistry::default();
    #[cfg(feature = "transport-hysteria2")]
    let mut hysteria2 = Hysteria2Registry::default();
    #[cfg(feature = "transport-tuic")]
    let mut tuic = TuicRegistry::default();
    #[cfg(feature = "transport-grpc")]
    let mut grpc = crate::grpc_client::GrpcClientRegistry::default();
    #[cfg(feature = "transport-mkcp")]
    let mkcp = config
        .outbounds()
        .iter()
        .any(|outbound| {
            outbound
                .stream()
                .and_then(weneed_config_adapter::StreamPlan::mkcp)
                .is_some()
        })
        .then(|| {
            let capacity = policy.listener().max_active_sessions();
            #[cfg(feature = "tun-tcp")]
            let capacity = if tun_udp_enabled {
                capacity.saturating_add(crate::tun_udp::MAX_TUN_UDP_SESSIONS)
            } else {
                capacity
            };
            // A session that already released its frontend can still be finishing
            // the bounded on-wire close exchange.
            crate::mkcp::client::ClientDrivers::new(capacity.saturating_mul(2))
        });
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    let quic = config
        .outbounds()
        .iter()
        .filter_map(|outbound| outbound.stream())
        .any(|stream| {
            #[cfg(feature = "transport-xhttp-h3")]
            if crate::xhttp_h3_outbound::is_h3(stream)
                || crate::xhttp_h3_outbound::has_h3_download(stream)
            {
                return true;
            }
            cfg!(feature = "transport-quic") && stream.quic().is_some()
        })
        .then(|| {
            let capacity = policy.listener().max_active_sessions();
            #[cfg(feature = "tun-tcp")]
            let capacity = if tun_udp_enabled {
                capacity.saturating_add(crate::tun_udp::MAX_TUN_UDP_SESSIONS)
            } else {
                capacity
            };
            let reg = crate::vless_quic::client::ClientRegistry::new(
                capacity.saturating_mul(2),
                policy.listener().max_pending_handshakes(),
            );
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            let reg = reg.with_shared_memory_budget(Arc::clone(&resource_budgets.quic_memory));
            Arc::new(reg)
        });
    #[cfg(feature = "transport-xhttp")]
    let xhttp_tasks = config
        .outbounds()
        .iter()
        .any(|outbound| {
            let Some(stream) = outbound.stream() else {
                return false;
            };
            let h1_packets = crate::xhttp_h1_packet_outbound::uses_native_upload(outbound);
            let raw_download = crate::xhttp_h1_outbound::is_streaming(stream);
            #[cfg(feature = "transport-xhttp-h3")]
            let raw_download = raw_download || crate::xhttp_h3_outbound::is_h3(stream);
            h1_packets || (raw_download && crate::xhttp_h2_outbound::has_download(stream))
                || crate::xhttp_h2_outbound::uses_native_upload(outbound)
        })
        .then(|| Arc::new(crate::xhttp_tcp_tasks::XhttpTcpTasks::new()));
    for index in native_indices {
        let Some(outbound) = config.outbounds().get(index) else {
            return Err(unsupported("outbound slot index out of bounds"));
        };
        if ws_domain_mode == WsDomainResolutionMode::Startup
            && cfg!(feature = "transport-ws")
            && outbound
                .stream()
                .is_some_and(|stream| stream.network() == StreamNetwork::Ws)
            && raw_physical_target(outbound)
                .is_some_and(|(addr, _, _)| matches!(addr, AddressPlan::Domain(_)))
            && config
                .routing()
                .is_some_and(|routing| routing.strategy() != RoutingDomainStrategy::AsIs)
        {
            return Err(unsupported(
                "non-AsIs routing with startup-only WS physical domain",
            ));
        }
        let outbound_platform = outbound_platforms
            .get(index)
            .cloned()
            .unwrap_or_else(|| platform.clone());
        let download_platform = download_platforms.get_mut(index).and_then(Option::take);
        #[allow(unused_mut, reason = "transport owner configuration is feature-gated")]
        let mut endpoint = RawNativeEndpoint::prepare(
            outbound,
            crate::raw_native::RawNativePrepareInputs {
                platform: outbound_platform,
                download_platform,
                client,
                counters: Arc::clone(&io_counters),
                resolution_backend: Some(resolution_backend.clone()),
                selector: selector.clone(),
                ws_domain_mode,
                quic_general: config.quic(),
                quic_limits: config.quic_limits(),
            },
        )
        .map_err(|error| match error {
            RawNativePrepareError::Unsupported(reason) => unsupported(reason),
            RawNativePrepareError::Vless(error) => CoreNativeRawSocksPrepareError::Endpoint(error),
            RawNativePrepareError::Vmess(error) => {
                CoreNativeRawSocksPrepareError::VmessEndpoint(error)
            }
        })?;
        #[cfg(feature = "transport-grpc")]
        if let Some(pool) = endpoint.grpc_mut() {
            pool.configure_policy(policy.grpc());
            grpc.register(pool);
        }
        #[cfg(feature = "transport-mkcp")]
        if let (RawNativeEndpoint::Vless(endpoint), Some(owner)) = (&mut endpoint, &mkcp) {
            endpoint.set_mkcp_driver_owner(owner);
        }
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        if let (RawNativeEndpoint::Vless(endpoint), Some(owner)) = (&mut endpoint, &quic) {
            endpoint.set_quic_registry(owner);
        }
        #[cfg(feature = "transport-xhttp")]
        if let (RawNativeEndpoint::Vless(endpoint), Some(owner)) = (&mut endpoint, &xhttp_tasks) {
            endpoint.set_xhttp_tcp_registry(owner);
        }
        endpoint.set_ntp_clock(Some(Arc::clone(&ntp_clock)));
        #[cfg(feature = "experimental-vless-raw-async")]
        if let RawNativeEndpoint::Vless(endpoint) = &mut endpoint {
            match outbound.protocol() {
                OutboundProtocolPlan::Vless(vless) => {
                    endpoint.init_mux_pool(vless);
                }
                OutboundProtocolPlan::Trojan(trojan) => {
                    if let Some(native) = trojan.native() {
                        endpoint.init_trojan_mux_pool(native);
                    }
                }
                OutboundProtocolPlan::Vmess(vmess) => {
                    if let Some(native) = vmess.native() {
                        endpoint.init_mux_pool_vmess(native);
                    }
                }
                OutboundProtocolPlan::Shadowsocks(ss) => {
                    endpoint.init_shadowsocks_mux_pool(ss);
                }
                _ => {}
            }
        }
        if let Some((AddressPlan::Domain(domain), port, physical_resolver)) =
            raw_physical_target(outbound)
            && let Some(slot) = endpoint.startup_physical_address_slot()
        {
            let domain = DomainName::new(domain).map_err(|_| {
                CoreNativeRawSocksPrepareError::Endpoint(VlessRawPrepareError::Configuration(
                    "invalid WS physical domain",
                ))
            })?;
            let backend = resolution_backend.clone();
            physical_resolution.push(
                WsPhysicalResolution::new(
                    index,
                    domain,
                    port,
                    backend,
                    selector.clone(),
                    slot,
                )
                .with_named_resolver(physical_resolver),
            );
        }
        #[cfg(feature = "transport-anytls")]
        if let RawNativeEndpoint::AnyTls(endpoint) = &endpoint {
            anytls.register(index, endpoint.client());
        }
        #[cfg(feature = "transport-hysteria2")]
        if let RawNativeEndpoint::Hysteria2(endpoint) = &endpoint {
            hysteria2.register(index, (**endpoint).clone());
        }
        #[cfg(feature = "transport-tuic")]
        if let RawNativeEndpoint::Tuic(endpoint) = &endpoint {
            tuic.register(index, (**endpoint).clone());
        }
        endpoints.insert(index, endpoint);
    }
    for (index, outbound) in config.outbounds().iter().enumerate() {
        if !matches!(
            outbound.protocol(),
            OutboundProtocolPlan::Trojan(trojan) if trojan.native().is_none()
        ) {
            continue;
        }
        let outbound_platform = outbound_platforms
            .get(index)
            .cloned()
            .unwrap_or_else(|| platform.clone());
        let endpoint = TrojanEndpoint::prepare(
            outbound,
            outbound_platform,
            Arc::clone(&io_counters),
            Some(resolution_backend.clone()),
            selector.clone(),
        )
        .map_err(CoreNativeRawSocksPrepareError::Endpoint)?;
        trojan_endpoints.insert(index, endpoint.clone());
        endpoints.insert(index, RawNativeEndpoint::Trojan(Box::new(endpoint)));
    }
    let (portal_registry, _) = crate::vless_reverse::PortalRegistry::from_config(
        config,
        crate::vless_reverse::current_reverse_handoff().as_ref(),
    )
    .map_err(|_| unsupported("vlessReverse runtime initialization failed"))?;
    let portal_registry = Arc::new(portal_registry);
    let mut portal_refs: Vec<crate::vless_reverse::PortalOutboundEndpoint> = Vec::new();
    for (index, outbound) in config.outbounds().iter().enumerate() {
        if !matches!(
            outbound.protocol(),
            OutboundProtocolPlan::Http(_)
                | OutboundProtocolPlan::Socks(_)
                | OutboundProtocolPlan::VlessReverse(_)
        ) {
            continue;
        }
        let outbound_platform = outbound_platforms
            .get(index)
            .cloned()
            .unwrap_or_else(|| platform.clone());
        let endpoint = RawNativeEndpoint::prepare(
            outbound,
            crate::raw_native::RawNativePrepareInputs {
                platform: outbound_platform,
                download_platform: None,
                client,
                counters: Arc::clone(&io_counters),
                resolution_backend: Some(resolution_backend.clone()),
                selector: selector.clone(),
                ws_domain_mode,
                quic_general: config.quic(),
                quic_limits: config.quic_limits(),
            },
        )
        .map_err(|error| match error {
            RawNativePrepareError::Unsupported(reason) => unsupported(reason),
            RawNativePrepareError::Vless(error) => CoreNativeRawSocksPrepareError::Endpoint(error),
            RawNativePrepareError::Vmess(error) => {
                CoreNativeRawSocksPrepareError::VmessEndpoint(error)
            }
        })?;
        if let RawNativeEndpoint::VlessReverse(ep) = &endpoint {
            portal_refs.push((**ep).clone());
        }
        endpoints.insert(index, endpoint);
    }
    let portal_ref_slice: Vec<&crate::vless_reverse::PortalOutboundEndpoint> =
        portal_refs.iter().collect();
    portal_registry.bind_endpoints(&portal_ref_slice);
    #[cfg(feature = "transport-grpc")]
    let grpc = (!grpc.is_empty()).then_some(grpc);
    let counters = Arc::new(DispatcherCounters::default());
    let registry = Arc::new(RawRegistry::default());
    #[cfg(feature = "tun-tcp")]
    let streams = if packet_frontend || has_direct_udp {
        resource_budgets.streams.clone()
    } else {
        crate::connection_budget::StreamBudget::default()
    };
    #[cfg(not(feature = "tun-tcp"))]
    let streams = if !config.endpoints().is_empty() {
        resource_budgets.streams.clone()
    } else {
        crate::connection_budget::StreamBudget::default()
    };
    let mut wireguard_endpoints: BTreeMap<Box<str>, Arc<crate::wireguard::WireguardEndpointRuntime>> =
        BTreeMap::new();
    for ep_plan in config.wireguard_endpoints() {
        let ep_dial = build_wireguard_endpoint_platform(config, &ep_plan.dial.options, &platform)?;
        let ep_runtime = Arc::new(
            crate::wireguard::WireguardEndpointRuntime::new(
                Arc::clone(ep_plan),
                ep_dial.platform,
                #[cfg(target_os = "linux")]
                ep_dial.netns,
                resolution_backend.clone(),
                Arc::clone(&policy_enforcer),
                Arc::clone(&stats) as crate::stats_runtime::DynStatsCollector,
                Arc::clone(&ntp_clock),
                streams.clone(),
                Arc::clone(&io_counters),
            )
            .with_resource_budgets(Some(Arc::clone(&resource_budgets))),
        );
        detour_hub.register_wireguard_runtime(ep_plan.tag.clone(), &ep_runtime);
        wireguard_endpoints.insert(ep_plan.tag.clone(), ep_runtime);
    }
    for (index, outbound) in config.outbounds().iter().enumerate() {
        if let OutboundProtocolPlan::Wireguard(wg_plan) = outbound.protocol()
            && let Some(ep_rt) = wireguard_endpoints.get(&wg_plan.tag)
        {
            endpoints.insert(index, RawNativeEndpoint::Wireguard(Arc::clone(ep_rt)));
        }
    }
    let wireguard_start_order = compute_wireguard_start_order(config, &wireguard_endpoints);
    let dns_hijack = config
        .routing()
        .is_some_and(weneed_config_adapter::RoutingPlan::hijacks_dns)
        .then(|| {
            resolution_backend.configured_slot().map(|slot| {
                let query_timeout = config
                    .dns()
                    .and_then(weneed_config_adapter::DnsPlan::native)
                    .map_or(
                        Duration::from_secs(4),
                        weneed_config_adapter::NativeDnsPlan::timeout_limit,
                    );
                crate::tun_dns::SocketDnsHijack::new(
                    slot,
                    platform.network_authority().clone(),
                    query_timeout,
                )
            })
        })
        .flatten();
    #[cfg(feature = "tun-tcp")]
    let udp = if tun_udp_enabled {
        let (udp_routes, _) = TcpDispatcher::from_native_plans(
            effective_outbounds,
            config.routing(),
            SharedWsResolver(Arc::clone(&resolver)),
            SharedWsSelector(Arc::clone(&selector)),
            platform.clone(),
            policy.connect_poll_interval(),
        )
        .map_err(CoreNativeRawSocksPrepareError::Dispatcher)?;
        let udp = crate::tun_udp_outbound::Dispatcher::new(
            NativeRoutePlanner::new(
                udp_routes
                    .with_inbound(inbound)
                    .with_fake_ip_backend(Some(resolution_backend.clone()))
                    .with_groups(Some(Arc::clone(&groups)))
                    .with_policy_enforcer(config, Arc::clone(&policy_enforcer))
                    .with_event_bus(Some(Arc::clone(&event_bus)))
                    .with_ntp_clock(Some(Arc::clone(&ntp_clock))),
                resolution_backend.clone(),
                platform.network_authority().clone(),
                allow_ipv6_direct,
            )
            .with_dns_hijack(dns_hijack.clone()),
            config,
            platform.clone(),
            &trojan_endpoints,
            &endpoints,
            Some(&resolution_backend),
            &(selector.clone() as Arc<dyn AddressSelector>),
        )
        .with_outbound_platforms(Arc::clone(&outbound_platforms))
        .with_active_tun_subnets(active_tun_subnets.clone(), Arc::clone(&outbound_netns))
        .with_stream_budget(streams.clone())
        .with_log_runtime(Arc::clone(&log_runtime))
        .with_ntp_clock(Some(Arc::clone(&ntp_clock)))
        .with_outbound_groups(&groups);
        #[cfg(feature = "transport-legacy-http")]
        let udp = udp.with_legacy_http_endpoints(config, &endpoints);
        Some(Arc::new(udp) as Arc<dyn crate::tun_udp_outbound::TunUdpDispatcher>)
    } else {
        None
    };
    let health_check = groups.needs_health_check().then(|| {
        crate::outbound_group::PreparedHealthCheck::from_config(
            config,
            crate::outbound_group::HealthCheckConfigInputs {
                registry: Arc::clone(&groups),
                platform: &platform,
                live_reload: crate::live_reload::current_registry(),
                raw_endpoints: &endpoints,
                resolution_backend: Some(resolution_backend.clone()),
                fallback_resolver: Some(Arc::clone(&resolver) as Arc<dyn Resolver + Send + Sync>),
                dns_slot: None,
            },
        )
    });
    let inbound_policy_meta: BTreeMap<Box<str>, InboundPolicyMeta> = config
        .inbounds()
        .iter()
        .map(|handler| {
            (
                handler.tag().into(),
                (
                    handler.policy().map(Into::into),
                    handler.handshake_timeout_secs(),
                ),
            )
        })
        .chain(
            config
                .tuns()
                .iter()
                .map(|tun| (tun.tag().into(), (tun.policy().map(Into::into), None))),
        )
        .chain(
            config
                .wireguard_endpoints()
                .map(|ep| (ep.tag.clone(), (ep.policy.clone(), None))),
        )
        .collect();
    let outbound_policy_meta: Box<[OutboundPolicyMeta]> = config
        .outbounds()
        .iter()
        .map(|handler| {
            (
                handler.policy().map(Into::into),
                handler.connect_timeout_secs(),
                outbound_explicit_handshake_timeout_secs(handler),
            )
        })
        .collect();
    let bundle_platform = platform.clone();
    let bundle_resolution_backend = resolution_backend.clone();
    let bundle_selector: Arc<dyn AddressSelector> = selector;
    let bundle_outbound_tags = Arc::clone(&outbound_tags);
    let http_endpoints: Box<[crate::proxy_outbound::HttpOutboundEndpoint]> = endpoints
        .values()
        .filter_map(|endpoint| match endpoint {
            RawNativeEndpoint::Http(ep) => Some((**ep).clone()),
            _ => None,
        })
        .collect();
    #[cfg(feature = "experimental-vless-raw-async")]
    let mux_pools: Box<[Arc<crate::outbound_mux_pool::OutboundMuxPool>]> = endpoints
        .values()
        .flat_map(|endpoint| match endpoint {
            RawNativeEndpoint::Vless(ep) => [ep.mux_pool.clone(), ep.xudp_mux_pool.clone()],
            _ => [None, None],
        })
        .flatten()
        .filter_map(crate::protocols_runtime_bridge::downcast_mux_pool)
        .collect();
    let dispatcher = RawDispatcher {
        routes: NativeRoutePlanner::new(
            routes,
            resolution_backend,
            platform.network_authority().clone(),
            allow_ipv6_direct,
        ),
        endpoints,
        direct,
        blackholes,
        platform,
        outbound_platforms: Arc::clone(&outbound_platforms),
        io_counters: Arc::clone(&io_counters),
        counters: Arc::clone(&counters),
        registry: Arc::clone(&registry),
        outbound_tags,
        tun_inbound_tag,
        stats: Arc::clone(&stats),
        log_runtime: Arc::clone(&log_runtime),
        capabilities: RawDispatcherCapabilities {
            accepts_ipv6,
            native_vless_ipv6,
            is_native: config.is_native(),
        },
        policy_enforcer: Arc::clone(&policy_enforcer),
        inbound_policy_meta,
        outbound_policy_meta,
        #[cfg(feature = "tun-tcp")]
        active_tun_subnets: active_tun_subnets.clone(),
        #[cfg(feature = "tun-tcp")]
        udp_dispatcher: udp.clone(),
        dns_hijack,
        resource_budgets: Arc::clone(&resource_budgets),
        outbound_netns,
    };
    let dispatcher = Arc::new(dispatcher);
    #[cfg(feature = "transport-hysteria2")]
    {
        let disp_dyn: Arc<dyn NativeSocksDispatcher<Session = RawUploadReady>> =
            dispatcher.clone();
        hysteria2.install_dispatcher(&Arc::downgrade(&disp_dyn));
    }
    let detour_shutdown = CancellationToken::new();
    let detour_backend = {
        let disp_dyn: Arc<dyn NativeSocksDispatcher<Session = RawUploadReady>> =
            dispatcher.clone();
        crate::dial_detour::DispatcherDetourBackend::new(
            &disp_dyn,
            #[cfg(feature = "tun-tcp")]
            udp.as_ref(),
            detour_shutdown.clone(),
        )
    };
    let detour = super::DetourBackendLease::new(detour_backend, detour_shutdown);
    detour.install_into(&detour_hub);
    let icmp_router: Arc<dyn crate::wireguard::WgIcmpRouter> = dispatcher.clone();
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    let quic_owner = {
        let (owner, ready) = tokio::sync::watch::channel(None);
        #[cfg(feature = "transport-hysteria2")]
        hysteria2.bind_owner(&ready);
        #[cfg(feature = "transport-tuic")]
        tuic.bind_owner(&ready);
        if let Some(registry) = &quic {
            registry.bind_owner(ready);
        }
        owner
    };
    Ok(RawDispatchBundle {
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        quic_owner,
        #[cfg(feature = "tun-tcp")]
        udp,
        #[cfg(feature = "tun-tcp")]
        streams,
        dispatcher,
        counters,
        registry,
        io_counters,
        stats,
        physical_resolution,
        #[cfg(feature = "transport-anytls")]
        anytls,
        #[cfg(feature = "transport-hysteria2")]
        hysteria2,
        #[cfg(feature = "transport-tuic")]
        tuic,
        #[cfg(feature = "transport-grpc")]
        grpc,
        #[cfg(feature = "transport-mkcp")]
        mkcp,
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        quic,
        #[cfg(feature = "transport-xhttp")]
        xhttp_tasks,
        groups,
        health_check,
        ntp_clock,
        route_mode,
        log_runtime,
        event_bus,
        resource_budgets,
        policy_enforcer,
        platform: bundle_platform,
        resolution_backend: bundle_resolution_backend,
        selector: bundle_selector,
        outbound_tags: bundle_outbound_tags,
        portal_registry,
        #[cfg(feature = "tun-tcp")]
        active_tun_subnets,
        http_endpoints,
        #[cfg(feature = "experimental-vless-raw-async")]
        mux_pools,
        wireguard_endpoints,
        wireguard_start_order,
        icmp_router,
        detour,
    })
}

struct WireguardStartOrderCtx<'a> {
    config: &'a CoreConfigPlan,
    wg_plans: BTreeMap<&'a str, &'a Arc<weneed_config_adapter::NativeWireguardEndpointPlan>>,
    wireguard_endpoints: &'a BTreeMap<Box<str>, Arc<crate::wireguard::WireguardEndpointRuntime>>,
    visited_outbounds: Vec<bool>,
    visited_wg: BTreeSet<Box<str>>,
    order: Vec<Arc<crate::wireguard::WireguardEndpointRuntime>>,
}

impl WireguardStartOrderCtx<'_> {
    fn visit_outbound(&mut self, outbound_index: usize) {
        let Some(visited) = self.visited_outbounds.get_mut(outbound_index) else {
            return;
        };
        if *visited {
            return;
        }
        *visited = true;
        let Some(outbound) = self.config.outbounds().get(outbound_index) else {
            return;
        };
        if let Some(detour_idx) = outbound.dial_options().detour_index {
            self.visit_outbound(detour_idx);
        }
        match outbound.protocol() {
            OutboundProtocolPlan::Wireguard(wg) => self.visit_wg(&wg.tag),
            OutboundProtocolPlan::Group(group) => {
                for &member_idx in group.member_indices() {
                    self.visit_outbound(member_idx);
                }
                match group.variant() {
                    weneed_config_adapter::NativeOutboundGroupVariant::UrlTest {
                        fallback_outbound_index: Some(idx),
                        ..
                    }
                    | weneed_config_adapter::NativeOutboundGroupVariant::Fallback {
                        fallback_outbound_index: Some(idx),
                        ..
                    }
                    | weneed_config_adapter::NativeOutboundGroupVariant::LoadBalance {
                        fallback_outbound_index: Some(idx),
                        ..
                    } => {
                        self.visit_outbound(*idx);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn visit_wg(&mut self, tag: &str) {
        if self.visited_wg.contains(tag) {
            return;
        }
        self.visited_wg.insert(Box::from(tag));
        if let Some(ep_plan) = self.wg_plans.get(tag)
            && let Some(detour_idx) = ep_plan.dial.options.detour_index
        {
            self.visit_outbound(detour_idx);
        }
        if let Some(ep_rt) = self.wireguard_endpoints.get(tag) {
            self.order.push(Arc::clone(ep_rt));
        }
    }
}

pub(super) fn compute_wireguard_start_order(
    config: &CoreConfigPlan,
    wireguard_endpoints: &BTreeMap<Box<str>, Arc<crate::wireguard::WireguardEndpointRuntime>>,
) -> Box<[Arc<crate::wireguard::WireguardEndpointRuntime>]> {
    if wireguard_endpoints.is_empty() {
        return Vec::new().into_boxed_slice();
    }
    let wg_plans = config
        .wireguard_endpoints()
        .map(|ep| (ep.tag.as_ref(), ep))
        .collect();
    let mut ctx = WireguardStartOrderCtx {
        config,
        wg_plans,
        wireguard_endpoints,
        visited_outbounds: vec![false; config.outbounds().len()],
        visited_wg: BTreeSet::new(),
        order: Vec::with_capacity(wireguard_endpoints.len()),
    };
    for tag in wireguard_endpoints.keys() {
        ctx.visit_wg(tag);
    }
    ctx.order.into_boxed_slice()
}

#[cfg(all(test, feature = "transport-ws"))]
mod a37_native_ws_scoped_resolution_tests {
    use super::*;
    use std::net::IpAddr;
    use std::time::Duration;
    use weneed_routing_core::{DomainName, ResolveError, ResolveQuery};

    #[derive(Clone, Copy)]
    struct StaticNoDns;
    impl Resolver for StaticNoDns {
        fn lookup(
            &self,
            _domain: &DomainName,
            _query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            panic!("pure native WS preparation must not resolve at startup")
        }
    }

    #[derive(Clone, Copy)]
    struct FirstAddr;
    impl AddressSelector for FirstAddr {
        fn select(&self, _addresses: &[IpAddr]) -> usize {
            0
        }
    }

    fn test_host_policy() -> CoreHostPolicy {
        let poll = Duration::from_millis(10);
        let handshake = crate::SocksHandshakePolicy::new(Duration::from_secs(1), poll).unwrap();
        let session =
            crate::SocksSessionPolicy::new(handshake, Duration::from_secs(1), poll).unwrap();
        let listener =
            crate::SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(1), session).unwrap();
        CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(2)).unwrap()
    }

    #[test]
    fn a37_native_non_tun_ws_outbound_uses_scoped_resolution_and_accepts_ipv6_non_asis() {
        let native = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "local",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 28201},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{
                    "tag": "ws-v6",
                    "protocol": "vless",
                    "server": {"address": "ws-node.example.invalid", "port": 443},
                    "dial": {"ipStrategy": "ipv6Only"},
                    "transport": {"type": "ws", "settings": {"path": "/a37"}},
                    "security": {"type": "tls", "settings": {"serverName": "ws-node.example.invalid"}},
                    "settings": {"uuid": "dddddddd-dddd-dddd-dddd-dddddddddddd"}
                }],
                "route": {
                    "final": "ws-v6"
                }
            }"#,
        )
        .expect("parse native WS IPv6 non-AsIs config");

        let bundle = super::super::prepare(
            &native,
            StaticNoDns,
            FirstAddr,
            PlatformNetwork::default(),
            test_host_policy(),
            None,
            Some(ServerResolutionBackend::configured(Arc::new(
                std::sync::OnceLock::new(),
            ))),
        )
        .expect("native non-TUN WS outbound must use Scoped resolution and succeed with non-AsIs + ipv6Only");

        assert!(
            bundle.physical_resolution.is_empty(),
            "native WS domains must not be queued for startup resolution"
        );
        let v6_target = crate::socks_handshake::SocksConnectHost::Ip(std::net::Ipv6Addr::LOCALHOST.into());
        assert!(bundle.dispatcher.accepts_target(&v6_target));
    }
}
