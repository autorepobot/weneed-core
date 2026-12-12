// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Raw TCP outbound preparation and dispatch over the common route selector.
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use weneed_config_adapter::{
    AddressPlan, CoreConfigPlan, OutboundHandlerPlan, OutboundProtocolPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Resolver};

#[cfg(feature = "transport-anytls")]
use crate::anytls_native::AnyTlsRegistry;
#[cfg(feature = "transport-hysteria2")]
use crate::hysteria2::Hysteria2Registry;
#[cfg(feature = "transport-tuic")]
use crate::tuic::TuicRegistry;
use crate::native_socks_transport::NativeSocksDispatcher;
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_raw_async_session::RawUploadReady;
use crate::tcp_dispatcher::DispatcherCounters;
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{RawCounters, RawRegistry};
use crate::vmess_raw_native::VmessRawPrepareError;
use crate::ws_resolution::WsPhysicalResolution;
use crate::{
    CoreHostPolicy, CoreVlessClientConfig, PlatformNetwork, SocksListenerBuildError,
    TcpDispatcherBuildError,
};

pub(super) type InboundPolicyMeta = (Option<Box<str>>, Option<u64>);
pub(super) type OutboundPolicyMeta = (Option<Box<str>>, Option<u64>, Option<u64>);

pub(super) const MAX_NATIVE_OUTBOUNDS: usize = 65535;

pub(super) fn raw_physical_target(
    outbound: &OutboundHandlerPlan,
) -> Option<(&AddressPlan, u16, Option<weneed_routing_core::DnsResolverId>)> {
    match outbound.protocol() {
        OutboundProtocolPlan::Vless(vless) => {
            Some((vless.address(), vless.port(), vless.physical_resolver()))
        }
        OutboundProtocolPlan::Trojan(trojan) => trojan
            .native()
            .and_then(|native| {
                native
                    .tcp_endpoint()
                    .map(|(addr, port)| (addr, port, native.physical_resolver()))
            }),
        OutboundProtocolPlan::Vmess(vmess) => vmess
            .native()
            .filter(|native| !native.is_unix())
            .map(|native| (native.address(), native.port(), native.physical_resolver())),
        OutboundProtocolPlan::Shadowsocks(ss) => ss
            .tcp_endpoint()
            .map(|(addr, port)| (addr, port, ss.physical_resolver())),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreNativeRawSocksPrepareError {
    Unsupported(&'static str),
    TooManyOutbounds {
        count: usize,
        limit: usize,
    },
    Listener(SocksListenerBuildError),
    Dispatcher(TcpDispatcherBuildError),
    Endpoint(VlessRawPrepareError),
    VmessEndpoint(VmessRawPrepareError),
}
impl fmt::Display for CoreNativeRawSocksPrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "native raw SOCKS preparation: {self:?}")
    }
}
impl std::error::Error for CoreNativeRawSocksPrepareError {}

pub(crate) struct RawDispatchBundle {
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub(crate) quic_owner: tokio::sync::watch::Sender<Option<tokio::runtime::Handle>>,
    #[cfg(feature = "tun-tcp")]
    pub(crate) udp: Option<Arc<dyn crate::tun_udp_outbound::TunUdpDispatcher>>,
    #[cfg(feature = "tun-tcp")]
    pub(crate) streams: crate::connection_budget::StreamBudget,
    pub(crate) dispatcher: Arc<dyn NativeSocksDispatcher<Session = RawUploadReady>>,
    pub(crate) counters: Arc<DispatcherCounters>,
    pub(crate) registry: Arc<RawRegistry>,
    pub(crate) io_counters: Arc<RawCounters>,
    pub(crate) stats: Arc<crate::stats_runtime::StatsCollector>,
    pub(crate) physical_resolution: Vec<WsPhysicalResolution>,
    #[cfg(feature = "transport-anytls")]
    pub(crate) anytls: AnyTlsRegistry,
    #[cfg(feature = "transport-hysteria2")]
    pub(crate) hysteria2: Hysteria2Registry,
    #[cfg(feature = "transport-tuic")]
    pub(crate) tuic: TuicRegistry,
    #[cfg(feature = "transport-grpc")]
    pub(crate) grpc: Option<crate::grpc_client::GrpcClientRegistry>,
    #[cfg(feature = "transport-mkcp")]
    pub(crate) mkcp: Option<crate::mkcp::client::ClientDrivers>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub(crate) quic: Option<Arc<crate::vless_quic::client::ClientRegistry>>,
    #[cfg(feature = "transport-xhttp")]
    pub(crate) xhttp_tasks: Option<Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>>,
    pub(crate) groups: Arc<crate::OutboundGroupRegistry>,
    pub(crate) health_check: Option<crate::outbound_group::PreparedHealthCheck>,
    pub(crate) ntp_clock: Arc<crate::ntp_sync::NtpClock>,
    pub(crate) route_mode: Arc<crate::RouteModeController>,
    pub(crate) log_runtime: Arc<crate::LogRuntime>,
    pub(crate) event_bus: Arc<crate::EventBus>,
    pub(crate) resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    pub(crate) policy_enforcer: Arc<crate::PolicyEnforcer>,
    pub(crate) platform: PlatformNetwork,
    pub(crate) resolution_backend: ServerResolutionBackend,
    pub(crate) selector: Arc<dyn AddressSelector>,
    pub(crate) outbound_tags: Arc<[Box<str>]>,
    pub(crate) portal_registry: Arc<crate::vless_reverse::PortalRegistry>,
    #[cfg(feature = "tun-tcp")]
    pub(crate) active_tun_subnets: ActiveTunSubnets,
    http_endpoints: Box<[crate::proxy_outbound::HttpOutboundEndpoint]>,
    #[cfg(feature = "experimental-vless-raw-async")]
    mux_pools: Box<[Arc<crate::outbound_mux_pool::OutboundMuxPool>]>,
    pub(crate) wireguard_endpoints:
        BTreeMap<Box<str>, Arc<crate::wireguard::WireguardEndpointRuntime>>,
    pub(crate) wireguard_start_order: Box<[Arc<crate::wireguard::WireguardEndpointRuntime>]>,
    pub(crate) icmp_router: Arc<dyn crate::wireguard::WgIcmpRouter>,
    pub(crate) detour: DetourBackendLease,
}

#[derive(Clone)]
pub(crate) struct DetourBackendLease {
    backend: Arc<crate::dial_detour::DispatcherDetourBackend>,
    shutdown: CancellationToken,
}

impl DetourBackendLease {
    pub(crate) fn new(
        backend: Arc<crate::dial_detour::DispatcherDetourBackend>,
        shutdown: CancellationToken,
    ) -> Self {
        Self { backend, shutdown }
    }

    pub(crate) fn install_into(&self, hub: &crate::dial_detour::DetourHub) {
        hub.install(&(Arc::clone(&self.backend) as Arc<dyn crate::dial_detour::DetourBackend>));
    }

    pub(crate) fn cancel(&self) {
        self.shutdown.cancel();
    }
}

pub(crate) use weneed_platform_net::tun_subnets::ActiveTunSubnets;

impl RawDispatchBundle {
    /// Creates a shared co-hosted view for standalone proxy inbounds sharing one TUN owner's
    /// dispatcher, resolvers, outbound groups, stats, and pools. Single-owner startup/cleanup
    /// slots remain owned exclusively by the primary TUN owner.
    #[cfg(feature = "tun-tcp")]
    pub(crate) fn clone_for_cohosted_inbounds(&self) -> Self {
        Self {
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            quic_owner: self.quic_owner.clone(),
            udp: self.udp.clone(),
            streams: self.streams.clone(),
            dispatcher: Arc::clone(&self.dispatcher),
            counters: Arc::clone(&self.counters),
            registry: Arc::clone(&self.registry),
            io_counters: Arc::clone(&self.io_counters),
            stats: Arc::clone(&self.stats),
            physical_resolution: Vec::new(),
            #[cfg(feature = "transport-anytls")]
            anytls: self.anytls.clone(),
            #[cfg(feature = "transport-hysteria2")]
            hysteria2: self.hysteria2.clone(),
            #[cfg(feature = "transport-tuic")]
            tuic: self.tuic.clone(),
            #[cfg(feature = "transport-grpc")]
            grpc: self.grpc.clone(),
            #[cfg(feature = "transport-mkcp")]
            mkcp: self.mkcp.clone(),
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            quic: self.quic.clone(),
            #[cfg(feature = "transport-xhttp")]
            xhttp_tasks: self.xhttp_tasks.clone(),
            groups: Arc::clone(&self.groups),
            health_check: None,
            ntp_clock: Arc::clone(&self.ntp_clock),
            route_mode: Arc::clone(&self.route_mode),
            log_runtime: Arc::clone(&self.log_runtime),
            event_bus: Arc::clone(&self.event_bus),
            resource_budgets: Arc::clone(&self.resource_budgets),
            policy_enforcer: Arc::clone(&self.policy_enforcer),
            platform: self.platform.clone(),
            resolution_backend: self.resolution_backend.clone(),
            selector: Arc::clone(&self.selector),
            outbound_tags: Arc::clone(&self.outbound_tags),
            portal_registry: Arc::clone(&self.portal_registry),
            active_tun_subnets: self.active_tun_subnets.clone(),
            http_endpoints: self.http_endpoints.clone(),
            #[cfg(feature = "experimental-vless-raw-async")]
            mux_pools: self.mux_pools.clone(),
            wireguard_endpoints: self.wireguard_endpoints.clone(),
            wireguard_start_order: Vec::new().into_boxed_slice(),
            icmp_router: Arc::clone(&self.icmp_router),
            detour: self.detour.clone(),
        }
    }

    pub(crate) async fn shutdown_http_h2_pools(&self) {
        self.detour.cancel();
        for endpoint in &self.http_endpoints {
            endpoint.shutdown_pool().await;
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        for pool in &self.mux_pools {
            pool.shutdown().await;
        }
    }
}

pub(super) struct ResolutionContext {
    pub(super) backend: Option<ServerResolutionBackend>,
    pub(super) packet_frontend: bool,
}

pub(crate) fn prepare<R, S>(
    config: &CoreConfigPlan,
    resolver: R,
    selector: S,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    client: Option<&CoreVlessClientConfig>,
    resolution_backend: Option<ServerResolutionBackend>,
) -> Result<RawDispatchBundle, CoreNativeRawSocksPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    prepare::prepare_inner(
        config,
        resolver,
        selector,
        platform,
        policy,
        client,
        ResolutionContext {
            backend: resolution_backend,
            packet_frontend: false,
        },
    )
}

/// TUN has a persistent configured DNS owner. WS domains follow that owner's
/// scoped cache/TTL and admission rather than a one-shot listener initializer.
#[cfg(feature = "tun-tcp")]
pub(crate) fn prepare_tun<R, S>(
    config: &CoreConfigPlan,
    resolver: R,
    selector: S,
    platform: PlatformNetwork,
    policy: CoreHostPolicy,
    client: Option<&CoreVlessClientConfig>,
    resolution_backend: Option<ServerResolutionBackend>,
) -> Result<RawDispatchBundle, CoreNativeRawSocksPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    prepare::prepare_inner(
        config,
        resolver,
        selector,
        platform,
        policy,
        client,
        ResolutionContext {
            backend: resolution_backend,
            packet_frontend: true,
        },
    )
}


mod prepare;
mod dispatcher;
mod platforms;

#[cfg(target_os = "linux")]
pub(crate) use platforms::{
    LinuxNetnsHandle, LinuxNetnsMap, current_linux_external_excluded_ifname,
    current_linux_netns_map, enter_linux_netns_map_scope, resolve_linux_netns_for_config,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::sync::OnceLock;
    use std::time::Duration;
    use weneed_config_adapter::parse_native_config_json;
    use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery};

    use crate::SocksConnectHost;

    struct NoDns;
    impl Resolver for NoDns {
        fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
            panic!("pure mixed preparation must not resolve")
        }
    }

    fn policy() -> CoreHostPolicy {
        let poll = Duration::from_millis(10);
        let handshake = crate::SocksHandshakePolicy::new(Duration::from_secs(1), poll).unwrap();
        let session =
            crate::SocksSessionPolicy::new(handshake, Duration::from_secs(1), poll).unwrap();
        let listener =
            crate::SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(1), session).unwrap();
        CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(2)).unwrap()
    }

    #[test]
    fn mixed_prepare_duplicate_tag_is_rejected_at_native_parse() {
        let value = serde_json::json!({
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},"settings":{"versions":["5"],"udpRelay":false}}],
            "outbound":[
                {"tag":"same","protocol":"direct"},
                {"tag":"same","protocol":"direct"}
            ],
            "route":{"final":"same"}
        });
        assert!(parse_native_config_json(&value.to_string()).is_err());
    }

    #[test]
    fn mixed_prepare_unknown_route_is_rejected_at_native_parse() {
        let value = serde_json::json!({
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},"settings":{"versions":["5"],"udpRelay":false}}],
            "outbound":[{"tag":"direct","protocol":"direct"}],
            "route":{"rules":[{"when":{"domain":["missing.invalid"]},"action":{"type":"route","outbound":"missing"}}],"final":"direct"}
        });
        assert!(parse_native_config_json(&value.to_string()).is_err());
    }

    #[test]
    fn mixed_prepare_outbound_bound_is_typed_and_has_no_effects() {
        use std::fmt::Write as _;
        let mut raw = String::with_capacity(65536 * 36 + 256);
        raw.push_str(
            r#"{"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},"settings":{"versions":["5"],"udpRelay":false}}],"outbound":["#,
        );
        for index in 0..=MAX_NATIVE_OUTBOUNDS {
            if index > 0 {
                raw.push(',');
            }
            write!(raw, r#"{{"tag":"b-{index}","protocol":"direct"}}"#).unwrap();
        }
        raw.push_str(r#"],"route":{"final":"b-0"}}"#);
        let config = parse_native_config_json(&raw).unwrap();
        let platform = PlatformNetwork::default();
        let Err(error) = prepare(
            &config,
            NoDns,
            FirstAddress,
            platform.clone(),
            policy(),
            None,
            None,
        ) else {
            panic!("outbound count above MAX_NATIVE_OUTBOUNDS was admitted");
        };
        assert_eq!(platform.report(), crate::PlatformNetworkReport::default());
        assert_eq!(
            error,
            CoreNativeRawSocksPrepareError::TooManyOutbounds {
                count: MAX_NATIVE_OUTBOUNDS + 1,
                limit: MAX_NATIVE_OUTBOUNDS,
            }
        );
    }

    #[test]
    fn mixed_prepare_accepts_ipv6_for_native_vless() {
        let v6_host = SocksConnectHost::Ip(std::net::Ipv6Addr::LOCALHOST.into());
        let native = parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},"settings":{"versions":["5"],"udpRelay":false}}],
                "outbound":[{"tag":"vless","protocol":"vless","server":{"address":"127.0.0.1","port":1443},"settings":{
                    "uuid":"dddddddd-dddd-dddd-dddd-dddddddddddd"
                }}],
                "route":{"final":"vless"}
            }"#,
        )
        .unwrap();
        let native_bundle = prepare(
            &native,
            NoDns,
            FirstAddress,
            PlatformNetwork::default(),
            policy(),
            None,
            Some(ServerResolutionBackend::configured(Arc::new(OnceLock::new()))),
        )
        .unwrap();
        assert!(native_bundle.dispatcher.accepts_target(&v6_host));
    }
}
