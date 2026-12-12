// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

#[cfg(all(feature = "experimental-vless-raw-async", not(feature = "tun-tcp")))]
use weneed_config_adapter::AddressPlan;
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_config_adapter::{
    GeneralQuicLimits, NativeConnectionPolicyPlan, NativeQuicGeneralPlan, NativeStatsPlan,
    OutboundDialOptions,
};
use weneed_config_adapter::{
    CoreConfigPlan, FreedomOutboundPlan, NativeOutboundGroupPlan, OutboundHandlerPlan,
    OutboundProtocolPlan,
};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_routing_core::AddressSelector;

use crate::config_driven_dns::ConfiguredDnsResolver;
use crate::config_driven_dns::state_store::sha256_bytes;
use crate::dial_detour::PlatformNetworkDetourExt as _;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::raw_native::RawNativeEndpoint;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::rule_set_fetcher::{DetourTransportOwners, StartupWsTarget};
use crate::rule_set_fetcher::{DetourMeta, PreparedDetour, TargetHostFamily};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::server_resolution::ServerResolutionBackend;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::vless_raw_state::RawCounters;
use crate::{CoreVlessClientConfig, PlatformNetwork};

use super::detour_backend::PreparedRuleSets;
#[cfg(feature = "experimental-vless-raw-async")]
use super::detour_backend::RuleSetDetourBackend;
#[cfg(all(feature = "experimental-vless-raw-async", not(feature = "tun-tcp")))]
use super::detour_backend::raw_physical_target;
use super::{EventBusRuleSetSink, RuleSetStartupError, TunExcludeDnsMonitor};

#[derive(Clone, Copy)]
pub(super) enum DetourConfigSource<'a> {
    Full(&'a CoreConfigPlan),
    OutboundsOnly {
        outbounds: &'a [weneed_config_adapter::OutboundHandlerPlan],
    },
}

impl<'a> DetourConfigSource<'a> {
    pub(super) fn outbounds(self) -> &'a [weneed_config_adapter::OutboundHandlerPlan] {
        match self {
            Self::Full(c) => c.outbounds(),
            Self::OutboundsOnly { outbounds } => outbounds,
        }
    }

    pub(super) fn wireguard_endpoint(
        self,
        tag: &str,
    ) -> Option<&'a Arc<weneed_config_adapter::NativeWireguardEndpointPlan>> {
        match self {
            Self::Full(c) => c.wireguard_endpoints().find(|ep| ep.tag.as_ref() == tag),
            Self::OutboundsOnly { .. } => None,
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn quic(self) -> NativeQuicGeneralPlan {
        match self {
            Self::Full(c) => c.quic(),
            Self::OutboundsOnly { .. } => NativeQuicGeneralPlan::default(),
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn quic_limits(self) -> GeneralQuicLimits {
        match self {
            Self::Full(c) => c.quic_limits(),
            Self::OutboundsOnly { .. } => GeneralQuicLimits::default(),
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
#[derive(Clone, Copy)]
pub(super) struct DetourTransportNeeds(u8);

#[cfg(feature = "experimental-vless-raw-async")]
impl DetourTransportNeeds {
    const GRPC: u8 = 1 << 0;
    const MKCP: u8 = 1 << 1;
    const QUIC: u8 = 1 << 2;
    const XHTTP: u8 = 1 << 3;

    pub(super) fn from_outbounds(outbounds: &[OutboundHandlerPlan]) -> Self {
        let mut mask = 0u8;
        if cfg!(feature = "transport-grpc")
            && outbounds.iter().any(|o| {
                o.stream()
                    .is_some_and(|s| s.network() == weneed_config_adapter::StreamNetwork::Grpc)
            })
        {
            mask |= Self::GRPC;
        }
        if cfg!(feature = "transport-mkcp")
            && outbounds
                .iter()
                .any(|o| o.stream().and_then(weneed_config_adapter::StreamPlan::mkcp).is_some())
        {
            mask |= Self::MKCP;
        }
        if cfg!(any(feature = "transport-quic", feature = "transport-xhttp-h3"))
            && outbounds.iter().filter_map(|o| o.stream()).any(|s| {
                #[cfg(feature = "transport-xhttp-h3")]
                if crate::xhttp_h3_outbound::is_h3(s)
                    || crate::xhttp_h3_outbound::has_h3_download(s)
                {
                    return true;
                }
                cfg!(feature = "transport-quic") && s.quic().is_some()
            })
        {
            mask |= Self::QUIC;
        }
        if cfg!(feature = "transport-xhttp")
            && outbounds
                .iter()
                .any(|o| o.stream().and_then(weneed_config_adapter::StreamPlan::xhttp).is_some())
        {
            mask |= Self::XHTTP;
        }
        Self(mask)
    }

    #[cfg(feature = "transport-grpc")]
    const fn grpc(self) -> bool {
        (self.0 & Self::GRPC) != 0
    }

    #[cfg(feature = "transport-mkcp")]
    const fn mkcp(self) -> bool {
        (self.0 & Self::MKCP) != 0
    }

    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    const fn quic(self) -> bool {
        (self.0 & Self::QUIC) != 0
    }

    #[cfg(feature = "transport-xhttp")]
    const fn xhttp(self) -> bool {
        (self.0 & Self::XHTTP) != 0
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
struct DetourBaseState<'a> {
    tun_entries: Vec<DetourTunEntry<'a>>,
    excluded_ifnames: Arc<[Box<str>]>,
    ntp_clock: Arc<crate::ntp_sync::NtpClock>,
    policy_enforcer: Arc<crate::PolicyEnforcer>,
    stats: Arc<crate::stats_runtime::StatsCollector>,
    streams: crate::connection_budget::StreamBudget,
    quic_max_memory_bytes: u64,
}

#[cfg(feature = "experimental-vless-raw-async")]
fn build_full_config_detour_state(config: &CoreConfigPlan) -> DetourBaseState<'_> {
    let tun_entries: Vec<DetourTunEntry<'_>> = config
        .tuns()
        .iter()
        .map(|tun| {
            let auto_detect = tun.route().auto_detect_interface();
            let escape_fib = auto_detect
                .then(|| {
                    tun.freebsd()
                        .map(|fb| i32::try_from(fb.escape_routing_table).unwrap_or(i32::MAX))
                        .or(if cfg!(target_os = "freebsd") {
                            Some(1)
                        } else {
                            None
                        })
                })
                .flatten();
            #[cfg(target_os = "linux")]
            let auto_redirect_output_mark = tun
                .auto_redirect()
                .enabled
                .then(|| tun.auto_redirect().output_mark);
            DetourTunEntry {
                netns: tun.netns(),
                auto_detect,
                escape_fib,
                #[cfg(target_os = "linux")]
                auto_redirect_output_mark,
            }
        })
        .collect();
    let excluded_ifnames: Arc<[Box<str>]> = config
        .tuns()
        .iter()
        .filter_map(|tun| tun.interface_name().map(Box::from))
        .collect();
    let ntp_clock = crate::live_reload::current_registry().map_or_else(
        || Arc::new(crate::ntp_sync::NtpClock::new(config.ntp().enabled)),
        |reg| reg.ntp_clock(),
    );
    ntp_clock.set_enabled(config.ntp().enabled);
    let policy_enforcer = Arc::new(crate::PolicyEnforcer::new(
        config.connection_policy().clone(),
        Arc::clone(&ntp_clock),
    ));
    let stats = Arc::new(crate::stats_runtime::StatsCollector::from_plan(
        config.stats(),
    ));
    let scoped_budgets = crate::connection_budget::current_resource_budgets();
    let streams = if let Some(budgets) = &scoped_budgets {
        budgets.streams.clone()
    } else if config.wireguard_endpoints().next().is_none() {
        crate::connection_budget::StreamBudget::default()
    } else {
        crate::connection_budget::StreamBudget::bounded(config.max_streams())
    };
    DetourBaseState {
        tun_entries,
        excluded_ifnames,
        ntp_clock,
        policy_enforcer,
        stats,
        streams,
        quic_max_memory_bytes: config.quic_limits().max_memory_bytes,
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
fn build_outbounds_only_detour_state(source: DetourConfigSource<'_>) -> DetourBaseState<'_> {
    let ntp_clock = crate::live_reload::current_registry().map_or_else(
        || Arc::new(crate::ntp_sync::NtpClock::new(false)),
        |reg| reg.ntp_clock(),
    );
    let policy_enforcer = Arc::new(crate::PolicyEnforcer::new(
        NativeConnectionPolicyPlan::default(),
        Arc::clone(&ntp_clock),
    ));
    let stats = Arc::new(crate::stats_runtime::StatsCollector::from_plan(
        &NativeStatsPlan::default(),
    ));
    let streams = crate::connection_budget::current_resource_budgets().map_or_else(
        crate::connection_budget::StreamBudget::default,
        |budgets| budgets.streams.clone(),
    );
    DetourBaseState {
        tun_entries: Vec::new(),
        excluded_ifnames: Arc::from([]),
        ntp_clock,
        policy_enforcer,
        stats,
        streams,
        quic_max_memory_bytes: source.quic_limits().max_memory_bytes,
    }
}

#[cfg(all(feature = "experimental-vless-raw-async", target_os = "linux"))]
fn build_linux_netns_map(
    source: DetourConfigSource<'_>,
) -> Result<Option<crate::tcp_outbound::raw::LinuxNetnsMap>, RuleSetStartupError> {
    use crate::tcp_outbound::raw::LinuxNetnsMap;

    match source {
        DetourConfigSource::Full(config) => {
            if config.network_namespaces().is_empty()
                && !config
                    .outbounds()
                    .iter()
                    .any(|o| o.dial_options().netns.is_some())
                && !config
                    .wireguard_endpoints()
                    .any(|e| e.dial.options.netns.is_some())
            {
                Ok(None)
            } else {
                Ok(Some(
                    LinuxNetnsMap::from_config(config)
                        .map_err(|_| RuleSetStartupError::DetourUnavailable)?,
                ))
            }
        }
        DetourConfigSource::OutboundsOnly { outbounds } => {
            if outbounds.iter().any(|o| o.dial_options().netns.is_some()) {
                return Err(RuleSetStartupError::DetourUnavailable);
            }
            Ok(None)
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) struct DetourTunEntry<'a> {
    pub(super) netns: Option<&'a str>,
    pub(super) auto_detect: bool,
    pub(super) escape_fib: Option<i32>,
    #[cfg(target_os = "linux")]
    pub(super) auto_redirect_output_mark: Option<u32>,
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) struct DetourDialEnv<'a> {
    pub(super) base_platform: PlatformNetwork,
    pub(super) parent_detour_hub: Option<Arc<crate::dial_detour::DetourHub>>,
    pub(super) tun_entries: Vec<DetourTunEntry<'a>>,
    pub(super) excluded_ifnames: Arc<[Box<str>]>,
    pub(super) active_tun_subnets: crate::tcp_outbound::raw::ActiveTunSubnets,
    #[cfg(target_os = "linux")]
    pub(super) netns_map: Option<crate::tcp_outbound::raw::LinuxNetnsMap>,
    pub(super) ntp_clock: Arc<crate::ntp_sync::NtpClock>,
    pub(super) policy_enforcer: Arc<crate::PolicyEnforcer>,
    pub(super) stats: Arc<crate::stats_runtime::StatsCollector>,
    pub(super) streams: crate::connection_budget::StreamBudget,
    pub(super) selector: Arc<dyn AddressSelector>,
    pub(super) resolution_backend: Option<ServerResolutionBackend>,
    #[cfg(feature = "transport-grpc")]
    pub(super) grpc: Option<Arc<std::sync::Mutex<crate::grpc_client::GrpcClientRegistry>>>,
    #[cfg(feature = "transport-mkcp")]
    pub(super) mkcp: Option<Arc<crate::mkcp::client::ClientDrivers>>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub(super) quic: Option<Arc<crate::vless_quic::client::ClientRegistry>>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) xhttp_tasks: Option<Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>>,
    pub(super) owners: Arc<DetourTransportOwners>,
    pub(super) backend: Arc<RuleSetDetourBackend>,
    pub(super) wireguard_runtimes: HashMap<Box<str>, Arc<crate::wireguard::WireguardEndpointRuntime>>,
}

#[cfg(feature = "experimental-vless-raw-async")]
struct DetourTransportHandles {
    #[cfg(feature = "transport-grpc")]
    grpc: Option<Arc<std::sync::Mutex<crate::grpc_client::GrpcClientRegistry>>>,
    #[cfg(feature = "transport-mkcp")]
    mkcp: Option<Arc<crate::mkcp::client::ClientDrivers>>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    quic: Option<Arc<crate::vless_quic::client::ClientRegistry>>,
    #[cfg(feature = "transport-xhttp")]
    xhttp_tasks: Option<Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>>,
    owners: Arc<DetourTransportOwners>,
}

#[cfg(feature = "experimental-vless-raw-async")]
fn build_detour_transport_handles(
    needs: DetourTransportNeeds,
    quic_max_memory_bytes: u64,
    ntp_clock: &Arc<crate::ntp_sync::NtpClock>,
    backend: &Arc<RuleSetDetourBackend>,
    local_hub: Arc<crate::dial_detour::DetourHub>,
) -> DetourTransportHandles {
    #[cfg(not(any(
        feature = "transport-grpc",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp-h3",
        feature = "transport-xhttp"
    )))]
    let _ = needs;
    #[cfg(feature = "transport-grpc")]
    let grpc = needs.grpc().then(|| {
        Arc::new(std::sync::Mutex::new(
            crate::grpc_client::GrpcClientRegistry::default(),
        ))
    });
    #[cfg(feature = "transport-mkcp")]
    let mkcp = needs
        .mkcp()
        .then(|| Arc::new(crate::mkcp::client::ClientDrivers::new(32)));
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    let quic = needs.quic().then(|| {
        let registry = crate::vless_quic::client::ClientRegistry::new(32, 16);
        let registry = match crate::connection_budget::current_resource_budgets() {
            Some(budgets) => {
                registry.with_shared_memory_budget(Arc::clone(&budgets.quic_memory))
            }
            None => registry.with_memory_budget(quic_max_memory_bytes),
        };
        Arc::new(registry)
    });
    #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
    let _ = quic_max_memory_bytes;
    #[cfg(feature = "transport-xhttp")]
    let xhttp_tasks = needs
        .xhttp()
        .then(|| Arc::new(crate::xhttp_tcp_tasks::XhttpTcpTasks::new()));

    let owners = Arc::new(DetourTransportOwners {
        #[cfg(feature = "transport-grpc")]
        _grpc: grpc.clone(),
        #[cfg(feature = "transport-mkcp")]
        _mkcp: mkcp.clone(),
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        _quic: quic.clone(),
        #[cfg(feature = "transport-xhttp")]
        _xhttp_tasks: xhttp_tasks.clone(),
        _ntp_clock: Some(Arc::clone(ntp_clock)),
        _detour_backend: Some(Arc::clone(backend) as Arc<dyn crate::dial_detour::DetourBackend>),
        _detour_hub: Some(local_hub),
    });

    DetourTransportHandles {
        #[cfg(feature = "transport-grpc")]
        grpc,
        #[cfg(feature = "transport-mkcp")]
        mkcp,
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        quic,
        #[cfg(feature = "transport-xhttp")]
        xhttp_tasks,
        owners,
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl<'a> DetourDialEnv<'a> {
    #[cfg_attr(
        not(target_os = "linux"),
        allow(
            clippy::unnecessary_wraps,
            reason = "Linux netns resolution returns Err(RuleSetStartupError::DetourUnavailable) on target_os = \"linux\""
        )
    )]
    pub(super) fn new(
        source: DetourConfigSource<'a>,
        platform: &PlatformNetwork,
        dns_slot: Option<&Arc<OnceLock<ConfiguredDnsResolver>>>,
        needs: DetourTransportNeeds,
    ) -> Result<Self, RuleSetStartupError> {
        let parent_detour_hub = platform.detour_hub();
        let local_hub = crate::dial_detour::DetourHub::new();
        let backend = Arc::new(RuleSetDetourBackend::new(
            parent_detour_hub.clone(),
            dns_slot.cloned(),
        ));
        local_hub.install(&(backend.clone() as Arc<dyn crate::dial_detour::DetourBackend>));
        let base_platform = platform.clone().with_detour_hub(Some(Arc::clone(&local_hub)));
        let active_tun_subnets = match source {
            DetourConfigSource::Full(config) => {
                crate::tcp_outbound::raw::ActiveTunSubnets::from_config(config)
            }
            DetourConfigSource::OutboundsOnly { .. } => {
                crate::tcp_outbound::raw::ActiveTunSubnets::default()
            }
        };

        #[cfg(target_os = "linux")]
        let netns_map = build_linux_netns_map(source)?;

        let base = match source {
            DetourConfigSource::Full(config) => build_full_config_detour_state(config),
            DetourConfigSource::OutboundsOnly { .. } => build_outbounds_only_detour_state(source),
        };
        let selector: Arc<dyn AddressSelector> = Arc::new(weneed_routing_core::FirstAddress);
        let resolution_backend =
            dns_slot.map(|slot| ServerResolutionBackend::configured(Arc::clone(slot)));
        let transports = build_detour_transport_handles(
            needs,
            base.quic_max_memory_bytes,
            &base.ntp_clock,
            &backend,
            local_hub,
        );

        Ok(Self {
            base_platform,
            parent_detour_hub,
            tun_entries: base.tun_entries,
            excluded_ifnames: base.excluded_ifnames,
            active_tun_subnets,
            #[cfg(target_os = "linux")]
            netns_map,
            ntp_clock: base.ntp_clock,
            policy_enforcer: base.policy_enforcer,
            stats: base.stats,
            streams: base.streams,
            selector,
            resolution_backend,
            #[cfg(feature = "transport-grpc")]
            grpc: transports.grpc,
            #[cfg(feature = "transport-mkcp")]
            mkcp: transports.mkcp,
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            quic: transports.quic,
            #[cfg(feature = "transport-xhttp")]
            xhttp_tasks: transports.xhttp_tasks,
            owners: transports.owners,
            backend,
            wireguard_runtimes: HashMap::new(),
        })
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) struct PreparedDetourPlatform {
    pub(super) platform: PlatformNetwork,
    #[cfg(target_os = "linux")]
    pub(super) netns: Option<Arc<crate::tcp_outbound::raw::LinuxNetnsHandle>>,
}

#[cfg(feature = "experimental-vless-raw-async")]
impl DetourDialEnv<'_> {
    #[cfg_attr(
        not(target_os = "linux"),
        allow(
            clippy::unnecessary_wraps,
            reason = "Linux netns resolution returns Err(RuleSetStartupError::DetourUnavailable) on target_os = \"linux\""
        )
    )]
    pub(super) fn build_platform(
        &self,
        dial: &OutboundDialOptions,
        apply_detour_index: bool,
    ) -> Result<PreparedDetourPlatform, RuleSetStartupError> {
        let matching_tun = self
            .tun_entries
            .iter()
            .find(|tun| tun.netns == dial.netns.as_deref());
        let suppressed = crate::outbound_group::dial_suppresses_tun_auto_detect(dial);
        let auto_detect_interface = dial
            .auto_detect_interface
            .unwrap_or_else(|| !suppressed && matching_tun.is_some_and(|tun| tun.auto_detect));
        let protect_path = dial
            .protect_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(Box::from);
        let matching_escape_fib = matching_tun.and_then(|tun| tun.escape_fib);
        let inherited_escape = !suppressed
            && dial.routing_table.is_none()
            && dial.auto_detect_interface != Some(false)
            && auto_detect_interface
            && matching_escape_fib.is_some();
        let routing_table = dial
            .routing_table
            .or(if inherited_escape { matching_escape_fib } else { None });
        let routing_table_inherited_escape =
            routing_table.is_some() && !dial.explicit_routing_table;
        let generic_cfg = crate::platform_network::OutboundDialConfig::from_adapter_options(
            dial,
            routing_table,
            routing_table_inherited_escape,
            protect_path.clone(),
            auto_detect_interface,
            Arc::clone(&self.excluded_ifnames),
        );
        let platform = self
            .base_platform
            .clone()
            .with_outbound_dial(generic_cfg)
            .with_active_tun_subnets(self.active_tun_subnets.clone());
        let platform = if apply_detour_index {
            platform.with_detour_index(dial.detour_index)
        } else {
            platform
        };
        #[cfg(target_os = "linux")]
        let (platform, netns) = {
            let netns = match dial.netns.as_deref() {
                Some(spec) => {
                    let map = self
                        .netns_map
                        .as_ref()
                        .ok_or(RuleSetStartupError::DetourUnavailable)?;
                    Some(
                        map.resolve(spec)
                            .map_err(|_| RuleSetStartupError::DetourUnavailable)?,
                    )
                }
                None => None,
            };
            let routing_mark = if dial.routing_mark != 0 {
                dial.routing_mark
            } else {
                self.tun_entries
                    .iter()
                    .filter(|tun| tun.netns == dial.netns.as_deref())
                    .find_map(|tun| tun.auto_redirect_output_mark)
                    .unwrap_or(0)
            };
            let cfg = crate::platform_network::LinuxOutboundDialConfig {
                bind_interface: dial.bind_interface.as_deref().map(Box::from),
                routing_mark,
                netns: netns.clone(),
                auto_detect_interface,
                override_android_vpn: dial.override_android_vpn.unwrap_or(false),
                excluded_ifnames: Arc::clone(&self.excluded_ifnames),
                extra_excluded_ifname: crate::tcp_outbound::raw::current_linux_external_excluded_ifname(),
                protect_path,
            };
            (
                platform
                    .with_linux_dial(cfg)
                    .with_linux_netns_name(dial.netns.as_deref().map(Box::from)),
                netns,
            )
        };
        Ok(PreparedDetourPlatform {
            platform,
            #[cfg(target_os = "linux")]
            netns,
        })
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
fn address_plan_host_family(addr: &weneed_config_adapter::AddressPlan) -> TargetHostFamily {
    match addr {
        weneed_config_adapter::AddressPlan::Ip(ip) => match ip.to_canonical() {
            std::net::IpAddr::V4(_) => TargetHostFamily::Ipv4,
            std::net::IpAddr::V6(_) => TargetHostFamily::Ipv6,
        },
        weneed_config_adapter::AddressPlan::Domain(_) => TargetHostFamily::Domain,
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
fn wireguard_peer_host_family(
    wg: &weneed_config_adapter::NativeWireguardEndpointPlan,
) -> TargetHostFamily {
    let mut found: Option<TargetHostFamily> = None;
    for peer in &wg.settings.peers {
        let Some(ep) = peer.endpoint.as_ref() else {
            continue;
        };
        let family = match &ep.address {
            weneed_routing_core::Host::Ip(ip) => match ip.to_canonical() {
                std::net::IpAddr::V4(_) => TargetHostFamily::Ipv4,
                std::net::IpAddr::V6(_) => TargetHostFamily::Ipv6,
            },
            weneed_routing_core::Host::Domain(_) => TargetHostFamily::Domain,
        };
        match found {
            None => found = Some(family),
            Some(prev) if prev == family => {}
            Some(_) => return TargetHostFamily::Unknown,
        }
    }
    found.unwrap_or(TargetHostFamily::Unknown)
}

#[cfg(feature = "experimental-vless-raw-async")]
fn detour_meta_for_outbound(outbound: &OutboundHandlerPlan) -> DetourMeta {
    let (protocol, family) = match outbound.protocol() {
        OutboundProtocolPlan::Freedom(_) => ("direct", TargetHostFamily::Unknown),
        OutboundProtocolPlan::Vless(vless) => (
            "vless",
            if vless.is_unix() {
                TargetHostFamily::Unix
            } else {
                address_plan_host_family(vless.address())
            },
        ),
        OutboundProtocolPlan::AnyTls(anytls) => (
            "anytls",
            if let Some(native) = anytls.native() {
                match native.tcp_endpoint() {
                    Some((addr, _)) => address_plan_host_family(addr),
                    None => TargetHostFamily::Unix,
                }
            } else if anytls.is_unix() {
                TargetHostFamily::Unix
            } else {
                address_plan_host_family(anytls.address())
            },
        ),
        OutboundProtocolPlan::Trojan(trojan) => (
            "trojan",
            if let Some(native) = trojan.native() {
                match native.tcp_endpoint() {
                    Some((addr, _)) => address_plan_host_family(addr),
                    None => TargetHostFamily::Unix,
                }
            } else if trojan.is_unix() {
                TargetHostFamily::Unix
            } else {
                address_plan_host_family(trojan.address())
            },
        ),
        OutboundProtocolPlan::Vmess(vmess) => (
            "vmess",
            if let Some(native) = vmess.native() {
                if native.is_unix() {
                    TargetHostFamily::Unix
                } else {
                    address_plan_host_family(native.address())
                }
            } else if vmess.is_unix() {
                TargetHostFamily::Unix
            } else {
                address_plan_host_family(vmess.address())
            },
        ),
        OutboundProtocolPlan::Shadowsocks(ss) => (
            "shadowsocks",
            match ss.tcp_endpoint() {
                Some((addr, _)) => address_plan_host_family(addr),
                None => TargetHostFamily::Unix,
            },
        ),
        OutboundProtocolPlan::Hysteria2(hy2) => (
            "hysteria2",
            hy2.endpoint()
                .map_or(TargetHostFamily::Unknown, |ep| address_plan_host_family(&ep.address)),
        ),
        OutboundProtocolPlan::Tuic(tuic) => (
            "tuic",
            address_plan_host_family(&tuic.endpoint().address),
        ),
        OutboundProtocolPlan::Http(http) => (
            "http",
            if http.is_unix() {
                TargetHostFamily::Unix
            } else {
                address_plan_host_family(http.address())
            },
        ),
        OutboundProtocolPlan::Socks(socks) => (
            "socks",
            if socks.is_unix() {
                TargetHostFamily::Unix
            } else {
                address_plan_host_family(socks.address())
            },
        ),
        OutboundProtocolPlan::Wireguard(wg) => ("wireguard", wireguard_peer_host_family(wg)),
        OutboundProtocolPlan::Group(_) => ("group", TargetHostFamily::Unknown),
        OutboundProtocolPlan::VlessReverse(_) => ("vlessReverse", TargetHostFamily::Unknown),
        OutboundProtocolPlan::Blackhole => ("blackhole", TargetHostFamily::Unknown),
    };
    DetourMeta::new(outbound.tag(), protocol, family)
}

fn prepare_freedom_detour(
    source: DetourConfigSource<'_>,
    outbound: &OutboundHandlerPlan,
    base_platform: &PlatformNetwork,
    freedom: &FreedomOutboundPlan,
) -> Result<PreparedDetour, RuleSetStartupError> {
    let leaf_platform = match source {
        DetourConfigSource::Full(config) => crate::outbound_group::build_escape_platform(
            config,
            base_platform,
            Some(outbound.dial_options()),
        )
        .map_err(|_| RuleSetStartupError::DetourUnavailable)?,
        DetourConfigSource::OutboundsOnly { .. } => base_platform.clone(),
    };
    Ok(PreparedDetour::Direct {
        meta: DetourMeta::new(outbound.tag(), "direct", TargetHostFamily::Unknown),
        platform: Box::new(leaf_platform),
        sources: freedom.dial_sources(),
        send_through: outbound.send_through().and_then(|st| match st.address() {
            weneed_config_adapter::SendThroughAddressPlan::Ip(ip) => Some(*ip),
            _ => None,
        }),
        egress_filter: outbound.egress_filter().cloned(),
        domain_resolver: freedom.domain_resolver(),
        identity_digest: sha256_bytes(outbound.tag().as_bytes()),
    })
}

#[cfg(feature = "experimental-vless-raw-async")]
fn prepare_wireguard_detour(
    source: DetourConfigSource<'_>,
    outbound: &OutboundHandlerPlan,
    wg_plan: &Arc<weneed_config_adapter::NativeWireguardEndpointPlan>,
    env: &mut Option<DetourDialEnv<'_>>,
) -> Result<PreparedDetour, RuleSetStartupError> {
    let env = env.as_mut().ok_or(RuleSetStartupError::DetourUnavailable)?;
    if !wg_plan.settings.tcp_relay {
        return Err(RuleSetStartupError::DetourUnavailable);
    }
    let counters = Arc::new(RawCounters::default());
    let endpoint_rt = if let Some(existing) = env.wireguard_runtimes.get(&wg_plan.tag) {
        Arc::clone(existing)
    } else if let Some(canonical) = env
        .parent_detour_hub
        .as_ref()
        .and_then(|hub| hub.wireguard_runtime(&wg_plan.tag))
    {
        env.wireguard_runtimes
            .insert(wg_plan.tag.clone(), Arc::clone(&canonical));
        canonical
    } else if let Some(parent_hub) = env.parent_detour_hub.as_ref() {
        // Core attached a `DetourHub` before `prepare_wireguard_endpoints` registers the
        // canonical runtime. Never spawn an unstarted duplicate WireGuard runtime; delegate
        // all dials lazily to `parent_hub.wireguard_runtime(&tag)` (`A-01`).
        let ep_plan = source
            .wireguard_endpoint(&wg_plan.tag)
            .unwrap_or(wg_plan);
        let res_backend = env
            .resolution_backend
            .clone()
            .unwrap_or_else(|| ServerResolutionBackend::configured(Arc::new(OnceLock::new())));
        let rt = Arc::new(
            crate::wireguard::WireguardEndpointRuntime::new(
                Arc::clone(ep_plan),
                env.base_platform.clone(),
                #[cfg(target_os = "linux")]
                None,
                res_backend,
                Arc::clone(&env.policy_enforcer),
                Arc::clone(&env.stats) as crate::stats_runtime::DynStatsCollector,
                Arc::clone(&env.ntp_clock),
                env.streams.clone(),
                Arc::clone(&counters),
            )
            .with_canonical_hub(Some(Arc::clone(parent_hub))),
        );
        env.wireguard_runtimes
            .insert(wg_plan.tag.clone(), Arc::clone(&rt));
        rt
    } else {
        let ep_plan = source
            .wireguard_endpoint(&wg_plan.tag)
            .ok_or(RuleSetStartupError::DetourUnavailable)?;
        if !ep_plan.settings.tcp_relay {
            return Err(RuleSetStartupError::DetourUnavailable);
        }
        let wg_dial = env.build_platform(&ep_plan.dial.options, false)?;
        let res_backend = env
            .resolution_backend
            .clone()
            .unwrap_or_else(|| ServerResolutionBackend::configured(Arc::new(OnceLock::new())));
        let wg_budgets = crate::connection_budget::current_resource_budgets().or_else(|| match source {
            DetourConfigSource::Full(config) => Some(
                crate::connection_budget::CoreResourceBudgets::from_limits(config.limits()),
            ),
            DetourConfigSource::OutboundsOnly { .. } => None,
        });
        let rt = Arc::new(
            crate::wireguard::WireguardEndpointRuntime::new(
                Arc::clone(ep_plan),
                wg_dial.platform,
                #[cfg(target_os = "linux")]
                wg_dial.netns,
                res_backend,
                Arc::clone(&env.policy_enforcer),
                Arc::clone(&env.stats) as crate::stats_runtime::DynStatsCollector,
                Arc::clone(&env.ntp_clock),
                env.streams.clone(),
                Arc::clone(&counters),
            )
            .with_resource_budgets(wg_budgets),
        );
        env.wireguard_runtimes
            .insert(wg_plan.tag.clone(), Arc::clone(&rt));
        rt
    };
    Ok(PreparedDetour::Vless {
        meta: DetourMeta::new(
            outbound.tag(),
            "wireguard",
            wireguard_peer_host_family(source.wireguard_endpoint(&wg_plan.tag).unwrap_or(wg_plan)),
        ),
        endpoint: Arc::new(RawNativeEndpoint::Wireguard(endpoint_rt)),
        counters,
        startup_ws_target: None,
        _owners: Arc::clone(&env.owners),
        identity_digest: sha256_bytes(outbound.tag().as_bytes()),
    })
}

#[cfg(feature = "experimental-vless-raw-async")]
fn prepare_legacy_trojan_detour(
    outbound: &OutboundHandlerPlan,
    env: Option<&DetourDialEnv<'_>>,
) -> Result<PreparedDetour, RuleSetStartupError> {
    let env = env.ok_or(RuleSetStartupError::DetourUnavailable)?;
    let dial = outbound.dial_options();
    let ob_dial = env.build_platform(dial, true)?;
    let counters = Arc::new(RawCounters::default());
    let endpoint = crate::trojan_raw_native::TrojanEndpoint::prepare(
        outbound,
        ob_dial.platform,
        Arc::clone(&counters),
        env.resolution_backend.clone(),
        Arc::clone(&env.selector),
    )
    .map_err(|_| RuleSetStartupError::DetourUnavailable)?;
    Ok(PreparedDetour::Vless {
        meta: detour_meta_for_outbound(outbound),
        endpoint: Arc::new(RawNativeEndpoint::Trojan(Box::new(endpoint))),
        counters,
        startup_ws_target: None,
        _owners: Arc::clone(&env.owners),
        identity_digest: sha256_bytes(outbound.tag().as_bytes()),
    })
}

pub(super) fn prepare_leaf_detour(
    source: DetourConfigSource<'_>,
    idx: usize,
    base_platform: &PlatformNetwork,
    #[cfg_attr(
        not(feature = "experimental-vless-raw-async"),
        allow(
            unused_variables,
            reason = "VLESS client config is only consumed when proxy detours are enabled"
        )
    )]
    client: Option<&CoreVlessClientConfig>,
    #[cfg_attr(
        not(feature = "experimental-vless-raw-async"),
        allow(
            unused_variables,
            reason = "proxy detour dial env is only consumed when experimental-vless-raw-async is enabled"
        )
    )]
    env: &mut Option<DetourDialEnv<'_>>,
) -> Result<PreparedDetour, RuleSetStartupError> {
    let outbound = source
        .outbounds()
        .get(idx)
        .ok_or(RuleSetStartupError::DetourUnavailable)?;
    match outbound.protocol() {
        OutboundProtocolPlan::Freedom(freedom) => {
            prepare_freedom_detour(source, outbound, base_platform, freedom)
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        OutboundProtocolPlan::Wireguard(wg_plan) => {
            prepare_wireguard_detour(source, outbound, wg_plan, env)
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        OutboundProtocolPlan::Trojan(trojan) if trojan.native().is_none() => {
            prepare_legacy_trojan_detour(outbound, env.as_ref())
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        OutboundProtocolPlan::Vless(_)
        | OutboundProtocolPlan::Trojan(_)
        | OutboundProtocolPlan::Vmess(_)
        | OutboundProtocolPlan::Shadowsocks(_)
        | OutboundProtocolPlan::Http(_)
        | OutboundProtocolPlan::Socks(_) => {
            prepare_raw_native_detour(source, idx, outbound, client, env)
        }
        #[cfg(feature = "transport-anytls")]
        OutboundProtocolPlan::AnyTls(_) => {
            prepare_raw_native_detour(source, idx, outbound, client, env)
        }
        #[cfg(feature = "transport-hysteria2")]
        OutboundProtocolPlan::Hysteria2(plan) => {
            if !plan.tcp_relay() {
                return Err(RuleSetStartupError::DetourUnavailable);
            }
            prepare_raw_native_detour(source, idx, outbound, client, env)
        }
        #[cfg(feature = "transport-tuic")]
        OutboundProtocolPlan::Tuic(plan) => {
            if !plan.tcp_relay() {
                return Err(RuleSetStartupError::DetourUnavailable);
            }
            prepare_raw_native_detour(source, idx, outbound, client, env)
        }
        _ => {
            let _ = (client, env);
            Err(RuleSetStartupError::DetourUnavailable)
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
fn attach_raw_endpoint_owners(
    endpoint: &mut RawNativeEndpoint,
    outbound: &OutboundHandlerPlan,
    env: &DetourDialEnv<'_>,
) {
    #[cfg(feature = "transport-grpc")]
    if let (Some(pool), Some(grpc_reg)) = (endpoint.grpc_mut(), env.grpc.as_ref()) {
        grpc_reg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register(pool);
    }
    #[cfg(feature = "transport-mkcp")]
    if let (RawNativeEndpoint::Vless(ep), Some(owner)) = (&mut *endpoint, env.mkcp.as_ref()) {
        ep.set_mkcp_driver_owner(owner.as_ref());
    }
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    if let (RawNativeEndpoint::Vless(ep), Some(owner)) = (&mut *endpoint, env.quic.as_ref()) {
        ep.set_quic_registry(owner);
    }
    #[cfg(feature = "transport-xhttp")]
    if let (RawNativeEndpoint::Vless(ep), Some(owner)) = (&mut *endpoint, env.xhttp_tasks.as_ref()) {
        ep.set_xhttp_tcp_registry(owner);
    }
    endpoint.set_ntp_clock(Some(Arc::clone(&env.ntp_clock)));
    if let RawNativeEndpoint::Vless(ep) = endpoint {
        ep.set_ntp_clock(Some(Arc::clone(&env.ntp_clock)));
        match outbound.protocol() {
            OutboundProtocolPlan::Vless(vless) => {
                let _ = ep.init_mux_pool(vless);
            }
            OutboundProtocolPlan::Trojan(trojan) => {
                if let Some(native) = trojan.native() {
                    let _ = ep.init_trojan_mux_pool(native);
                }
            }
            OutboundProtocolPlan::Vmess(vmess) => {
                if let Some(native) = vmess.native() {
                    let _ = ep.init_mux_pool_vmess(native);
                }
            }
            OutboundProtocolPlan::Shadowsocks(ss) => {
                let _ = ep.init_shadowsocks_mux_pool(ss);
            }
            _ => {}
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) fn prepare_raw_native_detour(
    source: DetourConfigSource<'_>,
    _idx: usize,
    outbound: &OutboundHandlerPlan,
    client: Option<&CoreVlessClientConfig>,
    env: &mut Option<DetourDialEnv<'_>>,
) -> Result<PreparedDetour, RuleSetStartupError> {
    let tcp_supported = match outbound.protocol() {
        OutboundProtocolPlan::Vmess(vmess) => vmess.tcp_relay(),
        OutboundProtocolPlan::Shadowsocks(ss) => ss.tcp_relay(),
        OutboundProtocolPlan::Socks(socks) => socks.tcp_relay(),
        _ => true,
    };
    if !tcp_supported {
        return Err(RuleSetStartupError::DetourUnavailable);
    }
    let env = env.as_ref().ok_or(RuleSetStartupError::DetourUnavailable)?;
    let dial = outbound.dial_options();
    let ob_dial = env.build_platform(dial, true)?;
    let counters = Arc::new(RawCounters::default());
    #[cfg(feature = "tun-tcp")]
    let ws_mode = crate::vless_raw_native::WsDomainResolutionMode::Scoped;
    #[cfg(not(feature = "tun-tcp"))]
    let ws_mode = crate::vless_raw_native::WsDomainResolutionMode::Startup;
    let mut endpoint = RawNativeEndpoint::prepare(
        outbound,
        crate::raw_native::RawNativePrepareInputs {
            platform: ob_dial.platform,
            download_platform: None,
            client,
            counters: Arc::clone(&counters),
            resolution_backend: env.resolution_backend.clone(),
            selector: Arc::clone(&env.selector),
            ws_domain_mode: ws_mode,
            quic_general: source.quic(),
            quic_limits: source.quic_limits(),
        },
    )
    .map_err(|_| RuleSetStartupError::DetourUnavailable)?;
    attach_raw_endpoint_owners(&mut endpoint, outbound, env);
    #[cfg(not(feature = "tun-tcp"))]
    let startup_ws_target = endpoint.startup_physical_address_slot().and_then(|slot| {
        let (AddressPlan::Domain(domain), port, resolver) = raw_physical_target(outbound)? else {
            return None;
        };
        Some(StartupWsTarget {
            domain: Box::from(domain.as_str()),
            port,
            resolver,
            slot,
        })
    });
    #[cfg(feature = "tun-tcp")]
    let startup_ws_target: Option<StartupWsTarget> = None;

    Ok(PreparedDetour::Vless {
        meta: detour_meta_for_outbound(outbound),
        endpoint: Arc::new(endpoint),
        counters,
        startup_ws_target,
        _owners: Arc::clone(&env.owners),
        identity_digest: sha256_bytes(outbound.tag().as_bytes()),
    })
}

#[cfg(not(feature = "experimental-vless-raw-async"))]
pub(super) struct DetourDialEnv<'a>(std::marker::PhantomData<&'a ()>);

impl PreparedRuleSets {
    pub(crate) fn set_outbound_groups(&self, registry: Arc<crate::OutboundGroupRegistry>) {
        let _ = self.group_registry_slot.set(registry);
    }

    pub(crate) fn attach_event_bus(&mut self, bus: Arc<crate::event_bus::EventBus>) {
        self.event_sink = Some(Arc::new(EventBusRuleSetSink::new(bus)));
    }

    pub(crate) fn from_config(
        config: &CoreConfigPlan,
        platform: &PlatformNetwork,
        client: Option<&CoreVlessClientConfig>,
        dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    ) -> Result<Option<Self>, RuleSetStartupError> {
        let Some(runtime) = config.rule_sets().cloned() else {
            return Ok(None);
        };
        let group_registry_slot = Arc::new(OnceLock::new());
        let indices = runtime
            .remote_groups
            .iter()
            .filter_map(|group| group.detour_outbound_index);
        let detours = prepare_detours_map(
            config,
            indices,
            platform,
            client,
            dns_slot.as_ref(),
            &group_registry_slot,
        )?;

        let live_reload = crate::live_reload::current_registry();
        if let Some(reg) = live_reload.as_ref() {
            for group in &runtime.remote_groups {
                if let Some(ech) = group.tls.as_ref().and_then(|tls| tls.ech.as_ref())
                    && let weneed_config_adapter::ClientEchSource::StaticFile {
                        path,
                        initial_config_list,
                        auto_reload,
                        ..
                    } = &ech.source
                {
                    let _ = reg.ech_config_file(path, initial_config_list, *auto_reload);
                }
            }
        }

        let escape_platform = crate::outbound_group::build_internal_escape_platform(config, platform);
        Ok(Some(Self {
            runtime,
            detours,
            group_registry_slot,
            platform: escape_platform,
            dns_slot,
            live_reload,
            event_sink: None,
            tun_dns_monitor: TunExcludeDnsMonitor::from_config(config),
        }))
    }
}

struct DetourPrepareCtx<'a, 'b> {
    source: DetourConfigSource<'a>,
    base_platform: &'b PlatformNetwork,
    client: Option<&'b CoreVlessClientConfig>,
    env: Option<DetourDialEnv<'a>>,
    group_registry_slot: &'b Arc<OnceLock<Arc<crate::OutboundGroupRegistry>>>,
    fallback_registry: Option<Arc<crate::OutboundGroupRegistry>>,
    cache: HashMap<usize, PreparedDetour>,
    visiting: HashSet<usize>,
}

fn prepare_group_detour_node(
    ctx: &mut DetourPrepareCtx<'_, '_>,
    idx: usize,
    top_group: &NativeOutboundGroupPlan,
) -> Result<PreparedDetour, RuleSetStartupError> {
    let outbounds = ctx.source.outbounds();
    let mut leaves = std::collections::BTreeMap::new();
    let mut seen = vec![false; outbounds.len()];
    let mut stack = vec![idx];
    let mut leaf_indices = Vec::new();
    while let Some(cur) = stack.pop() {
        let Some(visited) = seen.get_mut(cur) else {
            continue;
        };
        if *visited {
            continue;
        }
        *visited = true;
        let Some(cur_outbound) = outbounds.get(cur) else {
            continue;
        };
        if let OutboundProtocolPlan::Group(g) = cur_outbound.protocol() {
            stack.extend_from_slice(g.member_indices());
            if let Some(fb) = g.fallback_outbound_index() {
                stack.push(fb);
            }
        } else {
            leaf_indices.push(cur);
        }
    }
    for cur in &leaf_indices {
        if let Ok(leaf) = prepare_outbound_node(ctx, *cur) {
            leaves.insert(*cur, leaf);
        }
    }
    if leaves.is_empty() {
        return Err(RuleSetStartupError::DetourUnavailable);
    }
    let group_tag = outbounds.get(idx).map_or("group", OutboundHandlerPlan::tag);
    let group_meta = DetourMeta::new(group_tag, "group", TargetHostFamily::Unknown);
    match ctx.source {
        DetourConfigSource::Full(config) => {
            let fallback = ctx
                .fallback_registry
                .get_or_insert_with(|| Arc::new(crate::OutboundGroupRegistry::from_config(config)))
                .clone();
            Ok(PreparedDetour::Group {
                meta: group_meta,
                registry: Arc::clone(ctx.group_registry_slot),
                fallback,
                group_index: idx,
                leaves,
            })
        }
        DetourConfigSource::OutboundsOnly { .. } => Ok(PreparedDetour::StaticGroup {
            meta: group_meta,
            member_indices: top_group.member_indices().to_vec().into_boxed_slice(),
            fallback_index: top_group.fallback_outbound_index(),
            leaves,
        }),
    }
}

fn prepare_outbound_node(
    ctx: &mut DetourPrepareCtx<'_, '_>,
    idx: usize,
) -> Result<PreparedDetour, RuleSetStartupError> {
    if let Some(existing) = ctx.cache.get(&idx) {
        return Ok(existing.clone());
    }
    if !ctx.visiting.insert(idx) {
        return Err(RuleSetStartupError::DetourUnavailable);
    }
    let outbounds = ctx.source.outbounds();
    let res = (|| -> Result<PreparedDetour, RuleSetStartupError> {
        let outbound = outbounds
            .get(idx)
            .ok_or(RuleSetStartupError::DetourUnavailable)?;
        if let OutboundProtocolPlan::Group(top_group) = outbound.protocol() {
            prepare_group_detour_node(ctx, idx, top_group)
        } else {
            if let Some(upstream_idx) = outbound.dial_options().detour_index {
                let _ = prepare_outbound_node(ctx, upstream_idx)?;
            }
            if let OutboundProtocolPlan::Wireguard(wg_plan) = outbound.protocol()
                && ctx.base_platform.detour_hub().is_none()
                && let Some(ep_plan) = ctx.source.wireguard_endpoint(&wg_plan.tag)
                && let Some(wg_upstream_idx) = ep_plan.dial.options.detour_index
            {
                let _ = prepare_outbound_node(ctx, wg_upstream_idx)?;
            }
            prepare_leaf_detour(
                ctx.source,
                idx,
                ctx.base_platform,
                ctx.client,
                &mut ctx.env,
            )
        }
    })();
    ctx.visiting.remove(&idx);
    if let Ok(ref prepared) = res {
        ctx.cache.insert(idx, prepared.clone());
        #[cfg(feature = "experimental-vless-raw-async")]
        if let Some(env_ref) = ctx.env.as_ref() {
            env_ref.backend.insert_prepared(idx, prepared.clone());
        }
    }
    res
}

pub(crate) fn prepare_detours_map(
    config: &CoreConfigPlan,
    indices: impl IntoIterator<Item = usize>,
    platform: &PlatformNetwork,
    client: Option<&CoreVlessClientConfig>,
    dns_slot: Option<&Arc<OnceLock<ConfiguredDnsResolver>>>,
    group_registry_slot: &Arc<OnceLock<Arc<crate::OutboundGroupRegistry>>>,
) -> Result<HashMap<usize, Arc<PreparedDetour>>, RuleSetStartupError> {
    prepare_detours_from_source(
        DetourConfigSource::Full(config),
        indices,
        platform,
        client,
        dns_slot,
        group_registry_slot,
    )
}

pub(crate) fn prepare_dns_detours_from_outbounds(
    outbounds: &[OutboundHandlerPlan],
    indices: impl IntoIterator<Item = usize>,
    platform: &PlatformNetwork,
    dns_slot: Option<&Arc<OnceLock<ConfiguredDnsResolver>>>,
) -> Result<HashMap<usize, Arc<PreparedDetour>>, RuleSetStartupError> {
    let group_registry_slot = Arc::new(OnceLock::new());
    prepare_detours_from_source(
        DetourConfigSource::OutboundsOnly { outbounds },
        indices,
        platform,
        None,
        dns_slot,
        &group_registry_slot,
    )
}

pub(super) fn prepare_detours_from_source(
    source: DetourConfigSource<'_>,
    indices: impl IntoIterator<Item = usize>,
    platform: &PlatformNetwork,
    client: Option<&CoreVlessClientConfig>,
    dns_slot: Option<&Arc<OnceLock<ConfiguredDnsResolver>>>,
    group_registry_slot: &Arc<OnceLock<Arc<crate::OutboundGroupRegistry>>>,
) -> Result<HashMap<usize, Arc<PreparedDetour>>, RuleSetStartupError> {
    let requested: Vec<usize> = indices.into_iter().collect();
    if requested.is_empty() {
        return Ok(HashMap::new());
    }
    let outbounds = source.outbounds();
    #[cfg(feature = "experimental-vless-raw-async")]
    let env = {
        let needs = DetourTransportNeeds::from_outbounds(outbounds);
        Some(DetourDialEnv::new(source, platform, dns_slot, needs)?)
    };
    #[cfg(not(feature = "experimental-vless-raw-async"))]
    let env: Option<DetourDialEnv<'_>> = {
        let _ = (dns_slot, outbounds);
        None
    };

    let mut ctx = DetourPrepareCtx {
        source,
        base_platform: platform,
        client,
        env,
        group_registry_slot,
        fallback_registry: None,
        cache: HashMap::new(),
        visiting: HashSet::new(),
    };
    let mut detours = HashMap::new();
    for idx in requested {
        if detours.contains_key(&idx) {
            continue;
        }
        let prepared = prepare_outbound_node(&mut ctx, idx)?;
        detours.insert(idx, Arc::new(prepared));
    }
    Ok(detours)
}

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
mod a01_a09_a32_detour_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use weneed_config_adapter::{NativeBindSourceMode, parse_native_config_json};
    use weneed_reality_server_flight::CancellationToken;
    use weneed_routing_core::{Destination, Host, IpPrefix, Network, NetworkSelectionPlan, NetworkSelectionStrategy};

    #[cfg(feature = "transport-ws")]
    #[test]
    fn ws_detour_preserves_startup_domain_only_without_tun() {
        let plan = parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "local", "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 1080}
                }],
                "outbound": [{
                    "tag": "ws", "protocol": "vless",
                    "server": {"address": "detour.example.invalid", "port": 8080},
                    "transport": {"type": "ws", "settings": {"path": "/rules"}},
                    "settings": {"uuid": "dddddddd-dddd-dddd-dddd-dddddddddddd"}
                }],
                "route": {"final": "ws"}
            }"#,
        )
        .unwrap();
        let detours = prepare_detours_map(
            &plan,
            [0],
            &PlatformNetwork::default(),
            None,
            Some(&Arc::new(OnceLock::new())),
            &Arc::new(OnceLock::new()),
        )
        .unwrap();
        drop(plan);
        let PreparedDetour::Vless {
            endpoint,
            startup_ws_target,
            ..
        } = detours[&0].as_ref()
        else {
            panic!("expected a VLESS detour");
        };
        let slot = endpoint.startup_physical_address_slot();
        if cfg!(feature = "tun-tcp") {
            assert!(startup_ws_target.is_none());
            assert!(slot.is_none());
        } else {
            let target = startup_ws_target.as_ref().expect("missing WS startup target");
            assert_eq!(target.domain.as_ref(), "detour.example.invalid");
            assert_eq!(target.port, 8080);
            assert!(Arc::ptr_eq(&target.slot, &slot.unwrap()));
            assert!(target.slot.get().is_none());
        }
    }

    fn wg_config_json(accept_inbound: bool, tcp_relay: bool) -> String {
        let sk_local = crate::wireguard::WgSecretKey::generate().unwrap();
        let sk_peer = crate::wireguard::WgSecretKey::generate().unwrap();
        let pk_peer = sk_peer.public_key().unwrap();
        let b64 = |b: &[u8; 32]| <base64ct::Base64 as base64ct::Encoding>::encode_string(b);
        let mut settings = serde_json::json!({
            "privateKey": b64(sk_local.as_bytes()),
            "address": ["10.55.0.1/24"],
            "acceptInbound": accept_inbound,
            "tcpRelay": tcp_relay,
            "peers": [{
                "name": "p1",
                "publicKey": b64(&pk_peer),
                "endpoint": {"address": "127.0.0.1", "port": 51820},
                "allowedIps": ["0.0.0.0/0"]
            }]
        });
        if accept_inbound {
            settings["listen"] = serde_json::json!([{"address": "127.0.0.1", "port": 51845}]);
        }
        serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18290},
                "settings": {"udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "endpoints": [{
                "tag": "wg-detour",
                "type": "wireguard",
                "settings": settings
            }],
            "route": {"final": "direct"}
        })
        .to_string()
    }

    fn make_canonical_wg(plan: &CoreConfigPlan) -> Arc<crate::wireguard::WireguardEndpointRuntime> {
        let ep_plan = plan.endpoints()[0].wireguard().clone();
        let ntp = Arc::new(crate::ntp_sync::NtpClock::new(false));
        let policy = Arc::new(crate::PolicyEnforcer::new(
            plan.connection_policy().clone(),
            Arc::clone(&ntp),
        ));
        let stats: crate::stats_runtime::DynStatsCollector =
            Arc::new(crate::stats_runtime::StatsCollector::from_plan(plan.stats()));
        let backend = ServerResolutionBackend::configured(Arc::new(OnceLock::new()));
        Arc::new(crate::wireguard::WireguardEndpointRuntime::new(
            ep_plan,
            PlatformNetwork::default(),
            #[cfg(target_os = "linux")]
            None,
            backend,
            policy,
            stats,
            ntp,
            crate::connection_budget::StreamBudget::default(),
            Arc::new(RawCounters::default()),
        ))
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "A-01 test verifies canonical DetourHub reuse across Full, OutboundsOnly, late registration, and fail-closed paths"
    )]
    async fn a01_detour_prepare_reuses_canonical_wireguard_runtime_and_outbounds_only_hub() {
        let plan = parse_native_config_json(&wg_config_json(true, true)).unwrap();
        let wg_idx = plan
            .outbounds()
            .iter()
            .position(|o| o.tag() == "wg-detour")
            .unwrap();
        let canonical = make_canonical_wg(&plan);
        let hub = crate::dial_detour::DetourHub::new();
        hub.register_wireguard_runtime("wg-detour", &canonical);
        let platform_with_hub = PlatformNetwork::default().with_detour_hub(Some(Arc::clone(&hub)));

        // Positive 1: Full config `prepare_detours_map` reuses exact canonical WG runtime (even acceptInbound=true).
        let slot = Arc::new(OnceLock::new());
        let full_map =
            prepare_detours_map(&plan, [wg_idx], &platform_with_hub, None, None, &slot).unwrap();
        let PreparedDetour::Vless { endpoint, .. } = full_map.get(&wg_idx).unwrap().as_ref() else {
            panic!("expected Vless/Wireguard PreparedDetour");
        };
        let RawNativeEndpoint::Wireguard(rt_full) = endpoint.as_ref() else {
            panic!("expected RawNativeEndpoint::Wireguard");
        };
        assert!(
            Arc::ptr_eq(rt_full, &canonical),
            "Full config detour prepare must reuse canonical DetourHub WireguardEndpointRuntime"
        );

        // Positive 2: OutboundsOnly `prepare_dns_detours_from_outbounds` succeeds with DetourHub & reuses canonical!
        let ob_map = prepare_dns_detours_from_outbounds(
            plan.outbounds(),
            [wg_idx],
            &platform_with_hub,
            None,
        )
        .unwrap();
        let PreparedDetour::Vless {
            endpoint: ep_ob, ..
        } = ob_map.get(&wg_idx).unwrap().as_ref()
        else {
            panic!("expected Vless/Wireguard PreparedDetour");
        };
        let RawNativeEndpoint::Wireguard(rt_ob) = ep_ob.as_ref() else {
            panic!("expected RawNativeEndpoint::Wireguard");
        };
        assert!(
            Arc::ptr_eq(rt_ob, &canonical),
            "OutboundsOnly DNS detour prepare must reuse canonical DetourHub WireguardEndpointRuntime"
        );

        // Positive 3: Late registration (DetourHub present at prepare time before canonical WG registered):
        // dialing BEFORE registration fails closed with NotConnected (NEVER starts duplicate!).
        let late_hub = crate::dial_detour::DetourHub::new();
        let late_platform = PlatformNetwork::default().with_detour_hub(Some(Arc::clone(&late_hub)));
        let late_map = prepare_dns_detours_from_outbounds(
            plan.outbounds(),
            [wg_idx],
            &late_platform,
            None,
        )
        .unwrap();
        let PreparedDetour::Vless {
            endpoint: ep_late, ..
        } = late_map.get(&wg_idx).unwrap().as_ref()
        else {
            panic!("expected Vless/Wireguard PreparedDetour");
        };
        let RawNativeEndpoint::Wireguard(rt_late) = ep_late.as_ref() else {
            panic!("expected RawNativeEndpoint::Wireguard");
        };
        let dst = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), 53);
        let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::default());
        let counters = Arc::new(RawCounters::default());
        let err_before = rt_late
            .connect_raw_tcp(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &CancellationToken::new(),
                facts,
                &counters,
            )
            .await
            .err()
            .expect("unregistered canonical hub handle must fail closed without spawning duplicate");
        assert_eq!(
            err_before.kind,
            crate::vless_raw_state::VlessRawFailureKind::Io(std::io::ErrorKind::NotConnected)
        );

        // Negative 1: OutboundsOnly WITHOUT DetourHub must fail closed (`DetourUnavailable`).
        let no_hub_platform = PlatformNetwork::default();
        assert!(
            prepare_dns_detours_from_outbounds(plan.outbounds(), [wg_idx], &no_hub_platform, None)
                .is_err(),
            "OutboundsOnly without DetourHub must reject WireGuard detour"
        );

        // Negative 2: `tcpRelay: false` must fail even WITH a canonical DetourHub runtime.
        let plan_no_tcp = parse_native_config_json(&wg_config_json(false, false)).unwrap();
        let wg_no_tcp_idx = plan_no_tcp
            .outbounds()
            .iter()
            .position(|o| o.tag() == "wg-detour")
            .unwrap();
        assert!(
            prepare_dns_detours_from_outbounds(
                plan_no_tcp.outbounds(),
                [wg_no_tcp_idx],
                &platform_with_hub,
                None,
            )
            .is_err(),
            "WireGuard tcpRelay=false must fail detour prepare even with DetourHub"
        );
    }

    #[test]
    fn a09_detour_prepare_reuses_live_reload_ntp_clock_offset() {
        let cfg = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "ntp": {"enabled": true, "server": "time.cloudflare.com"}
            },
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18291},
                "settings": {"udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();

        // Negative contrast: without an installed LiveReloadRegistry, detour state starts at 0ms offset.
        let no_reg_state = build_full_config_detour_state(&plan);
        assert_eq!(no_reg_state.ntp_clock.offset_ms(), 0);

        // Positive: inside LiveReloadRegistry prepare scope, BOTH Full and OutboundsOnly reuse the
        // live synced NtpClock instance and observe its non-zero offset!
        let live_reg = crate::live_reload::LiveReloadRegistry::new(plan.trust()).unwrap();
        let reg_clock = live_reg.ntp_clock();
        reg_clock.set_enabled(true);
        reg_clock.apply_sample(42_000, 1_700_000_000_000, 2);
        assert_eq!(reg_clock.offset_ms(), 42_000);

        let _scope = crate::live_reload::enter_prepare_scope(&live_reg);
        let full_state = build_full_config_detour_state(&plan);
        assert!(Arc::ptr_eq(&full_state.ntp_clock, &reg_clock));
        assert_eq!(full_state.ntp_clock.offset_ms(), 42_000);

        let ob_state = build_outbounds_only_detour_state(DetourConfigSource::OutboundsOnly {
            outbounds: plan.outbounds(),
        });
        assert!(Arc::ptr_eq(&ob_state.ntp_clock, &reg_clock));
        assert_eq!(ob_state.ntp_clock.offset_ms(), 42_000);
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "A-32 test covers all 9 TUN autoDetectInterface and FreeBSD escape FIB suppression triggers"
    )]
    fn a32_detour_dial_env_build_platform_suppresses_tun_auto_detect_and_escape_fib() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "address": ["172.19.0.1/30"],
                    "route": {"autoDetectInterface": true},
                    "platform": {"freebsd": {"escapeRoutingTable": 11}}
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let env = DetourDialEnv::new(
            DetourConfigSource::Full(&plan),
            &PlatformNetwork::default(),
            None,
            DetourTransportNeeds::from_outbounds(plan.outbounds()),
        )
        .unwrap();

        // Positive: unsuppressed dial inherits TUN autoDetectInterface + escapeRoutingTable=11.
        let ok = env
            .build_platform(&OutboundDialOptions::default(), false)
            .unwrap();
        let ok_cfg = ok.platform.outbound_dial().expect("outbound_dial");
        assert!(ok_cfg.auto_detect_interface);
        assert_eq!(ok_cfg.routing_table, Some(11));
        assert!(ok_cfg.routing_table_inherited_escape);

        // Negative: all 9 suppression triggers suppress BOTH autoDetectInterface & FreeBSD escape FIB.
        let cases: [(&str, OutboundDialOptions); 9] = [
            (
                "bind_interface",
                OutboundDialOptions {
                    bind_interface: Some(Box::from("eth0")),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "bind_v4",
                OutboundDialOptions {
                    bind_v4: Some(
                        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 32).unwrap(),
                    ),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "bind_v6",
                OutboundDialOptions {
                    bind_v6: Some(IpPrefix::new("2001:db8::1".parse().unwrap(), 128).unwrap()),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "bind_source_mode",
                OutboundDialOptions {
                    bind_source_mode: Some(NativeBindSourceMode::InboundClient),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "routing_table",
                OutboundDialOptions {
                    routing_table: Some(5),
                    explicit_routing_table: true,
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "network_selection",
                OutboundDialOptions {
                    network_selection: Some(NetworkSelectionPlan {
                        strategy: NetworkSelectionStrategy::Fallback,
                        types: None,
                        fallback_types: Some(Box::from([
                            weneed_routing_core::HostNetworkType::Cellular,
                        ])),
                        fallback_delay_ms: 100,
                    }),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "detour",
                OutboundDialOptions {
                    detour: Some(Box::from("direct")),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "routing_mark",
                OutboundDialOptions {
                    routing_mark: 0x99,
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "protect_path",
                OutboundDialOptions {
                    protect_path: Some(Box::from("/tmp/protect.sock")),
                    ..OutboundDialOptions::default()
                },
            ),
        ];
        for (name, dial) in cases {
            let built = env.build_platform(&dial, false).unwrap();
            assert!(
                !built.platform.outbound_dial().is_some_and(|c| c.auto_detect_interface),
                "{name} must suppress autoDetectInterface"
            );
            assert!(
                !built
                    .platform
                    .outbound_dial()
                    .is_some_and(|c| c.routing_table_inherited_escape),
                "{name} must suppress escape FIB"
            );
            assert_ne!(
                built.platform.outbound_dial().and_then(|c| c.routing_table),
                Some(11),
                "{name} must not inherit escape FIB 11"
            );
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    type MockSocks4Reqs = Arc<std::sync::Mutex<Vec<(std::net::Ipv4Addr, u16, String)>>>;

    #[cfg(feature = "experimental-vless-raw-async")]
    type MockSocks4aReqs = Arc<std::sync::Mutex<Vec<(String, u16, String)>>>;

    #[cfg(feature = "experimental-vless-raw-async")]
    fn spawn_mock_socks4_echo_server(
        stop: Arc<std::sync::atomic::AtomicBool>,
    ) -> (u16, MockSocks4Reqs, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        use std::net::{Ipv4Addr, TcpListener};
        use std::sync::Mutex;
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let reqs = Arc::new(Mutex::new(Vec::new()));
        let reqs_ref = Arc::clone(&reqs);
        let handle = std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        s.set_nonblocking(false).unwrap();
                        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                        let mut hdr = [0u8; 8];
                        if s.read_exact(&mut hdr).is_err() {
                            continue;
                        }
                        assert_eq!(&hdr[0..2], &[0x04, 0x01]);
                        let dst_port = u16::from_be_bytes([hdr[2], hdr[3]]);
                        let ip = Ipv4Addr::new(hdr[4], hdr[5], hdr[6], hdr[7]);
                        let mut uid = Vec::new();
                        let mut b = [0u8; 1];
                        while s.read_exact(&mut b).is_ok() && b[0] != 0 {
                            uid.push(b[0]);
                        }
                        reqs_ref
                            .lock()
                            .unwrap()
                            .push((ip, dst_port, String::from_utf8(uid).unwrap()));
                        let _ = s.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]);
                        let mut tmp = [0u8; 128];
                        if let Ok(n) = s.read(&mut tmp)
                            && n > 0
                        {
                            let _ = s.write_all(&tmp[..n]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, reqs, handle)
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    fn spawn_mock_socks4a_echo_server(
        stop: Arc<std::sync::atomic::AtomicBool>,
    ) -> (u16, MockSocks4aReqs, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        use std::net::{Ipv4Addr, TcpListener};
        use std::sync::Mutex;
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let reqs = Arc::new(Mutex::new(Vec::new()));
        let reqs_ref = Arc::clone(&reqs);
        let handle = std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        s.set_nonblocking(false).unwrap();
                        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                        let mut hdr = [0u8; 8];
                        if s.read_exact(&mut hdr).is_err() {
                            continue;
                        }
                        assert_eq!(&hdr[0..2], &[0x04, 0x01]);
                        assert_eq!(&hdr[4..8], &[0, 0, 0, 1]);
                        let dst_port = u16::from_be_bytes([hdr[2], hdr[3]]);
                        let mut uid = Vec::new();
                        let mut domain = Vec::new();
                        let mut b = [0u8; 1];
                        while s.read_exact(&mut b).is_ok() && b[0] != 0 {
                            uid.push(b[0]);
                        }
                        while s.read_exact(&mut b).is_ok() && b[0] != 0 {
                            domain.push(b[0]);
                        }
                        reqs_ref.lock().unwrap().push((
                            String::from_utf8(domain).unwrap(),
                            dst_port,
                            String::from_utf8(uid).unwrap(),
                        ));
                        let _ = s.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]);
                        let mut tmp = [0u8; 128];
                        if let Ok(n) = s.read(&mut tmp)
                            && n > 0
                        {
                            let _ = s.write_all(&tmp[..n]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, reqs, handle)
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    async fn echo_via_detour(
        host: &str,
        port: u16,
        detour: &PreparedDetour,
        dns: Option<&ConfiguredDnsResolver>,
        platform: &PlatformNetwork,
        payload: &[u8],
    ) {
        use std::time::{Duration, Instant};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use weneed_reality_server_flight::CancellationToken;

        let cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = crate::rule_set_fetcher::dial_detour_host_tcp(
            host, port, detour, dns, platform, deadline, &cancel,
        )
        .await
        .expect("SOCKS4/4a detour dial must succeed");
        stream.write_all(payload).await.unwrap();
        let mut buf = vec![0u8; payload.len()];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf.as_slice(), payload);
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[test]
    fn socks4_and_socks4a_outbounds_work_as_internal_detour_targets() {
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicBool, Ordering};

        let stop = Arc::new(AtomicBool::new(false));
        let (ipv4_port, ipv4_reqs, ipv4_handle) = spawn_mock_socks4_echo_server(Arc::clone(&stop));
        let (domain_port, domain_reqs, domain_handle) =
            spawn_mock_socks4a_echo_server(Arc::clone(&stop));

        let cfg = format!(
            r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"dns":{{"resolvers":[{{"tag":"hosts-r","type":"hosts","settings":{{"entries":{{"s4-host.detour.test":["198.51.100.42"]}}}}}}],"final":"hosts-r"}},"inbound":[{{"tag":"in-s","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}}}}],"outbound":[{{"tag":"direct","protocol":"direct"}},{{"tag":"s4","protocol":"socks","server":{{"address":"127.0.0.1","port":{ipv4_port}}},"settings":{{"version":"4","username":"u4"}},"dial":{{"domainResolver":"hosts-r"}}}},{{"tag":"s4a","protocol":"socks","server":{{"address":"127.0.0.1","port":{domain_port}}},"settings":{{"version":"4a","username":"u4a"}}}},{{"tag":"s5-udp-only","protocol":"socks","server":{{"address":"127.0.0.1","port":{domain_port}}},"settings":{{"version":"5","tcpRelay":false,"udpRelay":true}}}}],"route":{{"final":"direct"}}}}"#
        );
        let plan = weneed_config_adapter::parse_native_config_json(&cfg).unwrap();
        let ipv4_idx = plan.outbounds().iter().position(|o| o.tag() == "s4").unwrap();
        let domain_idx = plan.outbounds().iter().position(|o| o.tag() == "s4a").unwrap();
        let udp_only_idx = plan
            .outbounds()
            .iter()
            .position(|o| o.tag() == "s5-udp-only")
            .unwrap();

        let platform = PlatformNetwork::default();
        let prepared_dns = crate::config_driven_dns::prepare_dns_plan(plan.dns()).unwrap();
        let dns_parts = crate::config_driven_dns::spawn_configured_network_with_platform(
            &prepared_dns,
            platform.clone(),
        )
        .unwrap();
        let dns_owner = dns_parts.owner;
        let dns_slot = Arc::new(OnceLock::new());
        let _ = dns_slot.set(dns_parts.resolver);
        let group_slot = Arc::new(OnceLock::new());

        let full_map = prepare_detours_map(
            &plan,
            [ipv4_idx, domain_idx],
            &platform,
            None,
            Some(&dns_slot),
            &group_slot,
        )
        .expect("SOCKS4 and SOCKS4a outbounds must be accepted as internal detour targets");
        let ob_map = prepare_dns_detours_from_outbounds(
            plan.outbounds(),
            [ipv4_idx, domain_idx],
            &platform,
            None,
        )
        .expect("OutboundsOnly detour prepare must accept SOCKS4 and SOCKS4a");
        assert!(ob_map.contains_key(&ipv4_idx) && ob_map.contains_key(&domain_idx));

        let Err(err) = prepare_detours_map(
            &plan,
            [udp_only_idx],
            &platform,
            None,
            Some(&dns_slot),
            &group_slot,
        ) else {
            panic!("expected DetourUnavailable for tcpRelay:false socks outbound");
        };
        assert!(matches!(err, RuleSetStartupError::DetourUnavailable));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dns = dns_slot.get();
            echo_via_detour("198.51.100.7", 443, full_map.get(&ipv4_idx).unwrap(), dns, &platform, b"ping-s4-ip").await;
            echo_via_detour("s4-host.detour.test", 8443, full_map.get(&ipv4_idx).unwrap(), dns, &platform, b"ping-s4-dm").await;
            echo_via_detour("rules.detour.test", 443, full_map.get(&domain_idx).unwrap(), dns, &platform, b"ping-s4a").await;
        });

        drop(full_map);
        drop(ob_map);
        drop(dns_slot);
        drop(dns_owner);
        stop.store(true, Ordering::Release);
        let _ = ipv4_handle.join();
        let _ = domain_handle.join();

        assert_eq!(
            *ipv4_reqs.lock().unwrap(),
            vec![
                (Ipv4Addr::new(198, 51, 100, 7), 443, "u4".to_owned()),
                (Ipv4Addr::new(198, 51, 100, 42), 8443, "u4".to_owned()),
            ]
        );
        assert_eq!(
            *domain_reqs.lock().unwrap(),
            vec![("rules.detour.test".to_owned(), 443, "u4a".to_owned())]
        );
    }
}
