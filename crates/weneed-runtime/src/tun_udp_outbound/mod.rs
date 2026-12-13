// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Scoped UDP dispatch through the existing ordered router and socket factory.
use std::collections::{BTreeMap, HashMap};
#[cfg(test)]
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
#[cfg(test)]
use std::time::Instant;

use weneed_config_adapter::{
    AddressPlan, CoreConfigPlan, DirectDialSources, OutboundProtocolPlan, SendThroughAddressPlan,
    StreamNetwork, StreamSecurityPlan, UdpAssociationMode, VlessFlow, VlessOutboundEncryptionPlan,
    VmessSecurity,
};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_config_adapter::{ShadowsocksUdpEncoding, SocksUdpEncoding};
#[cfg(test)]
use weneed_protocols::udp_hooks::TunIcmpEchoRequest;
#[cfg(test)]
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, DomainName, EgressFilter};
#[cfg(test)]
use weneed_routing_core::{Destination, Host, Network, Resolver};
use weneed_vless_session::Account;
#[cfg(test)]
use weneed_vless_wire::{Command, HeaderAddons};
use weneed_vmess_wire::Security as VmessWireSecurity;
#[cfg(test)]
use weneed_vmess_wire::{
    Address as VmessAddress, ClientResponse, ClientSession, Command as VmessCommand,
    Destination as VmessDestination,
};

#[cfg(test)]
use crate::NetworkAuthority;
use crate::connection_budget::{StreamBudget, StreamPermit};
use crate::routing_resolution::NativeRoutePlanner;
use crate::server_resolution::ServerResolutionBackend;
use crate::trojan_raw_native::TrojanEndpoint;
#[cfg(test)]
use crate::vless_raw_io::RawIo;
use crate::ws_resolution::ScopedServerResolver;
use crate::{PlatformNetwork, PlatformNetworkError, TcpDispatchError};

#[cfg(test)]
pub(crate) use weneed_protocols::udp_hooks::{ProtocolUdpReader, ProtocolUdpWriter};
pub(crate) use weneed_protocols::udp_hooks::{
    TunUdpConnection, TunUdpDispatcher, TunUdpError, TunUdpOpen, TunUdpReader, TunUdpWriter,
};

pub(super) enum VmessServer {
    Literal(SocketAddr),
    Scoped(Box<ScopedServerResolver>),
}

pub(super) enum Endpoint {
    Direct,
    Blackhole,
    Raw {
        server: SocketAddr,
        source: Option<IpAddr>,
        account: Arc<Account>,
    },
    #[cfg(feature = "transport-httpupgrade")]
    HttpUpgrade {
        endpoint: Box<crate::vless_raw_native::RawEndpoint>,
        account: Arc<Account>,
    },
    #[cfg(feature = "transport-legacy-http")]
    LegacyHttp {
        carrier: Box<crate::vless_raw_native::RawEndpoint>,
        account: Arc<Account>,
    },
    #[cfg(any(feature = "transport-mkcp", feature = "transport-quic", feature = "transport-xhttp-h3"))]
    VlessStream {
        endpoint: Box<crate::vless_raw_native::RawEndpoint>,
        account: Arc<Account>,
    },
    Trojan(Box<TrojanEndpoint>),
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeTrojan {
        endpoint: Box<crate::vless_raw_native::RawEndpoint>,
        tag: Box<str>,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeShadowsocks {
        endpoint: Box<crate::vless_raw_native::RawEndpoint>,
    },
    Vmess {
        server: VmessServer,
        source: Option<IpAddr>,
        uuid: [u8; 16],
        security: VmessWireSecurity,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    Socks(Box<crate::proxy_outbound::SocksOutboundEndpoint>),
    #[cfg(feature = "transport-anytls")]
    AnyTls(Box<crate::anytls_native::AnyTlsEndpoint>),
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2(Box<crate::hysteria2::Hysteria2OutboundEndpoint>),
    #[cfg(feature = "transport-tuic")]
    Tuic(Box<crate::tuic::TuicOutboundEndpoint>),
    #[cfg(feature = "experimental-vless-raw-async")]
    VlessReverse(crate::vless_reverse::PortalOutboundEndpoint),
    #[cfg(feature = "experimental-vless-raw-async")]
    VlessMux(Arc<crate::outbound_mux_pool::OutboundMuxPool>),
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVmess {
        endpoint: Box<crate::vless_raw_native::RawEndpoint>,
        packet_addr: bool,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVless {
        endpoint: Box<crate::vless_raw_native::RawEndpoint>,
        packet_addr: bool,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    Wireguard(Arc<crate::wireguard::WireguardEndpointRuntime>),
    Unsupported,
}

type ServerGroupCancelCache = Mutex<
    HashMap<
        (usize, Option<SocketAddr>),
        (std::time::Instant, crate::outbound_group::GroupCancellation),
    >,
>;

fn udp_node_fault(error: &TunUdpError) -> bool {
    match error {
        TunUdpError::Platform(p) | TunUdpError::Dispatch(TcpDispatchError::Platform(p)) => {
            !p.is_local_limit() && !matches!(p, PlatformNetworkError::Cancelled
                | PlatformNetworkError::PolicyDenied { .. })
        }
        TunUdpError::Unsupported
        | TunUdpError::Dispatch(TcpDispatchError::Cancelled
            | TcpDispatchError::LogicalStreamLimit
            | TcpDispatchError::InvalidDestination
            | TcpDispatchError::DnsNoAddress
            | TcpDispatchError::RouteRejected) => false,
        _ => true,
    }
}

#[test]
fn quic_memory_limits_are_neutral_for_udp_health_under_both_wrappers() {
    for limit in [PlatformNetworkError::QuicMemoryLimit, PlatformNetworkError::OutboundSocketLimit] {
        assert!(!udp_node_fault(&TunUdpError::Platform(limit)));
        assert!(!udp_node_fault(&TunUdpError::Dispatch(TcpDispatchError::Platform(limit))));
    }
    assert!(udp_node_fault(&TunUdpError::Wire));
}


pub(crate) struct Dispatcher<R, S> {
    routes: NativeRoutePlanner<R, S>,
    endpoints: Vec<Endpoint>,
    egress_filters: Box<[Option<Arc<EgressFilter>>]>,
    dial_sources: Box<[DirectDialSources]>,
    outbound_udp_association_modes: Box<[UdpAssociationMode]>,
    outbound_supports_multi_target_udp: Box<[bool]>,
    #[cfg(feature = "experimental-vless-raw-async")]
    resolution_backend: Option<ServerResolutionBackend>,
    platform: PlatformNetwork,
    outbound_platforms: Arc<[PlatformNetwork]>,
    active_tun_subnets: crate::tcp_outbound::raw::ActiveTunSubnets,
    outbound_netns: Arc<[Option<Box<str>>]>,
    inbound_capture_domains: HashMap<Box<str>, Box<str>>,
    streams: StreamBudget,
    log_runtime: Arc<crate::LogRuntime>,
    ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
    config_outbounds_key: usize,
    outbound_groups: Mutex<Option<Weak<crate::OutboundGroupRegistry>>>,
    recent_server_group_cancels: ServerGroupCancelCache,
    is_native: bool,
    connection_policy: Arc<weneed_config_adapter::NativeConnectionPolicyPlan>,
    inbound_policies: HashMap<Box<str>, Box<str>>,
    inbound_explicit_udp_timeout: HashMap<Box<str>, u64>,
    outbound_policies: Box<[Option<Box<str>>]>,
}
impl<R, S> Dispatcher<R, S> {
    pub(crate) fn with_stream_budget(mut self, streams: StreamBudget) -> Self {
        self.streams = streams;
        self
    }

    pub(crate) fn with_log_runtime(mut self, log_runtime: Arc<crate::LogRuntime>) -> Self {
        self.log_runtime = log_runtime;
        self
    }

    pub(crate) fn with_ntp_clock(
        mut self,
        ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
    ) -> Self {
        self.ntp_clock = ntp_clock;
        self
    }

    pub(super) fn inbound_capture_domain(
        &self,
        inbound: Option<&weneed_routing_core::InboundIdentity>,
    ) -> Option<Box<str>> {
        let tag = inbound?.tag();
        self.inbound_capture_domains.get(tag).cloned()
    }

    pub(super) fn record_server_group_cancel(
        &self,
        outbound_index: usize,
        source: Option<SocketAddr>,
        group_cancel: Option<crate::outbound_group::GroupCancellation>,
    ) {
        const TTL: std::time::Duration = std::time::Duration::from_secs(10);
        const CAP: usize = 1024;
        let now = std::time::Instant::now();
        let mut map = self
            .recent_server_group_cancels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (outbound_index, source);
        if let Some(gc) = group_cancel {
            if map.len() >= CAP && !map.contains_key(&key) {
                map.retain(|_, (ts, token)| {
                    now.saturating_duration_since(*ts) <= TTL && !token.is_cancelled()
                });
                if map.len() >= CAP {
                    map.clear();
                }
            }
            map.insert(key, (now, gc));
        } else {
            map.remove(&key);
        }
    }

    pub(super) fn lookup_recent_server_group_cancel(
        &self,
        outbound_index: usize,
        source: Option<SocketAddr>,
    ) -> Option<crate::outbound_group::GroupCancellation> {
        const TTL: std::time::Duration = std::time::Duration::from_secs(10);
        let now = std::time::Instant::now();
        let mut map = self
            .recent_server_group_cancels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (outbound_index, source);
        if let Some((ts, gc)) = map.get(&key) {
            if now.saturating_duration_since(*ts) <= TTL {
                return Some(gc.clone());
            }
            map.remove(&key);
        }
        None
    }

    pub(crate) fn with_outbound_groups(self, groups: &Arc<crate::OutboundGroupRegistry>) -> Self {
        *self
            .outbound_groups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::downgrade(groups));
        self
    }

    fn lookup_outbound_groups(&self) -> Option<Arc<crate::OutboundGroupRegistry>> {
        let mut guard = self
            .outbound_groups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(weak) = guard.as_ref() {
            weak.upgrade()
        } else {
            let found = crate::outbound_group::OutboundGroupRegistry::lookup_registry_for_config_ptr(
                self.config_outbounds_key,
            );
            if let Some(ref arc) = found {
                *guard = Some(Arc::downgrade(arc));
            }
            found
        }
    }

    fn record_outbound_udp_outcome(
        &self,
        index: usize,
        res: &Result<(Option<TunUdpConnection>, Option<StreamPermit>), TunUdpError>,
    ) {
        let is_ok = match res {
            Ok((Some(_), _)) => true,
            Ok((None, _)) => return,
            Err(err) if !udp_node_fault(err) => return,
            Err(_) => false,
        };
        if let Some(registry) = self.lookup_outbound_groups() {
            registry.record_udp_result(index, is_ok);
        }
    }

    pub(crate) fn with_outbound_platforms(mut self, platforms: Arc<[PlatformNetwork]>) -> Self {
        self.outbound_platforms = platforms;
        self
    }

    pub(crate) fn with_active_tun_subnets(
        mut self,
        active_tun_subnets: crate::tcp_outbound::raw::ActiveTunSubnets,
        outbound_netns: Arc<[Option<Box<str>>]>,
    ) -> Self {
        self.active_tun_subnets = active_tun_subnets;
        self.outbound_netns = outbound_netns;
        self
    }

    fn outbound_platform(&self, outbound_index: usize) -> &PlatformNetwork {
        self.outbound_platforms
            .get(outbound_index)
            .unwrap_or(&self.platform)
    }

    #[cfg(feature = "transport-legacy-http")]
    pub(crate) fn with_legacy_http_endpoints(
        mut self,
        config: &CoreConfigPlan,
        endpoints: &BTreeMap<usize, crate::raw_native::RawNativeEndpoint>,
    ) -> Self {
        for (&index, endpoint) in endpoints {
            #[cfg(feature = "experimental-vless-raw-async")]
            if matches!(
                self.endpoints.get(index),
                Some(Endpoint::VlessMux(_) | Endpoint::NativeVless { .. })
            ) {
                continue;
            }
            let Some(outbound) = config.outbounds().get(index) else {
                continue;
            };
            if outbound
                .stream()
                .is_some_and(|stream| stream.network().is_legacy_http())
                && let crate::raw_native::RawNativeEndpoint::Vless(carrier) = endpoint
                && let OutboundProtocolPlan::Vless(vless) = outbound.protocol()
                && let Some(slot) = self.endpoints.get_mut(index)
            {
                *slot = Endpoint::LegacyHttp {
                    carrier: carrier.clone(),
                    account: Arc::new(Account::new(
                        vless.user().id(),
                        vless.user().email().to_owned(),
                        vless.user().level(),
                        String::new(),
                    )),
                };
            }
        }
        self
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one configuration pass selects each protocol endpoint without physical IO"
    )]
    pub(crate) fn new(
        routes: NativeRoutePlanner<R, S>,
        config: &CoreConfigPlan,
        platform: PlatformNetwork,
        trojan: &BTreeMap<usize, TrojanEndpoint>,
        #[cfg(feature = "experimental-vless-raw-async")]
        native: &BTreeMap<usize, crate::raw_native::RawNativeEndpoint>,
        resolution_backend: Option<&ServerResolutionBackend>,
        selector: &Arc<dyn AddressSelector>,
    ) -> Self {
        let endpoints: Vec<Endpoint> = config
            .outbounds()
            .iter()
            .enumerate()
            .map(|(index, outbound)| match outbound.protocol() {
                OutboundProtocolPlan::Freedom(_) => Endpoint::Direct,
                OutboundProtocolPlan::Blackhole => Endpoint::Blackhole,
                OutboundProtocolPlan::Http(_) | OutboundProtocolPlan::Group(_) => {
                    Endpoint::Unsupported
                }
                #[cfg(feature = "transport-anytls")]
                OutboundProtocolPlan::AnyTls(anytls) => {
                    if anytls.udp_relay()
                        && let Some(crate::raw_native::RawNativeEndpoint::AnyTls(ep)) =
                            native.get(&index)
                        && ep.supports_udp()
                    {
                        Endpoint::AnyTls(ep.clone())
                    } else {
                        Endpoint::Unsupported
                    }
                }
                #[cfg(not(feature = "transport-anytls"))]
                OutboundProtocolPlan::AnyTls(_) => Endpoint::Unsupported,
                #[cfg(feature = "transport-hysteria2")]
                OutboundProtocolPlan::Hysteria2(hy2) => {
                    if hy2.udp_relay()
                        && let Some(crate::raw_native::RawNativeEndpoint::Hysteria2(ep)) =
                            native.get(&index)
                        && ep.supports_udp()
                    {
                        Endpoint::Hysteria2(ep.clone())
                    } else {
                        Endpoint::Unsupported
                    }
                }
                #[cfg(not(feature = "transport-hysteria2"))]
                OutboundProtocolPlan::Hysteria2(_) => Endpoint::Unsupported,
                #[cfg(feature = "transport-tuic")]
                OutboundProtocolPlan::Tuic(tuic) => {
                    if tuic.udp_relay()
                        && let Some(crate::raw_native::RawNativeEndpoint::Tuic(ep)) =
                            native.get(&index)
                        && ep.supports_udp()
                    {
                        Endpoint::Tuic(ep.clone())
                    } else {
                        Endpoint::Unsupported
                    }
                }
                #[cfg(not(feature = "transport-tuic"))]
                OutboundProtocolPlan::Tuic(_) => Endpoint::Unsupported,
                #[cfg(feature = "experimental-vless-raw-async")]
                OutboundProtocolPlan::Socks(socks) => {
                    if socks.udp_relay()
                        && let Some(crate::raw_native::RawNativeEndpoint::Socks(ep)) =
                            native.get(&index)
                        && ep.supports_udp()
                    {
                        Endpoint::Socks(ep.clone())
                    } else {
                        Endpoint::Unsupported
                    }
                }
                #[cfg(not(feature = "experimental-vless-raw-async"))]
                OutboundProtocolPlan::Socks(_) => Endpoint::Unsupported,
                #[cfg(feature = "experimental-vless-raw-async")]
                OutboundProtocolPlan::VlessReverse(rev) => {
                    if rev.udp_relay()
                        && let Some(crate::raw_native::RawNativeEndpoint::VlessReverse(ep)) =
                            native.get(&index)
                    {
                        Endpoint::VlessReverse((**ep).clone())
                    } else {
                        Endpoint::Unsupported
                    }
                }
                #[cfg(not(feature = "experimental-vless-raw-async"))]
                OutboundProtocolPlan::VlessReverse(_) => Endpoint::Unsupported,
                #[cfg(feature = "experimental-vless-raw-async")]
                OutboundProtocolPlan::Wireguard(wg) => {
                    if wg.settings.udp_relay
                        && let Some(crate::raw_native::RawNativeEndpoint::Wireguard(ep)) =
                            native.get(&index)
                    {
                        Endpoint::Wireguard(Arc::clone(ep))
                    } else {
                        Endpoint::Unsupported
                    }
                }
                #[cfg(not(feature = "experimental-vless-raw-async"))]
                OutboundProtocolPlan::Wireguard(_) => Endpoint::Unsupported,
                OutboundProtocolPlan::Trojan(plan) => {
                    if let Some(native_trojan) = plan.native() {
                        if !native_trojan.udp_relay()
                            || outbound
                                .mux()
                                .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
                        {
                            return Endpoint::Unsupported;
                        }
                        if let Some(crate::raw_native::RawNativeEndpoint::Vless(endpoint)) =
                            native.get(&index)
                        {
                            if let Some(pool) = endpoint.udp_mux_pool() {
                                return crate::protocols_runtime_bridge::downcast_mux_pool(pool)
                                    .map_or(Endpoint::Unsupported, Endpoint::VlessMux);
                            }
                            if native_trojan.flow() == VlessFlow::Vision {
                                return Endpoint::Unsupported;
                            }
                            return Endpoint::NativeTrojan {
                                endpoint: endpoint.clone(),
                                tag: outbound.tag().into(),
                            };
                        }
                        Endpoint::Unsupported
                    } else {
                        trojan
                            .get(&index)
                            .cloned()
                            .map_or(Endpoint::Unsupported, |ep| Endpoint::Trojan(Box::new(ep)))
                    }
                }
                #[cfg(feature = "experimental-vless-raw-async")]
                OutboundProtocolPlan::Shadowsocks(ss) => {
                    if !ss.udp_relay() {
                        return Endpoint::Unsupported;
                    }
                    if ss.multiplex().is_some_and(|m| m.enabled && !m.only_tcp) {
                        return match native.get(&index) {
                            Some(crate::raw_native::RawNativeEndpoint::Vless(endpoint)) => {
                                endpoint
                                    .mux_pool
                                    .as_ref()
                                    .and_then(|pool| {
                                        crate::protocols_runtime_bridge::downcast_mux_pool(
                                            Arc::clone(pool),
                                        )
                                    })
                                    .map_or(Endpoint::Unsupported, Endpoint::VlessMux)
                            }
                            _ => Endpoint::Unsupported,
                        };
                    }
                    match native.get(&index) {
                        Some(crate::raw_native::RawNativeEndpoint::Vless(endpoint)) => {
                            Endpoint::NativeShadowsocks {
                                endpoint: endpoint.clone(),
                            }
                        }
                        _ => Endpoint::Unsupported,
                    }
                }
                #[cfg(not(feature = "experimental-vless-raw-async"))]
                OutboundProtocolPlan::Shadowsocks(_) => Endpoint::Unsupported,
                OutboundProtocolPlan::Vless(vless) => {
                    if !vless.udp_relay()
                        || outbound
                            .mux()
                            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
                    {
                        return Endpoint::Unsupported;
                    }
                    #[cfg(feature = "experimental-vless-raw-async")]
                    if vless.is_native()
                        && let Some(crate::raw_native::RawNativeEndpoint::Vless(endpoint)) =
                            native.get(&index)
                    {
                        if vless.multiplex().is_some_and(|m| m.enabled && !m.only_tcp) {
                            return endpoint
                                .mux_pool
                                .as_ref()
                                .and_then(|pool| {
                                    crate::protocols_runtime_bridge::downcast_mux_pool(Arc::clone(
                                        pool,
                                    ))
                                })
                                .map_or(Endpoint::Unsupported, Endpoint::VlessMux);
                        }
                        if let Some(pool) = endpoint.udp_mux_pool() {
                            return crate::protocols_runtime_bridge::downcast_mux_pool(pool)
                                .map_or(Endpoint::Unsupported, Endpoint::VlessMux);
                        }
                        return Endpoint::NativeVless {
                            endpoint: endpoint.clone(),
                            packet_addr: vless.udp_encoding()
                                == weneed_config_adapter::VlessUdpEncoding::PacketAddr,
                        };
                    }
                    if vless.user().flow() != VlessFlow::None
                        || !matches!(vless.user().encryption(), VlessOutboundEncryptionPlan::None)
                    {
                        return Endpoint::Unsupported;
                    }
                    let account = Arc::new(Account::new(
                        vless.user().id(),
                        vless.user().email().to_owned(),
                        vless.user().level(),
                        String::new(),
                    ));
                    #[cfg(any(feature = "transport-mkcp", feature = "transport-quic", feature = "transport-xhttp-h3"))]
                    if outbound.stream().is_some_and(|stream| {
                        #[cfg(feature = "transport-xhttp-h3")]
                        if crate::xhttp_h3_outbound::is_h3(stream) {
                            return true;
                        }
                        cfg!(feature = "transport-mkcp") && stream.mkcp().is_some()
                            || cfg!(feature = "transport-quic") && stream.quic().is_some()
                    })
                    {
                        return match native.get(&index) {
                            Some(crate::raw_native::RawNativeEndpoint::Vless(endpoint)) => {
                                Endpoint::VlessStream {
                                    endpoint: endpoint.clone(),
                                    account,
                                }
                            }
                            _ => Endpoint::Unsupported,
                        };
                    }
                    #[cfg(feature = "transport-httpupgrade")]
                    if let Some(crate::raw_native::RawNativeEndpoint::Vless(endpoint)) =
                        native.get(&index)
                        && endpoint.http_upgrade_client().is_some()
                    {
                        return Endpoint::HttpUpgrade {
                            endpoint: endpoint.clone(),
                            account,
                        };
                    }
                    if outbound.stream().is_some_and(|stream| {
                        stream.network() != StreamNetwork::Tcp
                            || !matches!(stream.security(), StreamSecurityPlan::None)
                    }) {
                        return Endpoint::Unsupported;
                    }
                    let AddressPlan::Ip(address @ IpAddr::V4(_)) = vless.address() else {
                        return Endpoint::Unsupported;
                    };
                    let source = match outbound.send_through() {
                        None => None,
                        Some(plan) if plan.prefix().is_none() => match plan.address() {
                            SendThroughAddressPlan::Ip(ip @ IpAddr::V4(_)) => Some(*ip),
                            _ => return Endpoint::Unsupported,
                        },
                        Some(_) => return Endpoint::Unsupported,
                    };
                    Endpoint::Raw {
                        server: SocketAddr::new(*address, vless.port()),
                        source,
                        account,
                    }
                }
                OutboundProtocolPlan::Vmess(vmess) => {
                    if let Some(native_vmess) = vmess.native() {
                        if !native_vmess.udp_relay() {
                            return Endpoint::Unsupported;
                        }
                        #[cfg(feature = "experimental-vless-raw-async")]
                        {
                            let Some(crate::raw_native::RawNativeEndpoint::Vless(endpoint)) =
                                native.get(&index)
                            else {
                                return Endpoint::Unsupported;
                            };
                            if let Some(pool) = endpoint.udp_mux_pool() {
                                return crate::protocols_runtime_bridge::downcast_mux_pool(pool)
                                    .map_or(Endpoint::Unsupported, Endpoint::VlessMux);
                            }
                            return Endpoint::NativeVmess {
                                endpoint: endpoint.clone(),
                                packet_addr: native_vmess.udp_encoding()
                                    == weneed_config_adapter::VlessUdpEncoding::PacketAddr,
                            };
                        }
                        #[cfg(not(feature = "experimental-vless-raw-async"))]
                        return Endpoint::Unsupported;
                    }
                    if outbound
                        .mux()
                        .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
                        || outbound.stream().is_some_and(|stream| {
                            stream.network() != StreamNetwork::Tcp
                                || !matches!(stream.security(), StreamSecurityPlan::None)
                        })
                    {
                        return Endpoint::Unsupported;
                    }
                    let server = match vmess.address() {
                        AddressPlan::Ip(address @ IpAddr::V4(_)) => {
                            VmessServer::Literal(SocketAddr::new(*address, vmess.port()))
                        }
                        AddressPlan::Domain(domain) => {
                            let Ok(domain) = DomainName::new(domain.clone()) else {
                                return Endpoint::Unsupported;
                            };
                            let Some(backend) = resolution_backend.cloned() else {
                                return Endpoint::Unsupported;
                            };
                            VmessServer::Scoped(Box::new(ScopedServerResolver::new(
                                domain,
                                vmess.port(),
                                backend,
                                Arc::clone(selector),
                                platform.network_authority().clone(),
                            )))
                        }
                        AddressPlan::Ip(_) => return Endpoint::Unsupported,
                    };
                    let source = match outbound.send_through() {
                        None => None,
                        Some(plan) if plan.prefix().is_none() => match plan.address() {
                            SendThroughAddressPlan::Ip(ip @ IpAddr::V4(_)) => Some(*ip),
                            _ => return Endpoint::Unsupported,
                        },
                        Some(_) => return Endpoint::Unsupported,
                    };
                    Endpoint::Vmess {
                        server,
                        source,
                        uuid: vmess.user().id(),
                        security: match vmess.user().security() {
                            VmessSecurity::Auto => VmessWireSecurity::Auto,
                            VmessSecurity::Aes128Gcm => VmessWireSecurity::Aes128Gcm,
                            VmessSecurity::ChaCha20Poly1305 => VmessWireSecurity::ChaCha20Poly1305,
                        },
                    }
                }
            })
            .collect();
        let active_tun_subnets = crate::tcp_outbound::raw::ActiveTunSubnets::from_config(config);
        let egress_filters = config
            .outbounds()
            .iter()
            .map(|o| o.egress_filter().cloned())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let dial_sources = config
            .outbounds()
            .iter()
            .map(|o| match o.protocol() {
                OutboundProtocolPlan::Freedom(f) => f.dial_sources(),
                _ => DirectDialSources::default(),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let outbound_udp_association_modes = config
            .outbounds()
            .iter()
            .map(|o| o.protocol().udp_association_mode())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let outbound_supports_multi_target_udp = endpoints
            .iter()
            .zip(config.outbounds().iter())
            .map(|(ep, o)| match (ep, o.protocol()) {
                (Endpoint::Trojan(_), _) => true,
                #[cfg(feature = "experimental-vless-raw-async")]
                (Endpoint::NativeTrojan { .. }, _) => true,
                #[cfg(feature = "experimental-vless-raw-async")]
                (Endpoint::NativeShadowsocks { .. }, OutboundProtocolPlan::Shadowsocks(ss)) => {
                    matches!(
                        ss.udp_encoding(),
                        ShadowsocksUdpEncoding::Native
                            | ShadowsocksUdpEncoding::SingUotV1
                            | ShadowsocksUdpEncoding::SingUotV2
                    )
                }
                #[cfg(feature = "experimental-vless-raw-async")]
                (Endpoint::Socks(_), OutboundProtocolPlan::Socks(socks)) => matches!(
                    socks.udp_encoding(),
                    None | Some(
                        SocksUdpEncoding::Native
                            | SocksUdpEncoding::SingUotV1
                            | SocksUdpEncoding::SingUotV2
                    )
                ),
                #[cfg(feature = "transport-anytls")]
                (Endpoint::AnyTls(_), OutboundProtocolPlan::AnyTls(_)) => true,
                #[cfg(feature = "transport-hysteria2")]
                (Endpoint::Hysteria2(_), OutboundProtocolPlan::Hysteria2(_)) => true,
                #[cfg(feature = "transport-tuic")]
                (Endpoint::Tuic(_), OutboundProtocolPlan::Tuic(_)) => true,
                #[cfg(feature = "experimental-vless-raw-async")]
                (Endpoint::VlessMux(_), _) => true,
                #[cfg(feature = "experimental-vless-raw-async")]
                (Endpoint::NativeVless { packet_addr: true, .. }, _) => true,
                #[cfg(feature = "experimental-vless-raw-async")]
                (Endpoint::NativeVmess { packet_addr: true, .. }, _) => true,
                #[cfg(feature = "experimental-vless-raw-async")]
                (Endpoint::Wireguard(_), OutboundProtocolPlan::Wireguard(_)) => true,
                _ => false,
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let outbound_netns = config
            .outbounds()
            .iter()
            .map(|o| o.dial_options().netns.as_deref().map(Box::from))
            .collect();
        let inbound_capture_domains = config
            .inbounds()
            .iter()
            .filter_map(|inbound| {
                let dom = inbound
                    .socket_options()
                    .netns
                    .as_deref()
                    .and_then(crate::proxy_protocol::format_netns_capture_domain)?;
                Some((Box::from(inbound.tag()), dom))
            })
            .collect();
        let is_native = config.is_native();
        let connection_policy = Arc::new(config.connection_policy().clone());
        let mut inbound_policies: HashMap<Box<str>, Box<str>> = config
            .inbounds()
            .iter()
            .filter_map(|inbound| {
                inbound
                    .policy()
                    .map(|p| (Box::from(inbound.tag()), Box::from(p)))
            })
            .collect();
        let mut inbound_explicit_udp_timeout: HashMap<Box<str>, u64> = HashMap::new();
        for tun in config.tuns() {
            if let Some(p) = tun.policy() {
                inbound_policies.insert(Box::from(tun.tag()), Box::from(p));
            }
            if let Some(secs) = tun.udp_timeout_secs() {
                inbound_explicit_udp_timeout.insert(Box::from(tun.tag()), secs);
            }
        }
        let outbound_policies = config
            .outbounds()
            .iter()
            .map(|o| o.policy().map(Box::from))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let config_outbounds_key = config.outbounds().as_ptr() as usize;
        let cached_groups =
            crate::outbound_group::OutboundGroupRegistry::lookup_registry_for_config_ptr(
                config_outbounds_key,
            );
        Self {
            routes,
            endpoints,
            egress_filters,
            dial_sources,
            outbound_udp_association_modes,
            outbound_supports_multi_target_udp,
            #[cfg(feature = "experimental-vless-raw-async")]
            resolution_backend: resolution_backend.cloned(),
            platform,
            outbound_platforms: Arc::from([]),
            active_tun_subnets,
            outbound_netns,
            inbound_capture_domains,
            streams: StreamBudget::default(),
            log_runtime: crate::LogRuntime::disabled(),
            ntp_clock: crate::live_reload::current_registry().map(|reg| reg.ntp_clock()),
            config_outbounds_key,
            outbound_groups: Mutex::new(cached_groups.as_ref().map(Arc::downgrade)),
            recent_server_group_cancels: Mutex::new(HashMap::new()),
            is_native,
            connection_policy,
            inbound_policies,
            inbound_explicit_udp_timeout,
            outbound_policies,
        }
    }
}

mod connections;
mod dispatcher_open;
mod dispatcher_trait;
mod io_codecs;

pub(crate) use connections::RuntimeUdpConnection;
#[cfg(test)]
use io_codecs::{GatedRawIo, MAX_VMESS_RESPONSE_HEADER, VmessReader, VmessWriter};
pub(crate) use io_codecs::{RuntimeUdpReader, RuntimeUdpWriter};

#[cfg(test)]
#[path = "../unit_tests/tun_udp_outbound_tests.rs"]
mod tests;
