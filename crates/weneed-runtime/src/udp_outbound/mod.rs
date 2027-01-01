// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Scoped UDP dispatch through the existing ordered router and socket factory.
use std::collections::{BTreeMap, HashMap};
#[cfg(test)]
use std::io;
#[cfg(test)]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
#[cfg(test)]
use std::time::Instant;

use weneed_config_adapter::{
    CoreConfigPlan, DirectDialSources, OutboundProtocolPlan, UdpAssociationMode,
};
#[cfg(test)]
use weneed_protocols::udp_hooks::IcmpEchoRequest;
#[cfg(test)]
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::EgressFilter;
#[cfg(test)]
use weneed_routing_core::{Destination, Host, Network, Resolver};
#[cfg(test)]
use weneed_vless_session::Account;
#[cfg(test)]
use weneed_vless_wire::{Command, HeaderAddons};
#[cfg(test)]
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
#[cfg(test)]
use crate::vless_raw_io::RawIo;
use crate::{PlatformNetwork, PlatformNetworkError, TcpDispatchError};

use weneed_protocols::udp_hooks::{UdpConnection, UdpDispatchError};
#[cfg(test)]
use weneed_protocols::udp_hooks::{UdpDispatcher, UdpReader};

mod endpoint;
use endpoint::Endpoint;

type ServerGroupCancelCache = Mutex<
    HashMap<
        (usize, Option<SocketAddr>),
        (std::time::Instant, crate::outbound_group::GroupCancellation),
    >,
>;

fn udp_node_fault(error: &UdpDispatchError) -> bool {
    match error {
        error if error.is_packet_rejection() => false,
        UdpDispatchError::Platform(p) | UdpDispatchError::Dispatch(TcpDispatchError::Platform(p)) => {
            !p.is_local_limit() && !matches!(p, PlatformNetworkError::Cancelled
                | PlatformNetworkError::PolicyDenied { .. })
        }
        UdpDispatchError::Unsupported
        | UdpDispatchError::Dispatch(TcpDispatchError::Cancelled
            | TcpDispatchError::LogicalStreamLimit
            | TcpDispatchError::InvalidDestination
            | TcpDispatchError::DnsNoAddress
            | TcpDispatchError::RouteRejected) => false,
        _ => true,
    }
}

#[test]
fn a_withdrawn_destination_does_not_mark_its_shared_outbound_as_failed() {
    for error in [
        UdpDispatchError::MappingWithdrawn,
        UdpDispatchError::Selected { index: 0, error: Box::new(UdpDispatchError::MappingWithdrawn) },
    ] {
        assert!(error.is_packet_rejection());
        assert!(!error.revoked());
        assert!(!udp_node_fault(&error));
    }
    let stopped = UdpDispatchError::Platform(PlatformNetworkError::Cancelled);
    assert!(stopped.revoked());
    assert!(!stopped.is_packet_rejection());
}

#[test]
fn quic_memory_limits_are_neutral_for_udp_health_under_both_wrappers() {
    for limit in [PlatformNetworkError::QuicMemoryLimit, PlatformNetworkError::OutboundSocketLimit] {
        assert!(!udp_node_fault(&UdpDispatchError::Platform(limit)));
        assert!(!udp_node_fault(&UdpDispatchError::Dispatch(TcpDispatchError::Platform(limit))));
    }
    assert!(udp_node_fault(&UdpDispatchError::Wire));
    assert!(!udp_node_fault(&UdpDispatchError::EmptyDatagramUnsupported));
    assert!(!udp_node_fault(&UdpDispatchError::DatagramTooLarge {
        actual: 65_520,
        maximum: 65_519,
    }));
}


pub(crate) struct Dispatcher<R, S> {
    routes: NativeRoutePlanner<R, S>,
    route_modes: Option<Arc<weneed_routing_core::RouteModeState>>,
    live_routes: Box<[Arc<weneed_routing_core::LiveRuleSet>]>,
    endpoints: Vec<Endpoint>,
    egress_filters: Box<[Option<Arc<EgressFilter>>]>,
    dial_sources: Box<[DirectDialSources]>,
    outbound_udp_association_modes: Box<[UdpAssociationMode]>,
    outbound_supports_multi_target_udp: Box<[bool]>,
    resolution_backend: Option<ServerResolutionBackend>,
    platform: PlatformNetwork,
    outbound_platforms: Arc<[PlatformNetwork]>,
    active_tun_subnets: crate::tcp_outbound::raw::ActiveTunSubnets,
    outbound_netns: Arc<[Option<Box<str>>]>,
    inbound_capture_domains: HashMap<Box<str>, Box<str>>,
    streams: StreamBudget,
    resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    log_runtime: Arc<crate::LogRuntime>,
    recent_server_group_cancels: ServerGroupCancelCache,
    connection_policy: Arc<weneed_config_adapter::NativeConnectionPolicyPlan>,
    inbound_policies: HashMap<Box<str>, Box<str>>,
    inbound_explicit_udp_timeout: HashMap<Box<str>, u64>,
    outbound_policies: Box<[Option<Box<str>>]>,
}
impl<R, S> Dispatcher<R, S> {
    // All UDP admission paths use this projection, including full-cone and
    // server associations that can be created before the first socket opens.
    fn udp_endpoint(&self, index: usize) -> Result<&Endpoint, UdpDispatchError> {
        match self.endpoints.get(index) {
            None | Some(Endpoint::Unsupported | Endpoint::Wireguard { udp_relay: false, .. }) => {
                Err(UdpDispatchError::Unsupported)
            }
            Some(endpoint) => Ok(endpoint),
        }
    }

    pub(crate) fn with_stream_budget(mut self, streams: StreamBudget) -> Self {
        self.streams = streams;
        self
    }

    pub(crate) fn with_resource_budgets(
        mut self,
        resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    ) -> Self {
        self.resource_budgets = resource_budgets;
        self
    }

    pub(crate) fn with_log_runtime(mut self, log_runtime: Arc<crate::LogRuntime>) -> Self {
        self.log_runtime = log_runtime;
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

    fn record_outbound_udp_outcome(
        &self,
        index: usize,
        res: &Result<(Option<UdpConnection>, Option<StreamPermit>), UdpDispatchError>,
    ) {
        let is_ok = match res {
            Ok((Some(_), _)) => true,
            Ok((None, _)) => return,
            Err(err) if !udp_node_fault(err) => return,
            Err(_) => false,
        };
        if let Some(registry) = self.routes.outbound_groups() {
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

    pub(crate) fn new(
        routes: NativeRoutePlanner<R, S>,
        config: &CoreConfigPlan,
        platform: PlatformNetwork,
        native: &BTreeMap<usize, crate::raw_native::RawNativeEndpoint>,
        resolution_backend: Option<&ServerResolutionBackend>,
    ) -> Self {
        let endpoints: Vec<Endpoint> = config
            .outbounds()
            .iter()
            .enumerate()
            .map(|(index, outbound)| Endpoint::prepare(outbound, native.get(&index)))
            .collect();
        let active_tun_subnets = platform.tun_subnets_for(config);
        let platform = platform.with_active_tun_subnets(active_tun_subnets.clone());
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
            .map(Endpoint::multi_target_candidate)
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
        Self {
            routes,
            route_modes: config.route_modes().cloned(),
            live_routes: config.routing().map_or_else(Vec::new, weneed_config_adapter::RoutingPlan::live_rule_sets).into_boxed_slice(),
            endpoints,
            egress_filters,
            dial_sources,
            outbound_udp_association_modes,
            outbound_supports_multi_target_udp,
            resolution_backend: resolution_backend.cloned(),
            platform,
            outbound_platforms: Arc::from([]),
            active_tun_subnets,
            outbound_netns,
            inbound_capture_domains,
            streams: StreamBudget::default(),
            resource_budgets: crate::connection_budget::CoreResourceBudgets::from_limits(
                config.limits(),
            ),
            log_runtime: crate::LogRuntime::disabled(),
            recent_server_group_cancels: Mutex::new(HashMap::new()),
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
mod ingress;
mod io_codecs;
mod selected_writer;
mod unaddressed;
#[cfg(feature = "transport-ws")]
mod vmess_ws;

pub(crate) use connections::RuntimeUdpConnection;
#[cfg(test)]
use io_codecs::{MAX_VMESS_RESPONSE_HEADER, VmessReader, VmessWriter};
pub(crate) use io_codecs::{RuntimeUdpReader, RuntimeUdpWriter};

#[cfg(test)]
#[path = "../unit_tests/udp_outbound_tests.rs"]
mod tests;
