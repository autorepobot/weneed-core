// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Scoped UDP dispatch through the existing ordered router and socket factory.
use std::collections::{BTreeMap, HashMap};
#[cfg(test)]
use std::io;
#[cfg(test)]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
#[cfg(test)]
use std::time::Instant;

use weneed_config_adapter::{
    CoreConfigPlan, DirectDialSources, OutboundProtocolPlan, UdpAssociationMode,
};
#[cfg(test)]
use weneed_protocols::udp_hooks::TunIcmpEchoRequest;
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

#[cfg(test)]
pub(crate) use weneed_protocols::udp_hooks::{ProtocolUdpReader, ProtocolUdpWriter};
pub(crate) use weneed_protocols::udp_hooks::{
    TunUdpConnection, TunUdpDispatcher, TunUdpError, TunUdpOpen, TunUdpReader, TunUdpWriter,
};

mod endpoint;
use endpoint::Endpoint;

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
    resolution_backend: Option<ServerResolutionBackend>,
    platform: PlatformNetwork,
    outbound_platforms: Arc<[PlatformNetwork]>,
    active_tun_subnets: crate::tcp_outbound::raw::ActiveTunSubnets,
    outbound_netns: Arc<[Option<Box<str>>]>,
    inbound_capture_domains: HashMap<Box<str>, Box<str>>,
    streams: StreamBudget,
    log_runtime: Arc<crate::LogRuntime>,
    config_outbounds_key: usize,
    outbound_groups: Mutex<Option<Weak<crate::OutboundGroupRegistry>>>,
    recent_server_group_cancels: ServerGroupCancelCache,
    connection_policy: Arc<weneed_config_adapter::NativeConnectionPolicyPlan>,
    inbound_policies: HashMap<Box<str>, Box<str>>,
    inbound_explicit_udp_timeout: HashMap<Box<str>, u64>,
    outbound_policies: Box<[Option<Box<str>>]>,
}
impl<R, S> Dispatcher<R, S> {
    // All UDP admission paths use this projection, including full-cone and
    // server associations that can be created before the first socket opens.
    fn udp_endpoint(&self, index: usize) -> Result<&Endpoint, TunUdpError> {
        match self.endpoints.get(index) {
            None | Some(Endpoint::Unsupported | Endpoint::Wireguard { udp_relay: false, .. }) => {
                Err(TunUdpError::Unsupported)
            }
            Some(endpoint) => Ok(endpoint),
        }
    }

    pub(crate) fn with_stream_budget(mut self, streams: StreamBudget) -> Self {
        self.streams = streams;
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
            resolution_backend: resolution_backend.cloned(),
            platform,
            outbound_platforms: Arc::from([]),
            active_tun_subnets,
            outbound_netns,
            inbound_capture_domains,
            streams: StreamBudget::default(),
            log_runtime: crate::LogRuntime::disabled(),
            config_outbounds_key,
            outbound_groups: Mutex::new(cached_groups.as_ref().map(Arc::downgrade)),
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
mod io_codecs;
#[cfg(feature = "transport-ws")]
mod vmess_ws;

pub(crate) use connections::RuntimeUdpConnection;
#[cfg(test)]
use io_codecs::{MAX_VMESS_RESPONSE_HEADER, VmessReader, VmessWriter};
pub(crate) use io_codecs::{RuntimeUdpReader, RuntimeUdpWriter};

#[cfg(test)]
#[path = "../unit_tests/tun_udp_outbound_tests.rs"]
mod tests;
