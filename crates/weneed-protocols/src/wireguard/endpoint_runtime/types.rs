// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::future::Future;
#[cfg(feature = "udp-relay")]
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::{NativeWireguardEndpointPlan, WireguardPeerPlan};
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::{Destination, DomainName, Network};
use weneed_routing_core::{Host, InboundIdentity, IpPrefix};

use super::super::device::{WgDevice, WgDeviceHandle};
use super::super::stack::WgVirtualStackHandle;
#[cfg(feature = "udp-relay")]
use super::super::stack::{WgUdpReader, WgUdpWriter};
#[cfg(feature = "udp-relay")]
use crate::TcpDispatchError;
#[cfg(feature = "udp-relay")]
use weneed_platform_net::connection_budget::ConnectionBudget;
use weneed_platform_net::connection_budget::{ConnectionPermit, StreamBudget};
use crate::native_socks_transport::NativeTcpDispatcher;
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_raw_async_session::RawUploadReady;
use crate::stats_hooks::DynStatsCollector;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::{UdpDispatcher, UdpDispatchError};
use crate::vless_raw_state::RawCounters;
use crate::{PlatformNetwork, PolicyEnforcer};

pub(super) fn format_host(host: &Host) -> String {
    match host {
        Host::Ip(ip) => ip.to_string(),
        Host::Domain(domain) => domain.as_str().to_owned(),
    }
}

pub(super) fn format_ip_prefix(prefix: &IpPrefix) -> String {
    format!("{}/{}", prefix.network(), prefix.prefix_len())
}

pub(super) const DEFAULT_MAX_FLOWS: usize = 4096;
pub(super) const DEFAULT_ICMP_TIMEOUT: Duration = Duration::from_secs(4);

/// Target resolved by [`WgIcmpRouter`] for inbound WireGuard ICMP Echo Requests.
pub enum WgIcmpRouteTarget {
    Direct {
        /// Effective destination IP after any route `overrideAddress` rewrite.
        target_ip: IpAddr,
        /// Route-level `options.networkSelection`, if configured.
        network_selection: Option<Arc<weneed_routing_core::NetworkSelectionPlan>>,
    },
    Wireguard {
        endpoint: Arc<WireguardEndpointRuntime>,
        /// Effective destination IP after any route `overrideAddress` rewrite.
        target_ip: IpAddr,
    },
    Reply,
    Blocked,
}

/// Routing inputs for one authenticated peer's ICMP echo.
pub struct WgIcmpRouteRequest<'a> {
    pub inbound: &'a Arc<InboundIdentity>,
    pub source: Option<SocketAddr>,
    pub principal: weneed_routing_core::InboundPrincipal,
    pub dst_ip: IpAddr,
    pub dscp: Option<u8>,
    pub deadline: Instant,
    pub cancel: &'a CancellationToken,
}

/// Abstract route evaluator used by `WireguardEndpointRuntime` to route inbound ICMP echo.
pub trait WgIcmpRouter: Send + Sync {
    fn route_icmp<'a>(
        &'a self,
        request: WgIcmpRouteRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = WgIcmpRouteTarget> + Send + 'a>>;
}

/// Services handed to [`WireguardEndpointRuntime::start`] inside the active Tokio runtime.
#[derive(Clone)]
pub struct WireguardStartServices {
    pub tcp_dispatcher: Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
    #[cfg(feature = "udp-relay")]
    pub udp_dispatcher: Option<Arc<dyn UdpDispatcher>>,
    pub dns_hijack: Option<weneed_dns::tun_dns::SocketDnsHijack>,
    pub icmp_router: Arc<dyn WgIcmpRouter>,
    pub outbound_tags: Arc<[Box<str>]>,
}

/// Outbound UDP reader half for a WireGuard association.
#[cfg(feature = "udp-relay")]
pub struct WgOutboundUdpReader {
    pub(super) reader: WgUdpReader,
    pub(super) target: SocketAddr,
}

#[cfg(feature = "udp-relay")]
impl WgOutboundUdpReader {
    pub async fn recv(&mut self) -> Result<Vec<u8>, UdpDispatchError> {
        loop {
            let Some(pkt) = self.reader.recv_from().await else {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            };
            if pkt.src == self.target {
                return Ok(pkt.payload);
            }
        }
    }
}

/// Outbound UDP writer half for a WireGuard association.
#[cfg(feature = "udp-relay")]
pub struct WgOutboundUdpWriter {
    pub(super) writer: WgUdpWriter,
    pub(super) target: SocketAddr,
}

#[cfg(feature = "udp-relay")]
impl WgOutboundUdpWriter {
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), UdpDispatchError> {
        self.writer
            .send_to(payload.to_vec(), self.target)
            .await
            .map_err(UdpDispatchError::from)
    }

    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "public async UDP writer interface matches sibling protocol adapters"
    )]
    pub async fn close(&mut self) -> Result<(), UdpDispatchError> {
        Ok(())
    }

    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "public async UDP writer interface matches sibling protocol adapters"
    )]
    pub async fn finish(&mut self) -> Result<(), UdpDispatchError> {
        Ok(())
    }
}

#[cfg(feature = "udp-relay")]
#[derive(Default)]
pub(super) struct WgDomainNatTable {
    forward: HashMap<(Box<str>, u16), SocketAddr>,
    reverse: HashMap<SocketAddr, Option<Destination>>,
}

#[cfg(feature = "udp-relay")]
impl WgDomainNatTable {
    pub(super) fn record_domain(&mut self, domain: &DomainName, port: u16, resolved: SocketAddr) {
        let resolved = SocketAddr::new(resolved.ip().to_canonical(), resolved.port());
        let lower: Box<str> = domain
            .as_str()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .into_boxed_str();
        let dest = Destination::new(Network::Udp, Host::Domain(domain.clone()), port);
        self.forward.insert((lower, port), resolved);
        match self.reverse.get(&resolved) {
            None => {
                self.reverse.insert(resolved, Some(dest));
            }
            Some(Some(existing)) if existing == &dest => {}
            Some(_) => {
                self.reverse.insert(resolved, None);
            }
        }
    }

    pub(super) fn record_ip(&mut self, addr: SocketAddr) {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        if self.reverse.get(&addr).is_some_and(Option::is_some) {
            self.reverse.insert(addr, None);
        }
    }

    pub(super) fn lookup_forward(&self, domain: &DomainName, port: u16) -> Option<SocketAddr> {
        let lower: Box<str> = domain
            .as_str()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .into_boxed_str();
        self.forward.get(&(lower, port)).copied()
    }

    pub(super) fn resolve_reply(&self, src: SocketAddr) -> Destination {
        let canon = SocketAddr::new(src.ip().to_canonical(), src.port());
        if let Some(Some(dest)) = self.reverse.get(&canon) {
            return dest.clone();
        }
        Destination::new(Network::Udp, Host::Ip(canon.ip()), canon.port())
    }
}

#[cfg(feature = "udp-relay")]
pub(super) struct WgMultiUdpReader {
    pub(super) reader: WgUdpReader,
    pub(super) nat: Arc<Mutex<WgDomainNatTable>>,
}

#[cfg(feature = "udp-relay")]
impl WgMultiUdpReader {
    pub(super) async fn recv_with_addr(&mut self) -> Result<(Destination, Vec<u8>), UdpDispatchError> {
        let Some(pkt) = self.reader.recv_from().await else {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        };
        let src = self
            .nat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resolve_reply(pkt.src);
        Ok((src, pkt.payload))
    }
}

#[cfg(feature = "udp-relay")]
pub(super) struct WgMultiUdpWriter {
    pub(super) writer: WgUdpWriter,
    pub(super) runtime: Arc<WireguardEndpointRuntime>,
    pub(super) nat: Arc<Mutex<WgDomainNatTable>>,
    pub(super) cancel: CancellationToken,
}

#[cfg(feature = "udp-relay")]
impl WgMultiUdpWriter {
    pub(super) async fn send_to(
        &mut self,
        target: &Destination,
        payload: &[u8],
    ) -> Result<(), UdpDispatchError> {
        let resolved = match target.host() {
            Host::Ip(ip) => {
                let canonical = ip.to_canonical();
                if (canonical.is_ipv4() && !self.runtime.plan.settings.has_ipv4)
                    || (canonical.is_ipv6() && !self.runtime.plan.settings.has_ipv6)
                {
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsNoAddress));
                }
                let addr = SocketAddr::new(canonical, target.port());
                self.nat
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .record_ip(addr);
                addr
            }
            Host::Domain(domain) => {
                let cached = self
                    .nat
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .lookup_forward(domain, target.port());
                if let Some(addr) = cached {
                    addr
                } else {
                    let deadline = Instant::now() + Duration::from_secs(10);
                    let addr = self
                        .runtime
                        .resolve_inner_target(target, deadline, &self.cancel)
                        .await
                        .map_err(UdpDispatchError::Dispatch)?;
                    self.nat
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .record_domain(domain, target.port(), addr);
                    addr
                }
            }
        };
        self.writer
            .send_to(payload.to_vec(), resolved)
            .await
            .map_err(UdpDispatchError::from)
    }
}

pub(super) struct LivePeerEntry {
    pub(super) peer_id: Option<u32>,
    pub(super) plan: WireguardPeerPlan,
    // Only the installed domain configuration owns a strong reference.
    // Replacing it invalidates both outstanding and already queued answers.
    lookup_owner: Option<Arc<()>>,
}

impl LivePeerEntry {
    pub(super) fn new(plan: WireguardPeerPlan, peer_id: Option<u32>) -> Self {
        let mut entry = Self { plan, peer_id: None, lookup_owner: None };
        entry.attach(peer_id);
        entry
    }

    pub(super) fn attach(&mut self, peer_id: Option<u32>) {
        self.peer_id = peer_id;
        self.lookup_owner = (peer_id.is_some()
            && self.plan.endpoint.as_ref().is_some_and(|ep| matches!(ep.address, Host::Domain(_))))
            .then(|| Arc::new(()));
    }

    pub(super) fn lookup_ticket(&self) -> Option<std::sync::Weak<()>> {
        self.lookup_owner.as_ref().map(Arc::downgrade)
    }
}

pub(super) struct LivePeersState {
    pub(super) by_account: HashMap<Box<str>, LivePeerEntry>,
    pub(super) by_peer_id: HashMap<u32, Box<str>>,
}

impl LivePeersState {
    pub(super) fn from_plan(peers: &[WireguardPeerPlan]) -> Self {
        let mut by_account = HashMap::with_capacity(peers.len());
        let by_peer_id = HashMap::with_capacity(peers.len());
        for peer in peers {
            by_account.insert(peer.account_id.clone(), LivePeerEntry::new(peer.clone(), None));
        }
        Self {
            by_account,
            by_peer_id,
        }
    }
}

pub(super) struct PreparedSockets {
    pub(super) listen_sockets: Vec<(UdpSocket, SocketAddr, bool, Option<ConnectionPermit>)>,
    pub(super) bound_addrs: Vec<SocketAddr>,
}

pub(super) struct RunningState {
    pub(super) device: WgDevice,
    pub(super) stop: CancellationToken,
    pub(super) tasks: tokio::task::JoinSet<bool>,
    pub(super) shutdown: Option<super::super::shutdown::Shutdown>,
    pub(super) _permits: Vec<ConnectionPermit>,
}

tokio::task_local! {
    pub(super) static ACTIVE_DIAL_DETOUR_HUB: Option<Arc<crate::dial_detour_hooks::DetourHub>>;
}

/// Scopes a Core [`crate::dial_detour_hooks::DetourHub`] for outbound `WireguardEndpointRuntime`
/// dial lookups inside `fut` so internal detours reuse the canonical running WireGuard instance.
pub async fn with_wireguard_detour_hub<F>(
    hub: Option<Arc<crate::dial_detour_hooks::DetourHub>>,
    fut: F,
) -> F::Output
where
    F: Future,
{
    ACTIVE_DIAL_DETOUR_HUB.scope(hub, fut).await
}

/// Live runtime owner for a single `endpoints[type = "wireguard"]` definition.
pub struct WireguardEndpointRuntime {
    pub(super) plan: Arc<NativeWireguardEndpointPlan>,
    pub(super) identity: Arc<InboundIdentity>,
    pub(super) platform: PlatformNetwork,
    pub(super) canonical_hub: Option<Arc<crate::dial_detour_hooks::DetourHub>>,
    #[cfg(target_os = "linux")]
    pub(super) netns: Option<Arc<crate::policy_types::LinuxNetnsHandle>>,
    pub(super) resolution_backend: ServerResolutionBackend,
    pub(super) policy_enforcer: Arc<PolicyEnforcer>,
    pub(super) stats: DynStatsCollector,
    pub(super) ntp_clock: Arc<weneed_platform_net::ntp_clock::NtpClock>,
    pub(super) streams: StreamBudget,
    pub(super) capacity_rejections: std::sync::atomic::AtomicU32,
    pub(super) standalone_echoes: std::sync::OnceLock<
        Arc<weneed_platform_net::connection_budget::icmp::IcmpBudget>,
    >,
    #[cfg(feature = "udp-relay")]
    pub(super) udp_sessions: Option<Arc<ConnectionBudget>>,
    pub(super) resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    pub(super) _counters: Arc<RawCounters>,
    pub(super) peers: Mutex<LivePeersState>,
    /// The generation executor for a first dial by DNS, rules or a probe.
    pub(super) io_owner: std::sync::OnceLock<(tokio::runtime::Handle, CancellationToken)>,
    pub(super) prepared_sockets: Mutex<Option<PreparedSockets>>,
    pub(super) running: tokio::sync::Mutex<Option<RunningState>>,
    pub(super) device_handle: Mutex<Option<WgDeviceHandle>>,
    pub(super) stack_handle: Mutex<Option<WgVirtualStackHandle>>,
    pub(super) endpoint_refresh_notify: Arc<tokio::sync::Notify>,
    pub(super) edit_gate: Arc<tokio::sync::RwLock<()>>,
    pub(super) has_v4_outer: AtomicBool,
    pub(super) has_v6_outer: AtomicBool,
    pub(super) bound_outer_addrs: Mutex<Vec<SocketAddr>>,
}

impl std::fmt::Debug for WireguardEndpointRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireguardEndpointRuntime")
            .field("tag", &self.plan.tag)
            .field("accept_inbound", &self.plan.settings.accept_inbound)
            .finish_non_exhaustive()
    }
}

