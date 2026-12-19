// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Registration, per-generation admission and stream handoff for native inbounds.

#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
pub(crate) mod child_session;
#[cfg(any(feature = "transport-xhttp", feature = "transport-quic", feature = "transport-mkcp"))]
mod stream_handlers;
#[cfg(feature = "transport-xhttp")]
mod applications;
mod proxy;
mod stream;
pub mod transport;

use std::sync::Arc;
use std::time::Instant;
use weneed_config_adapter::{CoreConfigPlan, InboundHandlerPlan, ProxyProtocolKind};
use weneed_platform_net::connection_budget::{
    ConnectionBudget, CoreResourceBudgets, InboundSessionPermit, StreamBudget,
};
use weneed_platform_net::listener_socket::InboundStreamIo;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::AddressSelector;
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
use weneed_tls_certs::raw_tls_config::PreparedServerTls;

use crate::direct_inbound::PreparedDirectInbound;
use crate::dns_inbound::PreparedDnsSniTarget;
use crate::native_socks_transport::{NativeFrontendReport, NativeTcpDispatcher};
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_async_session::{AsyncSocksSessionEvent, AsyncSocksSessionObserver};
use crate::socks_raw_async_session::RawUploadReady;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::UdpDispatcher;
use crate::{LogRuntime, PlatformNetwork, SocksSessionPolicy};

#[derive(Clone)]
pub enum InboundSecurity {
    None,
    Tls {
        tls: PreparedServerTls,
        reject_unknown_sni: bool,
    },
    Reality(Arc<crate::inbound_reality::InboundRealitySlot>),
}

impl InboundSecurity {
    fn start_reality(
        &self,
        params: &crate::inbound_reality::InboundRealityStartParams<'_>,
    ) -> std::io::Result<Option<crate::reality_server_async_cpu::RealityCpuOwner>> {
        match self {
            Self::Reality(slot) => slot.start(params),
            Self::None | Self::Tls { .. } => Ok(None),
        }
    }
}

#[derive(Clone)]
pub enum PreparedInboundSlot {
    Proxy {
        protocol: ProxyProtocolKind,
        security: InboundSecurity,
    },
    Direct(Arc<PreparedDirectInbound>),
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos"
    ))]
    Redirect(Arc<dyn crate::hooks::TransparentInboundTarget>),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Tproxy(Arc<dyn crate::hooks::TransparentInboundTarget>),
    SniRouter,
    Vless(Arc<crate::vless_inbound_transports::PreparedVlessInbound>),
    #[cfg(feature = "transport-anytls")]
    AnyTls(Arc<crate::anytls_inbound::PreparedAnyTlsInbound>),
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2(Arc<crate::hysteria2::PreparedHysteria2Inbound>),
    #[cfg(feature = "transport-tuic")]
    Tuic(Arc<crate::tuic::PreparedTuicInbound>),
    #[cfg(feature = "transport-nowhere")]
    Nowhere(Arc<crate::nowhere::Portal>),
    #[cfg(feature = "transport-nowhere")]
    NowhereEgress(Arc<crate::nowhere::PreparedNowhereEgressInbound>),
    #[cfg(feature = "transport-hysteria2")]
    HysteriaRealm(Arc<crate::hysteria_realm::PreparedHysteriaRealmInbound>),
    Trojan(Arc<crate::trojan_inbound::PreparedTrojanInbound>),
    Vmess(Arc<crate::vmess_inbound::PreparedVmessInbound>),
    Shadowsocks(Arc<crate::shadowsocks_inbound::PreparedShadowsocksInbound>),
    VlessReverse,
}

impl PreparedInboundSlot {
    #[must_use]
    pub fn transport(&self) -> Option<&transport::InboundTransport> {
        match self {
            Self::Vless(v) => Some(&v.transport),
            Self::Vmess(v) => Some(&v.transport),
            Self::Trojan(t) => Some(&t.transport),
            Self::Shadowsocks(s) => Some(&s.transport),
            _ => None,
        }
    }

    /// Starts the selected protocol's REALITY worker pool, if configured.
    ///
    /// # Errors
    /// Returns the original transport preparation or worker startup error.
    pub fn start_reality(
        &self,
        params: &crate::inbound_reality::InboundRealityStartParams<'_>,
    ) -> std::io::Result<Option<crate::reality_server_async_cpu::RealityCpuOwner>> {
        match self {
            #[cfg(feature = "transport-anytls")]
            Self::AnyTls(anytls) => anytls.security.start_reality(params),
            Self::Proxy { security, .. } => security.start_reality(params),
            Self::Vless(vless) => {
                vless.start_reality_if_needed(&crate::inbound_reality::InboundRealityStartParams {
                    stop: &vless.state.stop,
                    ..*params
                })
            }
            Self::Vmess(vmess) => vmess.security.start_reality(params),
            Self::Trojan(trojan) => trojan.security.start_reality(params),
            Self::Shadowsocks(ss) => ss.start_reality_if_needed(params),
            _ => Ok(None),
        }
    }
}

/// Borrowed by an inbound operation. A detour substitutes only the dispatchers.
#[derive(Clone)]
pub struct InboundServices {
    pub table: Arc<InboundTable>,
    pub platform: PlatformNetwork,
    pub resolution_backend: ServerResolutionBackend,
    pub selector: Arc<dyn AddressSelector>,
    pub log_runtime: Arc<LogRuntime>,
    pub portal_registry: Arc<crate::vless_reverse::PortalRegistry>,
    #[cfg(feature = "transport-nowhere")]
    pub nowhere_egress_registry: Arc<crate::nowhere::PortalEgressRegistry>,
    #[cfg(feature = "udp-relay")]
    pub udp_dispatcher: Option<Arc<dyn UdpDispatcher>>,
    pub tcp_dispatcher: Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
    pub registry: Arc<crate::vless_raw_state::RawRegistry>,
    pub io_counters: Arc<crate::vless_raw_state::RawCounters>,
    pub stats: crate::stats_hooks::DynStatsCollector,
    pub outbound_tags: Arc<[Box<str>]>,
    pub establishment_timeout: std::time::Duration,
    pub max_streams_per_connection: u32,
    pub xudp_global: Arc<dyn crate::hooks::XudpMigrationTableHandle>,
    pub resource_budgets: Arc<CoreResourceBudgets>,
}

impl InboundServices {
    /// Some listeners can yield connections with a lifetime spanning multiple
    /// generations. Choose their I/O driver before accepting or wrapping a stream.
    #[must_use]
    pub fn accepted_stream_driver(&self, index: usize) -> Option<tokio::runtime::Handle> {
        let plan = self.table.config().inbounds().get(index)?;
        if let Some(driver) = self.portal_registry.accept_driver(plan) {
            return Some(driver);
        }
        #[cfg(feature = "transport-nowhere")]
        if let Some(driver) = self.nowhere_egress_registry.accept_driver(plan) {
            return Some(driver);
        }
        None
    }
}

/// Stream accepted from a physical listener or admitted by an inbound detour.
pub struct InboundStream<'a> {
    pub socket: InboundStreamIo,
    pub endpoint: InboundEndpointContext,
    pub admitted_at: Instant,
    pub policy: SocksSessionPolicy,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a dyn AsyncSocksSessionObserver,
    pub streams: &'a StreamBudget,
    pub outer_permit: Option<InboundSessionPermit>,
}

/// Sniffing can move a pending stream to a target once. The prefix and
/// admission must move together, including on early return or cancellation.
pub(crate) struct PendingStream<'a> {
    pub stream: InboundStream<'a>,
    pub prefix: Vec<u8>,
    pub guard: DynHandshakeDropGuard<'a>,
}

/// Releases the pending handshake once the selected frontend is ready.
pub struct HandshakeDropGuard<'a, O: AsyncSocksSessionObserver + ?Sized> {
    observer: Option<&'a O>,
}

pub type DynHandshakeDropGuard<'a> = HandshakeDropGuard<'a, dyn AsyncSocksSessionObserver + 'a>;

impl<'a, O: AsyncSocksSessionObserver + ?Sized> HandshakeDropGuard<'a, O> {
    #[must_use]
    pub fn new(observer: &'a O) -> Self {
        Self {
            observer: Some(observer),
        }
    }

    #[must_use]
    pub fn into_dyn(mut self) -> DynHandshakeDropGuard<'a> {
        HandshakeDropGuard {
            observer: self
                .observer
                .take()
                .map(crate::socks_async_session::AsDynSocksSessionObserver::as_dyn_observer),
        }
    }

    /// The selected frontend will emit its own handshake completion event.
    fn delegate(mut self) {
        self.observer = None;
    }
}

impl<O: AsyncSocksSessionObserver + ?Sized> Drop for HandshakeDropGuard<'_, O> {
    fn drop(&mut self) {
        if let Some(observer) = self.observer {
            observer.observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
        }
    }
}

pub(crate) fn observe_cancellation<
    P: NativeFrontendReport,
    O: AsyncSocksSessionObserver + ?Sized,
>(
    report: &mut P,
    observer: &O,
    admitted_at: Instant,
) {
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::CancellationObserved, at);
    report.observe(
        AsyncSocksSessionEvent::CancellationObserved,
        at,
        admitted_at,
    );
}

/// One nonblocking UDP socket with its actual address and admission policy.
/// Multi-socket carriers keep this association through endpoint startup.
pub struct BoundDatagram {
    pub socket: std::net::UdpSocket,
    pub local_addr: std::net::SocketAddr,
    pub access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
}

/// A listener and every device or detour targeting it must use the same
/// admission budget. Only a newly prepared generation creates new slots.
pub struct InboundTable {
    config: Arc<CoreConfigPlan>,
    slots: Box<[PreparedInboundSlot]>,
    budgets: Box<[Arc<ConnectionBudget>]>,
    dns: Box<[Arc<PreparedDnsSniTarget>]>,
}

impl InboundTable {
    /// # Errors
    /// Rejects a plan and prepared slots with different index spaces.
    pub fn prepare(
        config: Arc<CoreConfigPlan>,
        slots: Vec<PreparedInboundSlot>,
        dns: Vec<Arc<PreparedDnsSniTarget>>,
        resources: &CoreResourceBudgets,
    ) -> Result<Arc<Self>, &'static str> {
        if slots.len() != config.inbounds().len() || dns.len() != config.dns_inbounds().len() {
            return Err("prepared inbound slots do not match the configuration");
        }
        let budgets = config
            .inbounds()
            .iter()
            .map(|inbound| resources.new_inbound_listener_budget_for(Some(inbound.tag())))
            .collect();
        Ok(Arc::new(Self {
            config,
            slots: slots.into_boxed_slice(),
            budgets,
            dns: dns.into_boxed_slice(),
        }))
    }

    #[must_use]
    pub fn config(&self) -> &Arc<CoreConfigPlan> {
        &self.config
    }

    #[must_use]
    pub fn slots(&self) -> &[PreparedInboundSlot] {
        &self.slots
    }

    /// Stop protocol-owned workers before joining listeners in this generation.
    pub fn stop_workers(&self) {
        for slot in self.slots() {
            if let PreparedInboundSlot::Vless(inbound) = slot {
                inbound.state.stop.cancel();
            }
            #[cfg(feature = "transport-xhttp")]
            if let Some(xhttp) = slot.xhttp() {
                xhttp.close_legacy();
            }
        }
    }

    #[cfg(feature = "transport-grpc")]
    pub async fn drain_aborted_rpcs(&self) {
        for slot in self.slots() {
            if let PreparedInboundSlot::Vless(inbound) = slot {
                inbound.state.drain_aborted_rpcs().await;
            }
        }
    }

    #[must_use]
    pub fn target(&self, index: usize) -> Option<(&InboundHandlerPlan, &PreparedInboundSlot)> {
        Some((self.config.inbounds().get(index)?, self.slots.get(index)?))
    }

    #[must_use]
    pub fn budget(&self, index: usize) -> Option<&Arc<ConnectionBudget>> {
        self.budgets.get(index)
    }

    pub(crate) fn dns(&self, index: usize) -> Option<&Arc<PreparedDnsSniTarget>> {
        self.dns.get(index)
    }
}
