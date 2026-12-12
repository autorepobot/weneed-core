// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
#[cfg(feature = "transport-xhttp")]
use std::net::Ipv4Addr;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
#[cfg(any(feature = "tun-tcp", feature = "transport-xhttp"))]
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
#[cfg(feature = "transport-xhttp")]
use tokio::sync::mpsc;
#[cfg(feature = "transport-xhttp")]
use tokio::task::{JoinHandle, JoinSet};
#[cfg(feature = "transport-xhttp-h3")]
use weneed_config_adapter::InboundAccessControl;
use weneed_config_adapter::{AddressPlan, GeneralQuicLimits, InboundHandlerPlan, NativeQuicGeneralPlan, NativeShadowsocksInboundPlan, RealityPlan, RealityServerPlan, RealityTargetPlan, StreamNetwork, StreamSecurityPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{RealityServerAlpnProfile, RealityServerRuntime};
use weneed_routing_core::{DomainName, Host, InboundIdentity, InboundProtocol, ResolveQuery, Resolver};
use zeroize::Zeroizing;
use crate::config_driven_dns::state_store::sha256_bytes;
#[cfg(feature = "transport-xhttp")]
use crate::connection_budget::StreamBudget;
#[cfg(feature = "transport-xhttp")]
use crate::native_socks_transport::NativeFrontendReport;
use crate::ntp_sync::NtpClock;
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::raw_server_async_observe::RawServerAsyncObserver;
#[cfg(feature = "transport-xhttp")]
use crate::raw_server_async_session::select_establishment;
use crate::raw_tls_config::{PreparedServerTls, prepared_server_with_admission, rebind_acme_server_config};
use crate::reality_server::{PreparedRealityServerInputs, RealityServer};
use crate::reality_server_async_cpu::{RealityCpuHandle, RealityCpuOwner};
use crate::reality_server_async_observe::RealityServerAsyncObserver;
use crate::server_network::ServerNetwork;
use crate::server_resolution::ServerResolutionBackend;
use crate::shadowsocks_accounts::ShadowsocksInboundRuntime;
use crate::shadowsocks_stream::{ServerKeyCandidate, apply_tcp_rst_linger};
#[cfg(feature = "transport-xhttp")]
use crate::sni_router::SniRouterServices;
use crate::socks_handshake::SocksConnectHost;
#[cfg(feature = "transport-xhttp")]
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::CoreHostPolicy;
#[cfg(feature = "transport-xhttp")]
use super::carriers::RegisteredShadowsocksObserver;
#[cfg(feature = "transport-xhttp")]
use super::wire_tcp::serve_shadowsocks_wire_io;

#[cfg(feature = "tun-tcp")]
pub(super) const SS_NAT_CAP: usize = 4096;
#[cfg(feature = "tun-tcp")]
pub(super) const MAX_UDP_PACKET_LEN: usize = 65_507;

pub(super) fn ss_mux_user_id(account_id: &str) -> [u8; 16] {
    let digest = sha256_bytes(account_id.as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

pub(super) fn host_to_socks_host(host: &Host) -> SocksConnectHost {
    match host {
        Host::Ip(ip) => SocksConnectHost::Ip(ip.to_canonical()),
        Host::Domain(domain) => {
            SocksConnectHost::Domain(domain.as_str().as_bytes().to_vec().into_boxed_slice())
        }
    }
}

#[cfg(feature = "tun-tcp")]
pub(super) fn address_plan_to_host(plan: &AddressPlan) -> Option<Host> {
    match plan {
        AddressPlan::Ip(ip) => Some(Host::Ip(ip.to_canonical())),
        AddressPlan::Domain(domain) => weneed_routing_core::DomainName::new(domain.clone())
            .ok()
            .map(Host::Domain),
    }
}

pub(super) fn address_plan_to_socks_host(plan: &AddressPlan) -> SocksConnectHost {
    match plan {
        AddressPlan::Ip(ip) => SocksConnectHost::Ip(ip.to_canonical()),
        AddressPlan::Domain(domain) => {
            SocksConnectHost::Domain(domain.as_str().as_bytes().to_vec().into_boxed_slice())
        }
    }
}

pub(super) fn legacy_drain_secret(candidates: &[ServerKeyCandidate]) -> Vec<u8> {
    let mut material = Zeroizing::new(Vec::new());
    for cand in candidates {
        material.extend_from_slice(&cand.master_key);
    }
    if material.is_empty() {
        b"weneed-ss-fallback-drain".to_vec()
    } else {
        sha256_bytes(&material).to_vec()
    }
}

/// Wrapper around raw `TcpStream` that lets bare SS-2022 TCP trigger `SO_LINGER(0)` RST on rejection
/// while preserving any coalesced bytes parsed after a PROXY protocol header.
pub(super) struct BareTcpRstIo {
    pub(super) inner: TcpStream,
    prefix: bytes::Bytes,
    arm_rst: Arc<std::sync::atomic::AtomicBool>,
}

impl BareTcpRstIo {
    pub(super) fn with_prefix(inner: TcpStream, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix: bytes::Bytes::from(prefix),
            arm_rst: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub(super) fn rst_handle(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.arm_rst)
    }
}

impl Drop for BareTcpRstIo {
    fn drop(&mut self) {
        if self.arm_rst.load(std::sync::atomic::Ordering::Acquire) {
            apply_tcp_rst_linger(&self.inner);
        }
    }
}

impl AsyncRead for BareTcpRstIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            if take > 0 {
                let chunk = self.prefix.split_to(take);
                buf.put_slice(&chunk);
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BareTcpRstIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ShadowsocksInboundHost {
    Literal(SocketAddr),
    Domain { name: DomainName, port: u16 },
    Placeholder,
}

pub(super) struct LiveShadowsocksReality {
    pub(super) runtime: Arc<RealityServerRuntime>,
    pub(super) network: Arc<ServerNetwork>,
    pub(super) target_endpoint: crate::reality_server_async_handshake::RealityAsyncTargetEndpoint,
    pub(super) cpu: RealityCpuHandle,
    pub(super) raw_observer: RawServerAsyncObserver,
    pub(super) reality_observer: RealityServerAsyncObserver,
}

pub struct ShadowsocksRealitySlot {
    pub(super) inputs: Mutex<Option<PreparedRealityServerInputs>>,
    pub(super) target: ShadowsocksInboundHost,
    pub(super) target_endpoint: crate::reality_server_async_handshake::RealityAsyncTargetEndpoint,
    pub(super) live: OnceLock<LiveShadowsocksReality>,
}

impl ShadowsocksRealitySlot {
    pub(super) fn prepare(
        plan: &RealityServerPlan,
        alpn: RealityServerAlpnProfile,
    ) -> Result<Self, &'static str> {
        let target = match plan.target() {
            RealityTargetPlan::Unix { .. } => {
                #[cfg(not(unix))]
                {
                    return Err("Unix REALITY target is unsupported on this platform");
                }
                #[cfg(unix)]
                {
                    ShadowsocksInboundHost::Placeholder
                }
            }
            RealityTargetPlan::Tcp { .. }
                if plan.detour_index().is_some() || plan.domain_resolver().is_some() =>
            {
                ShadowsocksInboundHost::Placeholder
            }
            RealityTargetPlan::Tcp { host, port } => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    ShadowsocksInboundHost::Literal(SocketAddr::new(ip.to_canonical(), *port))
                } else {
                    let name = DomainName::new(host)
                        .map_err(|_| "Shadowsocks REALITY target domain is invalid")?;
                    ShadowsocksInboundHost::Domain { name, port: *port }
                }
            }
        };
        let target_endpoint =
            crate::reality_server_async_handshake::RealityAsyncTargetEndpoint::from_plan(plan)
                .unwrap_or_default();
        let inputs = RealityServer::prepare_inputs(plan, alpn)
            .map_err(|_| "Shadowsocks REALITY security preparation failed")?;
        Ok(Self {
            inputs: Mutex::new(Some(inputs)),
            target,
            target_endpoint,
            live: OnceLock::new(),
        })
    }

    /// Starts the REALITY server runtime and CPU worker pool for this slot if not already live.
    ///
    /// # Errors
    /// Returns an `io::Error` if the prepared inputs were already consumed, target DNS resolution
    /// fails, or starting the REALITY runtime/CPU pool fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "public REALITY slot starter preserves flat runtime parameters for inbound listener callers"
    )]
    pub fn start(
        &self,
        max_active_connections: usize,
        max_pending_handshakes: usize,
        resolution_backend: ServerResolutionBackend,
        platform: crate::PlatformNetwork,
        operation_timeout: Duration,
        poll: Duration,
        parent: &CancellationToken,
        stop: &CancellationToken,
    ) -> io::Result<Option<RealityCpuOwner>> {
        if self.live.get().is_some() {
            return Ok(None);
        }
        let inputs = self
            .inputs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| io::Error::other("Shadowsocks REALITY inputs already consumed"))?;
        let network = Arc::new(ServerNetwork::new(
            resolution_backend,
            platform,
            operation_timeout,
            poll,
        ));
        let context = network
            .begin(parent)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let runtime = match &self.target {
            ShadowsocksInboundHost::Placeholder => inputs
                .with_target_connector(network.reality_connector())
                .into_async_runtime_with_placeholder(),
            ShadowsocksInboundHost::Literal(addr) => inputs
                .with_target_connector(network.reality_connector())
                .with_resolved_target(*addr)
                .map_err(|err| io::Error::other(err.to_string()))?
                .into_runtime(),
            ShadowsocksInboundHost::Domain { name, port } => {
                let answers = network
                    .scoped_resolver(&context)
                    .lookup(name, ResolveQuery::BOTH)
                    .map_err(|err| io::Error::other(err.to_string()))?;
                let ip = answers
                    .first()
                    .ok_or_else(|| io::Error::other("empty DNS answer for Shadowsocks REALITY target"))?;
                let resolved_target = SocketAddr::new(ip.to_canonical(), *port);
                inputs
                    .with_target_connector(network.reality_connector())
                    .with_resolved_target(resolved_target)
                    .map_err(|err| io::Error::other(err.to_string()))?
                    .into_runtime()
            }
        };
        let cpu_owner = RealityCpuOwner::start(max_pending_handshakes.max(1), stop.clone())
            .map_err(|err| io::Error::other(err.to_string()))?;
        let reality_observer = RealityServerAsyncObserver::default();
        reality_observer.install_cpu(cpu_owner.state());
        let raw_observer = RawServerAsyncObserver::new(
            max_active_connections.max(1),
            max_pending_handshakes.max(1),
        );
        raw_observer.install_reality(reality_observer.clone());
        let cpu = cpu_owner.handle();
        let _ = self.live.set(LiveShadowsocksReality {
            runtime,
            network,
            target_endpoint: self.target_endpoint.clone(),
            cpu,
            raw_observer,
            reality_observer,
        });
        Ok(Some(cpu_owner))
    }
}

pub enum ShadowsocksInboundSecurity {
    None,
    Tls {
        tls: PreparedServerTls,
        reject_unknown_sni: bool,
    },
    Reality(Arc<ShadowsocksRealitySlot>),
}

#[derive(Clone)]
pub enum ShadowsocksInboundCarrier {
    Tcp(Option<Arc<weneed_config_adapter::TcpHttpHeaderPlan>>),
    #[cfg(feature = "transport-ws")]
    Ws(crate::ws_transport::WsOptions),
    #[cfg(feature = "transport-httpupgrade")]
    HttpUpgrade(Arc<weneed_config_adapter::HttpUpgradePlan>),
    #[cfg(feature = "transport-legacy-http")]
    LegacyHttp(Arc<weneed_config_adapter::LegacyHttpPlan>),
    #[cfg(feature = "transport-grpc")]
    Grpc(Arc<ShadowsocksGrpcConfig>),
    #[cfg(feature = "transport-xhttp")]
    Xhttp(Arc<ShadowsocksXhttpSlot>),
    #[cfg(feature = "transport-quic")]
    Quic(weneed_config_adapter::QuicPlan),
    #[cfg(feature = "transport-mkcp")]
    Mkcp(crate::mkcp::Options),
}

#[cfg(feature = "transport-grpc")]
#[derive(Clone)]
pub struct ShadowsocksGrpcConfig {
    pub(super) tun_path: Option<Box<str>>,
    pub(super) tun_multi_path: Option<Box<str>>,
    pub(super) max_streams_per_parent: u32,
    pub(super) keepalive: Option<Duration>,
    pub(super) ping_timeout: Duration,
}

#[cfg(feature = "transport-grpc")]
impl ShadowsocksGrpcConfig {
    pub(super) fn mode(&self, path: &str) -> Option<crate::grpc_wire::GrpcMode> {
        if self.tun_multi_path.as_deref() == Some(path) {
            Some(crate::grpc_wire::GrpcMode::TunMulti)
        } else if self.tun_path.as_deref() == Some(path) {
            Some(crate::grpc_wire::GrpcMode::Tun)
        } else {
            None
        }
    }
}

#[cfg(feature = "transport-xhttp")]
pub struct ShadowsocksXhttpSlot {
    pub(super) options: Mutex<Option<crate::xhttp_server::Options>>,
    pub(super) live: OnceLock<Arc<ShadowsocksXhttpRuntime>>,
}

#[cfg(feature = "transport-xhttp")]
pub(super) struct ShadowsocksXhttpRuntime {
    pub(super) has_h1: bool,
    pub(super) allows_h2: bool,
    pub(super) h1: Option<Arc<crate::XhttpH1PacketApplicationRouter>>,
    pub(super) h1_policy: crate::H1ServerPolicy,
    pub(super) h2: crate::XhttpH2ConnectionService,
    pub(super) legacy: crate::xhttp_h2_legacy::XhttpH2LegacyExecutor,
}

#[cfg(feature = "transport-xhttp")]
impl ShadowsocksXhttpSlot {
    pub(super) fn new(options: crate::xhttp_server::Options) -> Self {
        Self {
            options: Mutex::new(Some(options)),
            live: OnceLock::new(),
        }
    }
}

/// Prepared immutable configuration and live account handle for one `shadowsocks` inbound.
#[derive(Clone)]
pub struct PreparedShadowsocksInbound {
    pub tag: Box<str>,
    pub plan: NativeShadowsocksInboundPlan,
    pub runtime: ShadowsocksInboundRuntime,
    pub identity: Arc<InboundIdentity>,
    pub trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    pub security: ShadowsocksInboundSecurity,
    pub carrier: ShadowsocksInboundCarrier,
    pub is_pure_tcp: bool,
    pub limits: PlainVlessServerPolicy,
    pub listener_policy: crate::SocksListenerPolicy,
    pub establishment_timeout: Duration,
    pub shutdown_timeout: Duration,
    pub quic_general: NativeQuicGeneralPlan,
    pub quic_limits: GeneralQuicLimits,
    #[cfg(feature = "transport-xhttp-h3")]
    pub h3_tls: Option<PreparedServerTls>,
    #[cfg(feature = "transport-xhttp-h3")]
    pub xhttp_plan: Option<weneed_config_adapter::XhttpPlan>,
    #[cfg(feature = "transport-xhttp-h3")]
    pub xhttp_has_tcp: bool,
    #[cfg(feature = "transport-xhttp-h3")]
    pub xhttp_needs_h3: bool,
}

impl Clone for ShadowsocksInboundSecurity {
    fn clone(&self) -> Self {
        match self {
            Self::None => Self::None,
            Self::Tls {
                tls,
                reject_unknown_sni,
            } => Self::Tls {
                tls: tls.clone(),
                reject_unknown_sni: *reject_unknown_sni,
            },
            Self::Reality(slot) => Self::Reality(Arc::clone(slot)),
        }
    }
}

impl PreparedShadowsocksInbound {
    /// Prepares immutable configuration, security material, and carrier state for one Shadowsocks inbound.
    ///
    /// # Errors
    /// Returns a static error description if the plan is invalid, a required transport feature is
    /// disabled, or TLS/REALITY preparation fails.
    #[allow(
        clippy::too_many_lines,
        reason = "prepares and validates all 8 transport carriers and 3 security modes in one cohesive setup function"
    )]
    pub fn prepare(
        handler: &InboundHandlerPlan,
        policy: CoreHostPolicy,
        quic_general: NativeQuicGeneralPlan,
        quic_limits: GeneralQuicLimits,
        ntp_clock: &Arc<NtpClock>,
    ) -> Result<Self, &'static str> {
        let plan = handler
            .shadowsocks()
            .ok_or("expected validated Shadowsocks inbound plan")?
            .clone();
        let base_hs_timeout = handler.handshake_timeout_secs().map_or_else(
            || policy.listener().session().establishment_timeout(),
            Duration::from_secs,
        );
        let limits = PlainVlessServerPolicy::new(
            policy.listener().max_active_sessions(),
            policy.listener().max_pending_handshakes(),
            policy.connect_poll_interval(),
        )
        .and_then(|p| p.with_handshake_timeout(base_hs_timeout))
        .map_err(|_| "invalid Shadowsocks inbound server limits")?;
        let establishment_timeout = policy
            .listener()
            .session()
            .establishment_timeout()
            .max(base_hs_timeout);
        let shutdown_timeout = policy.listener().shutdown_timeout();

        let stream = handler.stream();
        let network = stream.map_or(StreamNetwork::Tcp, weneed_config_adapter::StreamPlan::network);

        let tcp_header = stream.and_then(|s| s.tcp_header()).cloned().map(Arc::new);
        let is_pure_tcp = network == StreamNetwork::Tcp && tcp_header.is_none();
        #[cfg(feature = "transport-xhttp-h3")]
        let mut h3_tls: Option<PreparedServerTls> = None;
        #[cfg(feature = "transport-xhttp-h3")]
        let mut xhttp_plan_out: Option<weneed_config_adapter::XhttpPlan> = None;
        #[cfg(feature = "transport-xhttp-h3")]
        let mut xhttp_has_tcp = false;
        #[cfg(feature = "transport-xhttp-h3")]
        let mut xhttp_needs_h3 = false;

        let (carrier, alpn_override) = match network {
            StreamNetwork::Tcp => (ShadowsocksInboundCarrier::Tcp(tcp_header), None),
            StreamNetwork::Ws => {
                #[cfg(not(feature = "transport-ws"))]
                return Err("Shadowsocks WebSocket inbound requires transport-ws");
                #[cfg(feature = "transport-ws")]
                {
                    let ws_plan = stream
                        .and_then(|s| s.ws())
                        .ok_or("Shadowsocks WebSocket inbound missing ws settings")?;
                    (
                        ShadowsocksInboundCarrier::Ws(crate::ws_core::options(ws_plan, "")),
                        None,
                    )
                }
            }
            StreamNetwork::HttpUpgrade => {
                #[cfg(not(feature = "transport-httpupgrade"))]
                return Err("Shadowsocks HTTPUpgrade inbound requires transport-httpupgrade");
                #[cfg(feature = "transport-httpupgrade")]
                {
                    let hu_plan = stream
                        .and_then(|s| s.http_upgrade())
                        .ok_or("Shadowsocks HTTPUpgrade inbound missing httpupgrade settings")?;
                    (
                        ShadowsocksInboundCarrier::HttpUpgrade(Arc::new(hu_plan.clone())),
                        None,
                    )
                }
            }
            StreamNetwork::H2 | StreamNetwork::Http1 => {
                #[cfg(not(feature = "transport-legacy-http"))]
                return Err("Shadowsocks HTTP inbound requires transport-legacy-http");
                #[cfg(feature = "transport-legacy-http")]
                {
                    let http_plan = stream
                        .and_then(|s| s.legacy_http())
                        .ok_or("Shadowsocks HTTP inbound missing http settings")?;
                    (
                        ShadowsocksInboundCarrier::LegacyHttp(Arc::new(http_plan.clone())),
                        None,
                    )
                }
            }
            StreamNetwork::Grpc => {
                #[cfg(not(feature = "transport-grpc"))]
                return Err("Shadowsocks gRPC inbound requires transport-grpc");
                #[cfg(feature = "transport-grpc")]
                {
                    let grpc_plan = stream
                        .and_then(|s| s.grpc())
                        .ok_or("Shadowsocks gRPC inbound missing grpc settings")?;
                    let opts = crate::grpc_server::GrpcServerOptions::from_plan(
                        grpc_plan,
                        limits,
                        Duration::ZERO,
                    );
                    let cfg = ShadowsocksGrpcConfig {
                        tun_path: opts.tun_path,
                        tun_multi_path: opts.tun_multi_path,
                        max_streams_per_parent: opts.max_streams_per_parent,
                        keepalive: opts.keepalive,
                        ping_timeout: opts.ping_timeout,
                    };
                    (
                        ShadowsocksInboundCarrier::Grpc(Arc::new(cfg)),
                        Some(vec![b"h2".to_vec()]),
                    )
                }
            }
            StreamNetwork::Xhttp => {
                #[cfg(not(feature = "transport-xhttp"))]
                return Err("Shadowsocks XHTTP inbound requires transport-xhttp");
                #[cfg(feature = "transport-xhttp")]
                {
                    let s = stream.ok_or("Shadowsocks XHTTP missing stream plan")?;
                    let xp = s
                        .xhttp()
                        .ok_or("Shadowsocks XHTTP inbound missing xhttp settings")?;
                    let native_versions = match xp.native() {
                        Some(weneed_config_adapter::NativeXhttpPlan::Inbound {
                            versions, ..
                        }) => Some(versions),
                        _ => None,
                    };
                    let needs_h3 = match s.security() {
                        StreamSecurityPlan::Tls(tls) => native_versions.map_or_else(
                            || tls.alpn().iter().any(|a| a.as_ref() == "h3"),
                            |v| v.includes(weneed_config_adapter::XhttpHttpVersion::H3),
                        ),
                        _ => false,
                    };
                    #[cfg(not(feature = "transport-xhttp-h3"))]
                    if needs_h3 {
                        return Err("Shadowsocks XHTTP HTTP/3 inbound requires transport-xhttp-h3");
                    }
                    let tcp_versions = native_versions
                        .and_then(weneed_config_adapter::XhttpVersions::tcp_versions);
                    let has_tcp = if needs_h3 {
                        tcp_versions.is_some()
                    } else {
                        true
                    };
                    let fallback_h1 = match s.security() {
                        StreamSecurityPlan::None => matches!(
                            xp.mode(),
                            weneed_config_adapter::XhttpMode::Auto
                                | weneed_config_adapter::XhttpMode::PacketUp
                        ),
                        StreamSecurityPlan::Tls(tls) => {
                            tls.alpn().iter().any(|a| a.as_ref() == "http/1.1")
                        }
                        StreamSecurityPlan::Reality(_) => false,
                    };
                    let opts = crate::xhttp_server::Options::new(
                        xp,
                        limits,
                        fallback_h1,
                        establishment_timeout,
                        shutdown_timeout,
                    )?
                    .with_trusted_proxies(s.trusted_proxies().cloned());
                    #[cfg(feature = "transport-xhttp-h3")]
                    {
                        h3_tls = if needs_h3 {
                            if let StreamSecurityPlan::Tls(tls_plan) = s.security() {
                                let raw_tls = tls_plan
                                    .raw_server()
                                    .ok_or("Shadowsocks XHTTP H3 requires server TLS material")?;
                                let prepared = prepared_server_with_admission(raw_tls)
                                    .map_err(|_| "Shadowsocks XHTTP H3 TLS configuration failed")?;
                                Some(prepared)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        xhttp_plan_out = Some(xp.clone());
                        xhttp_has_tcp = has_tcp;
                        xhttp_needs_h3 = needs_h3;
                    }
                    #[cfg(not(feature = "transport-xhttp-h3"))]
                    let _ = has_tcp;
                    (
                        ShadowsocksInboundCarrier::Xhttp(Arc::new(ShadowsocksXhttpSlot::new(opts))),
                        None,
                    )
                }
            }
            StreamNetwork::Quic => {
                #[cfg(not(feature = "transport-quic"))]
                return Err("Shadowsocks QUIC inbound requires transport-quic");
                #[cfg(feature = "transport-quic")]
                {
                    let quic_plan = stream
                        .and_then(|s| s.quic())
                        .ok_or("Shadowsocks QUIC inbound missing quic settings")?;
                    #[cfg(feature = "transport-xhttp-h3")]
                    {
                        xhttp_has_tcp = false;
                    }
                    (
                        ShadowsocksInboundCarrier::Quic(quic_plan.clone()),
                        None,
                    )
                }
            }
            StreamNetwork::Mkcp => {
                #[cfg(not(feature = "transport-mkcp"))]
                return Err("Shadowsocks mKCP inbound requires transport-mkcp");
                #[cfg(feature = "transport-mkcp")]
                {
                    let mkcp_plan = stream
                        .and_then(|s| s.mkcp())
                        .ok_or("Shadowsocks mKCP inbound missing mkcp settings")?;
                    #[cfg(feature = "transport-xhttp-h3")]
                    {
                        xhttp_has_tcp = false;
                    }
                    (
                        ShadowsocksInboundCarrier::Mkcp(crate::mkcp::Options::from_plan(mkcp_plan)),
                        None,
                    )
                }
            }
        };

        let reality_alpn = RealityServerAlpnProfile::None;

        let security = match stream {
            None => ShadowsocksInboundSecurity::None,
            Some(s) => match s.security() {
                StreamSecurityPlan::None => ShadowsocksInboundSecurity::None,
                StreamSecurityPlan::Tls(tls_plan) => {
                    let raw_tls = tls_plan
                        .raw_server()
                        .ok_or("Shadowsocks TLS inbound requires server TLS material")?;
                    let mut tls = prepared_server_with_admission(raw_tls)
                        .map_err(|_| "invalid Shadowsocks inbound TLS configuration")?;
                    if let Some(alpns) = alpn_override {
                        if tls
                            .config
                            .alpn_protocols
                            .iter()
                            .any(|v| v.as_slice() != b"h2")
                        {
                            return Err("Shadowsocks gRPC TLS ALPN must select h2");
                        }
                        let old_cfg = Arc::clone(&tls.config);
                        let mut cloned = (*old_cfg).clone();
                        cloned.alpn_protocols = alpns;
                        let rebound = Arc::new(cloned);
                        rebind_acme_server_config(&old_cfg, &rebound);
                        tls.config = rebound;
                    } else if network == StreamNetwork::Xhttp {
                        let old_cfg = Arc::clone(&tls.config);
                        let mut cloned = (*old_cfg).clone();
                        let native_versions = match s
                            .xhttp()
                            .and_then(weneed_config_adapter::XhttpPlan::native)
                        {
                            Some(weneed_config_adapter::NativeXhttpPlan::Inbound {
                                versions,
                                ..
                            }) => Some(versions),
                            _ => None,
                        };
                        if let Some(versions) = native_versions
                            && let Some(tcp_v) = versions.tcp_versions()
                        {
                            let mut alpns = Vec::new();
                            if tcp_v.includes(weneed_config_adapter::XhttpHttpVersion::H2) {
                                alpns.push(b"h2".to_vec());
                            }
                            if tcp_v.includes(weneed_config_adapter::XhttpHttpVersion::H1) {
                                alpns.push(b"http/1.1".to_vec());
                            }
                            cloned.alpn_protocols = alpns;
                        } else if cloned.alpn_protocols.iter().any(|a| a == b"h3") {
                            cloned.alpn_protocols.retain(|a| a != b"h3");
                        }
                        let rebound = Arc::new(cloned);
                        rebind_acme_server_config(&old_cfg, &rebound);
                        tls.config = rebound;
                    }
                    ShadowsocksInboundSecurity::Tls {
                        tls,
                        reject_unknown_sni: raw_tls.reject_unknown_sni(),
                    }
                }
                StreamSecurityPlan::Reality(RealityPlan::Server(reality_plan)) => {
                    let slot = ShadowsocksRealitySlot::prepare(reality_plan, reality_alpn)?;
                    ShadowsocksInboundSecurity::Reality(Arc::new(slot))
                }
                StreamSecurityPlan::Reality(RealityPlan::Client(_)) => {
                    return Err("Shadowsocks inbound cannot use REALITY client security");
                }
            },
        };

        let tag = Box::<str>::from(handler.tag());
        let identity = Arc::new(InboundIdentity::new(
            tag.to_string(),
            InboundProtocol::Shadowsocks,
        ));
        let runtime = ShadowsocksInboundRuntime::from_plan(&plan, Some(Arc::clone(ntp_clock)));
        let trusted_proxies = stream.and_then(|s| s.trusted_proxies().cloned());

        Ok(Self {
            tag,
            plan,
            runtime,
            identity,
            trusted_proxies,
            security,
            carrier,
            is_pure_tcp,
            limits,
            listener_policy: policy.listener(),
            establishment_timeout,
            shutdown_timeout,
            quic_general,
            quic_limits,
            #[cfg(feature = "transport-xhttp-h3")]
            h3_tls,
            #[cfg(feature = "transport-xhttp-h3")]
            xhttp_plan: xhttp_plan_out,
            #[cfg(feature = "transport-xhttp-h3")]
            xhttp_has_tcp,
            #[cfg(feature = "transport-xhttp-h3")]
            xhttp_needs_h3,
        })
    }

    #[must_use]
    pub fn is_bare_network_carrier(&self) -> bool {
        self.plan.unix_listen().is_none()
            && self.is_pure_tcp
            && matches!(self.security, ShadowsocksInboundSecurity::None)
    }

    /// Starts the REALITY server slot if this inbound uses REALITY security.
    ///
    /// # Errors
    /// Returns an `io::Error` if starting the REALITY runtime or CPU worker pool fails.
    pub fn start_reality_if_needed(
        &self,
        resolution_backend: ServerResolutionBackend,
        platform: crate::PlatformNetwork,
        parent: &CancellationToken,
        stop: &CancellationToken,
    ) -> io::Result<Option<RealityCpuOwner>> {
        let ShadowsocksInboundSecurity::Reality(slot) = &self.security else {
            return Ok(None);
        };
        slot.start(
            self.limits.max_active_connections(),
            self.limits.max_pending_handshakes(),
            resolution_backend,
            platform,
            self.establishment_timeout,
            self.limits.cancellation_poll(),
            parent,
            stop,
        )
    }

    /// Starts the XHTTP H1/H2 application runtime and dispatch loop if this inbound uses XHTTP.
    ///
    /// # Errors
    /// Returns an `io::Error` if the XHTTP options were already consumed or spawning the H2
    /// listener service fails.
    #[cfg(feature = "transport-xhttp")]
    pub fn start_xhttp_if_needed(
        self: &Arc<Self>,
        services: &Arc<SniRouterServices>,
        streams: &StreamBudget,
        parent: &CancellationToken,
        stop: &CancellationToken,
    ) -> io::Result<Option<JoinHandle<()>>> {
        let ShadowsocksInboundCarrier::Xhttp(slot) = &self.carrier else {
            return Ok(None);
        };
        if slot.live.get().is_some() {
            return Ok(None);
        }
        let opts = slot
            .options
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| io::Error::other("Shadowsocks XHTTP options already consumed"))?;
        let (dispatch, rx) = crate::xhttp_server::application_queue(opts.limits, stop.clone());
        let crate::xhttp_server::ApplicationDispatchers {
            legacy: legacy_dispatch,
            duplex,
        } = dispatch;
        let capacity = opts.limits.max_active_connections();
        let registry_capacity = std::num::NonZeroUsize::new(capacity.saturating_mul(2))
            .unwrap_or(std::num::NonZeroUsize::MIN);
        let (registry_policy, _) =
            crate::xhttp_session_registry::xhttp_registry_and_transition_policy(
                &opts.plan,
                registry_capacity,
            );
        let h2 = crate::XhttpH2ConnectionService::spawn_listener(
            &opts.plan,
            stop.clone(),
            opts.h2,
            registry_policy,
        )
        .map_err(io::Error::other)?
        .with_trusted_proxies(
            self.trusted_proxies.clone(),
            Some((Arc::clone(&services.log_runtime), self.tag.clone())),
        );
        let legacy = crate::xhttp_h2_legacy::XhttpH2LegacyExecutor::spawn(
            &opts.plan,
            h2.application_registry(),
            legacy_dispatch.clone(),
            stop.clone(),
            opts.limits.cancellation_poll(),
        );
        let h1 = opts.has_h1.then(|| {
            Arc::new(crate::XhttpH1PacketApplicationRouter::for_listener(
                &opts.plan,
                h2.envelope().clone(),
                legacy_dispatch,
                duplex,
                legacy.clone(),
            ))
        });
        let allows_h2 = match opts.plan.native() {
            Some(weneed_config_adapter::NativeXhttpPlan::Inbound { .. }) => opts.allows_h2,
            _ => !matches!(opts.plan.mode(), weneed_config_adapter::XhttpMode::PacketUp)
                || matches!(
                    self.security,
                    ShadowsocksInboundSecurity::Tls { .. }
                        | ShadowsocksInboundSecurity::Reality(_)
                ),
        };
        let rt = Arc::new(ShadowsocksXhttpRuntime {
            has_h1: h1.is_some(),
            allows_h2,
            h1,
            h1_policy: opts.h1,
            h2,
            legacy,
        });
        let _ = slot.live.set(Arc::clone(&rt));

        let handle = spawn_shadowsocks_xhttp_app_loop(
            Arc::clone(self),
            Arc::clone(services),
            streams.clone(),
            parent.clone(),
            stop.clone(),
            rx,
        );
        Ok(Some(handle))
    }

    /// Starts HTTP/3 XHTTP UDP listeners when this inbound has `h3` enabled.
    ///
    /// # Errors
    /// Returns an `io::Error` if the XHTTP runtime or H3 TLS/plan configuration is missing or
    /// starting Quinn H3 listeners fails.
    #[cfg(feature = "transport-xhttp-h3")]
    pub fn start_xhttp_h3_if_needed(
        &self,
        udp_sockets: Vec<(std::net::UdpSocket, Option<Arc<InboundAccessControl>>)>,
        resource_budgets: &Arc<crate::connection_budget::CoreResourceBudgets>,
        listener_budget: &Arc<crate::connection_budget::ConnectionBudget>,
        stop: &CancellationToken,
    ) -> io::Result<Option<JoinHandle<()>>> {
        self.start_xhttp_h3_inner(
            udp_sockets,
            Some((resource_budgets, listener_budget)),
            stop,
        )
    }

    /// Starts an internal loopback XHTTP H3 listener for `inbound.detour` UDP injection without
    /// evaluating target `accessControl` against `127.0.0.1` or double-charging outer budgets.
    ///
    /// # Errors
    /// Returns an `io::Error` if the XHTTP runtime or H3 TLS/plan configuration is missing or
    /// starting the Quinn H3 listener fails.
    #[cfg(feature = "transport-xhttp-h3")]
    pub fn start_detour_xhttp_h3(
        &self,
        std_sock: std::net::UdpSocket,
        stop: &CancellationToken,
    ) -> io::Result<Option<JoinHandle<()>>> {
        self.start_xhttp_h3_inner(vec![(std_sock, None)], None, stop)
    }

    #[cfg(feature = "transport-xhttp-h3")]
    fn start_xhttp_h3_inner(
        &self,
        udp_sockets: Vec<(std::net::UdpSocket, Option<Arc<InboundAccessControl>>)>,
        budgets: Option<(
            &Arc<crate::connection_budget::CoreResourceBudgets>,
            &Arc<crate::connection_budget::ConnectionBudget>,
        )>,
        stop: &CancellationToken,
    ) -> io::Result<Option<JoinHandle<()>>> {
        let ShadowsocksInboundCarrier::Xhttp(slot) = &self.carrier else {
            return Ok(None);
        };
        if udp_sockets.is_empty() || !self.xhttp_needs_h3 {
            return Ok(None);
        }
        let Some(rt) = slot.live.get() else {
            return Err(io::Error::other("Shadowsocks XHTTP runtime missing before H3 start"));
        };
        let Some(tls) = &self.h3_tls else {
            return Err(io::Error::other("Shadowsocks XHTTP H3 requires TLS configuration"));
        };
        let Some(xp) = &self.xhttp_plan else {
            return Err(io::Error::other("Shadowsocks XHTTP H3 missing XhttpPlan"));
        };
        let mixed = self.xhttp_has_tcp;
        let mut listeners = Vec::with_capacity(udp_sockets.len());
        for (std_sock, acl) in udp_sockets {
            let mut h3_opts = crate::xhttp_h3_server::inbound::Options::new(
                xp,
                self.limits,
                self.listener_policy,
            )
            .with_quic(self.quic_general)
            .with_quic_limits(self.quic_limits)
            .with_trusted_proxies(self.trusted_proxies.clone());
            let per_ip = if let Some((resource_budgets, listener_budget)) = budgets {
                h3_opts = h3_opts.with_resource_budgets(
                    Arc::clone(resource_budgets),
                    Arc::clone(listener_budget),
                );
                Some(Arc::clone(&resource_budgets.per_ip))
            } else {
                h3_opts = h3_opts.without_outer_budgets();
                None
            };
            let h3_tls = tls
                .for_h3(mixed)
                .map_err(|_| io::Error::other("Shadowsocks XHTTP H3 TLS config failed"))?;
            let mut quinn_cfg = h3_opts
                .quinn_config((*h3_tls.current_config()).clone())
                .map_err(|_| io::Error::other("Shadowsocks XHTTP H3 quinn config failed"))?;
            quinn_cfg.validate_migrated_peer_address(true);
            let acl_for_dyn = acl.clone();
            let per_ip_for_dyn = per_ip.clone();
            if acl.is_some() || per_ip.is_some() {
                quinn_cfg.peer_address_policy(move |peer| {
                    acl.as_ref().is_none_or(|control| control.allows(peer.ip()))
                        && per_ip
                            .as_ref()
                            .is_none_or(|budget| budget.has_room(peer.ip()))
                });
            }
            listeners.push(
                crate::xhttp_h3_server::inbound::Listener::new(std_sock, quinn_cfg, h3_opts)
                    .with_dynamic_tls(
                        crate::xhttp_h3_server::inbound::H3TlsSource::Prepared(h3_tls),
                        acl_for_dyn,
                        per_ip_for_dyn,
                    ),
            );
        }
        let raw_obs = RawServerAsyncObserver::new(
            self.limits.max_active_connections(),
            self.limits.max_pending_handshakes(),
        );
        let active = crate::xhttp_h3_server::inbound::start_listeners(
            listeners,
            rt.h2.envelope().clone(),
            rt.legacy.clone(),
            stop.clone(),
            &raw_obs,
        )?;
        let h3_stop = stop.clone();
        Ok(Some(tokio::spawn(async move {
            let _ = crate::xhttp_h3_server::inbound::serve_listeners(active, &h3_stop).await;
        })))
    }
}

#[cfg(feature = "transport-xhttp")]
fn spawn_shadowsocks_xhttp_app_loop(
    prepared: Arc<PreparedShadowsocksInbound>,
    svcs: Arc<SniRouterServices>,
    st: StreamBudget,
    p_cancel: CancellationToken,
    s_cancel: CancellationToken,
    mut rx: mpsc::Receiver<crate::xhttp_server::QueuedApplication>,
) -> JoinHandle<()> {
    let hs = svcs
        .tcp_dispatcher
        .inbound_handshake_timeout(Some(&prepared.tag))
        .unwrap_or(prepared.establishment_timeout);
    tokio::spawn(async move {
        let mut app_tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = p_cancel.cancelled() => break,
                () = s_cancel.cancelled() => break,
                joined = app_tasks.join_next(), if !app_tasks.is_empty() => {
                    let _ = joined;
                }
                app = rx.recv() => {
                    let Some(crate::xhttp_server::QueuedApplication {
                        mut io,
                        admitted_at,
                        _permit: app_permit,
                        handshake,
                    }) = app else {
                        break;
                    };
                    let prep = Arc::clone(&prepared);
                    let svcs_c = Arc::clone(&svcs);
                    let st_c = st.clone();
                    let sess_cancel = s_cancel.clone();
                    app_tasks.spawn(async move {
                        let _keep_permit = app_permit;
                        drop(handshake);
                        let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
                        let Some(deadline) = admitted_at.checked_add(hs) else {
                            return;
                        };
                        let mut first_byte = [0u8; 1];
                        let first_read = match select_establishment(
                            tokio::io::AsyncReadExt::read(&mut io, &mut first_byte),
                            Some(deadline),
                            &sess_cancel,
                        )
                        .await
                        {
                            Ok(n) if n > 0 => n,
                            _ => return,
                        };
                        let peer = io.application_peer().address();
                        let endpoint = if let Some(addr) = peer {
                            crate::proxy_protocol::InboundEndpointContext::direct_tcp(
                                local_addr, addr,
                            )
                        } else {
                            let mut ep =
                                crate::proxy_protocol::InboundEndpointContext::unix_local(
                                    local_addr, false,
                                );
                            if prep.trusted_proxies.is_some() {
                                ep.provenance =
                                    crate::proxy_protocol::ClientProvenance::UnverifiedProxy;
                            }
                            ep
                        };
                        let prefix_slice = first_byte.get(..first_read).unwrap_or(&first_byte);
                        let prefixed = crate::prefixed_io::PrefixedIo {
                            io,
                            prefix: Bytes::copy_from_slice(prefix_slice),
                        };
                        let obs = RegisteredShadowsocksObserver(
                            crate::outbound_mux_pool::MuxRegistryGuard::register(&svcs_c.registry),
                        );
                        let mut rep = AsyncRawSocksSessionReport::new_report();
                        let _ = Box::pin(serve_shadowsocks_wire_io(
                            prefixed,
                            false,
                            None,
                            endpoint,
                            local_addr,
                            deadline,
                            &prep,
                            &svcs_c,
                            svcs_c.tcp_dispatcher.as_ref(),
                            admitted_at,
                            &sess_cancel,
                            &obs,
                            &st_c,
                            &mut rep,
                            None,
                        ))
                        .await;
                    });
                }
            }
        }
        app_tasks.abort_all();
        while app_tasks.join_next().await.is_some() {}
    })
}

#[cfg(test)]
mod shadowsocks_prepare_edge_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn a17_prepared_shadowsocks_honors_security_handshake_timeout_secs() {
        use base64ct::{Base64, Encoding};
        let pem_wrap = |label: &str, der: &[u8]| -> String {
            let b64 = Base64::encode_string(der);
            let mut out = format!("-----BEGIN {label}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).unwrap());
                out.push('\n');
            }
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("-----END {label}-----\n"));
            out
        };
        let mut params = rcgen::CertificateParams::new(vec!["ss.test".to_owned()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_pem = pem_wrap("CERTIFICATE", cert.der().as_ref());
        let key_pem = pem_wrap("PRIVATE KEY", &kp.serialize_der());
        let doc = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "ss-a17",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 18388},
                "security": {
                    "type": "tls",
                    "handshakeTimeoutSecs": 23,
                    "settings": {
                        "certificates": [{
                            "cert": cert_pem,
                            "key": key_pem
                        }]
                    }
                },
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "password": "AAAAAAAAAAAAAAAAAAAAAA=="
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let parsed = weneed_config_adapter::parse_native_config_json(&doc.to_string()).unwrap();
        let handler = &parsed.inbounds()[0];
        let poll = Duration::from_millis(20);
        let hs = crate::SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
        let sess = crate::SocksSessionPolicy::new(hs, Duration::from_secs(2), poll).unwrap();
        let lp = crate::SocksListenerPolicy::new(8, 16, poll, Duration::from_secs(2), sess).unwrap();
        let policy = CoreHostPolicy::new(4, lp, poll, poll, Duration::from_secs(2)).unwrap();
        let clock = Arc::new(NtpClock::new(false));
        let prepared = PreparedShadowsocksInbound::prepare(
            handler,
            policy,
            NativeQuicGeneralPlan::default(),
            GeneralQuicLimits::default(),
            &clock,
        )
        .expect("prepare shadowsocks inbound");
        assert_eq!(
            prepared.limits.handshake_timeout(),
            Some(Duration::from_secs(23)),
            "security.handshakeTimeoutSecs must override listener default on Shadowsocks limits"
        );
        assert!(prepared.establishment_timeout >= Duration::from_secs(23));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn b22_bare_tcp_rst_io_preserves_coalesced_prefix_and_downcast_and_rst() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (cli_res, acc_res) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let mut client = cli_res.unwrap();
        let (server_tcp, _) = acc_res.unwrap();

        // Positive: coalesced prebuf bytes are drained first, then underlying TCP bytes follow,
        // and `Any::downcast_ref::<BareTcpRstIo>()` succeeds for RST arming!
        let mut bare = BareTcpRstIo::with_prefix(server_tcp, b"COALESCED-".to_vec());
        let any_ref: &dyn std::any::Any = &bare;
        assert!(
            any_ref.downcast_ref::<BareTcpRstIo>().is_some(),
            "BareTcpRstIo with prefix must still downcast for SO_LINGER(0) RST arming"
        );
        let rst_handle = bare.rst_handle();

        client.write_all(b"TAIL").await.unwrap();
        let mut got = [0u8; 14];
        bare.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"COALESCED-TAIL");

        // Negative/RST verification: arming RST and dropping BareTcpRstIo triggers TCP RST / abort.
        rst_handle.store(true, std::sync::atomic::Ordering::Release);
        drop(bare);
        let mut probe = [0u8; 8];
        let read_res = tokio::time::timeout(Duration::from_secs(1), client.read(&mut probe))
            .await
            .expect("client must observe RST/close promptly");
        // On Windows/Unix, SO_LINGER(0) produces ConnectionReset/ConnectionAborted (or 0 on rare stacks).
        match read_res {
            Err(err) => assert!(
                matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                ),
                "unexpected error kind after armed RST: {err:?}"
            ),
            Ok(0) => {}
            Ok(n) => panic!("unexpected data ({n} bytes) after armed RST"),
        }
    }
}

