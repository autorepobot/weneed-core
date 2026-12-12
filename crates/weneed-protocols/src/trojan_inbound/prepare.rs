// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
#[cfg(feature = "transport-xhttp")]
use std::net::Ipv4Addr;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
#[cfg(feature = "transport-xhttp")]
use std::time::Instant;
#[cfg(feature = "transport-xhttp")]
use bytes::Bytes;
#[cfg(feature = "transport-xhttp")]
use tokio::sync::mpsc;
#[cfg(feature = "transport-xhttp")]
use tokio::task::{JoinHandle, JoinSet};
#[cfg(feature = "transport-xhttp-h3")]
use weneed_config_adapter::InboundAccessControl;
use weneed_config_adapter::{GeneralQuicLimits, InboundHandlerPlan, NativeQuicGeneralPlan, NativeTrojanInboundPlan, RealityPlan, RealityServerPlan, RealityTargetPlan, StreamNetwork, StreamSecurityPlan, VlessFlow};
#[cfg(feature = "transport-xhttp")]
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{RealityServerAlpnProfile, RealityServerRuntime};
#[cfg(feature = "tun-tcp")]
use weneed_routing_core::{Host, Network};
use weneed_routing_core::{DomainName, InboundIdentity, InboundProtocol, ResolveQuery, Resolver};
use crate::config_driven_dns::state_store::sha256_bytes;
#[cfg(feature = "transport-xhttp")]
use crate::connection_budget::StreamBudget;
#[cfg(feature = "transport-xhttp")]
use crate::native_socks_transport::NativeFrontendReport;
use crate::ntp_sync::NtpClock;
use crate::plain_vless_server::PlainVlessServerPolicy;
#[cfg(feature = "transport-xhttp")]
use crate::prefixed_io::PrefixedIo;
use crate::raw_server_async_observe::RawServerAsyncObserver;
#[cfg(feature = "transport-xhttp")]
use crate::raw_server_async_session::select_establishment;
use crate::raw_tls_config::{PreparedServerTls, prepared_server_with_admission, rebind_acme_server_config};
use crate::reality_server::{PreparedRealityServerInputs, RealityServer};
use crate::reality_server_async_cpu::{RealityCpuHandle, RealityCpuOwner};
use crate::reality_server_async_observe::RealityServerAsyncObserver;
use crate::server_network::ServerNetwork;
#[cfg(feature = "transport-xhttp")]
use crate::sni_router::SniRouterServices;
#[cfg(feature = "tun-tcp")]
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_handshake::SocksConnectHost;
#[cfg(feature = "transport-xhttp")]
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
#[cfg(feature = "tun-tcp")]
use crate::socks_session::SocksSessionError;
use crate::trojan_accounts::TrojanInboundRuntime;
use crate::trojan_protocol::{Address as TrojanAddress, Destination as TrojanDest, PASSWORD_HASH_HEX_LEN};
use crate::CoreHostPolicy;
#[cfg(feature = "tun-tcp")]
use crate::TcpDispatchError;
#[cfg(feature = "transport-xhttp")]
use super::carriers::RegisteredTrojanObserver;
#[cfg(feature = "transport-xhttp")]
use super::wire_session::serve_trojan_established_io;

pub(super) const TROJAN_PREFIX_LEN: usize = PASSWORD_HASH_HEX_LEN + 2;

pub(super) fn is_forbidden_sing_uot_domain(dest: &TrojanDest) -> bool {
    matches!(
        &dest.address,
        TrojanAddress::Domain(raw)
            if raw.eq_ignore_ascii_case(b"sp.udp-over-tcp.arpa")
                || raw.eq_ignore_ascii_case(b"sp.v2.udp-over-tcp.arpa")
    )
}

pub(super) fn is_sing_mux_trojan_dest(dest: &TrojanDest) -> bool {
    dest.port == 444
        && matches!(
            &dest.address,
            TrojanAddress::Domain(raw) if raw.eq_ignore_ascii_case(b"sp.mux.sing-box.arpa")
        )
}

pub(super) fn is_mux_cool_trojan_dest(dest: &TrojanDest) -> bool {
    matches!(
        &dest.address,
        TrojanAddress::Domain(raw) if raw.eq_ignore_ascii_case(b"v1.mux.cool")
    )
}

pub(super) fn is_forbidden_mux_substream_dest(dest: &TrojanDest) -> bool {
    let TrojanAddress::Domain(raw) = &dest.address else {
        return false;
    };
    let mut trimmed = raw.as_ref();
    while let Some(prefix) = trimmed.strip_suffix(b".") {
        trimmed = prefix;
    }
    trimmed.eq_ignore_ascii_case(b"sp.udp-over-tcp.arpa")
        || trimmed.eq_ignore_ascii_case(b"sp.v2.udp-over-tcp.arpa")
        || trimmed.eq_ignore_ascii_case(b"sp.mux.sing-box.arpa")
        || trimmed.eq_ignore_ascii_case(b"v1.mux.cool")
        || trimmed.eq_ignore_ascii_case(b"sp.packet-addr.v2fly.arpa")
}

pub(super) fn trojan_mux_user_id(account_id: &str) -> [u8; 16] {
    let digest = sha256_bytes(account_id.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

pub(super) fn trojan_addr_to_socks_host(addr: &TrojanAddress) -> SocksConnectHost {
    match addr {
        TrojanAddress::Ipv4(ip) => SocksConnectHost::Ip(IpAddr::V4(*ip)),
        TrojanAddress::Ipv6(ip) => SocksConnectHost::Ip(IpAddr::V6(*ip)),
        TrojanAddress::Domain(bytes) => SocksConnectHost::Domain(bytes.clone()),
    }
}

#[cfg(feature = "tun-tcp")]
pub(super) fn trojan_dest_to_route_udp(
    dest: &TrojanDest,
) -> Result<weneed_routing_core::Destination, AsyncSocksSessionError> {
    let host = match &dest.address {
        TrojanAddress::Ipv4(v4) => Host::Ip(IpAddr::V4(*v4)),
        TrojanAddress::Ipv6(v6) => Host::Ip(IpAddr::V6(*v6)),
        TrojanAddress::Domain(raw) => {
            let text = std::str::from_utf8(raw)
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination))?;
            let dom = DomainName::new(text.to_owned())
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination))?;
            Host::Domain(dom)
        }
    };
    Ok(weneed_routing_core::Destination::new(
        Network::Udp,
        host,
        dest.port,
    ))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum TrojanInboundHost {
    Literal(SocketAddr),
    Domain { name: DomainName, port: u16 },
    Placeholder,
}

pub(super) struct LiveTrojanReality {
    pub(super) runtime: Arc<RealityServerRuntime>,
    pub(super) network: Arc<ServerNetwork>,
    pub(super) target_endpoint: crate::reality_server_async_handshake::RealityAsyncTargetEndpoint,
    pub(super) cpu: RealityCpuHandle,
    pub(super) raw_observer: RawServerAsyncObserver,
    pub(super) reality_observer: RealityServerAsyncObserver,
}

pub struct TrojanRealitySlot {
    pub(super) inputs: Mutex<Option<PreparedRealityServerInputs>>,
    pub(super) target: TrojanInboundHost,
    pub(super) target_endpoint: crate::reality_server_async_handshake::RealityAsyncTargetEndpoint,
    pub(super) live: OnceLock<LiveTrojanReality>,
}

impl TrojanRealitySlot {
    pub(super) fn prepare(
        plan: &RealityServerPlan,
        alpn: RealityServerAlpnProfile,
        vision_flow: bool,
    ) -> Result<Self, &'static str> {
        let target = match plan.target() {
            RealityTargetPlan::Unix { .. } => {
                #[cfg(not(unix))]
                {
                    return Err("Unix REALITY target is unsupported on this platform");
                }
                #[cfg(unix)]
                {
                    TrojanInboundHost::Placeholder
                }
            }
            RealityTargetPlan::Tcp { .. }
                if plan.detour_index().is_some() || plan.domain_resolver().is_some() =>
            {
                TrojanInboundHost::Placeholder
            }
            RealityTargetPlan::Tcp { host, port } => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    TrojanInboundHost::Literal(SocketAddr::new(ip.to_canonical(), *port))
                } else {
                    let name =
                        DomainName::new(host).map_err(|_| "Trojan REALITY target domain is invalid")?;
                    TrojanInboundHost::Domain { name, port: *port }
                }
            }
        };
        let target_endpoint =
            crate::reality_server_async_handshake::RealityAsyncTargetEndpoint::from_plan(plan)
                .unwrap_or_default();
        let inputs = RealityServer::prepare_inputs(plan, alpn)
            .map_err(|_| "Trojan REALITY security preparation failed")?
            .with_vision_flow(vision_flow);
        Ok(Self {
            inputs: Mutex::new(Some(inputs)),
            target,
            target_endpoint,
            live: OnceLock::new(),
        })
    }

    /// Starts the REALITY runtime and CPU worker pool for this slot if not already started.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the prepared inputs were already consumed, DNS target resolution fails,
    /// or REALITY runtime/CPU worker startup fails.
    pub fn start(
        &self,
        params: &crate::inbound_reality::InboundRealityStartParams<'_>,
    ) -> io::Result<Option<RealityCpuOwner>> {
        let crate::inbound_reality::InboundRealityStartParams {
            max_active_connections,
            max_pending_handshakes,
            resolution_backend,
            platform,
            operation_timeout,
            poll,
            parent,
            stop,
        } = *params;
        if self.live.get().is_some() {
            return Ok(None);
        }
        let inputs = self
            .inputs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| io::Error::other("Trojan REALITY inputs already consumed"))?;
        let network = Arc::new(ServerNetwork::new(
            resolution_backend.clone(),
            platform.clone(),
            operation_timeout,
            poll,
        ));
        let context = network
            .begin(parent)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let runtime = match &self.target {
            TrojanInboundHost::Placeholder => inputs
                .with_target_connector(network.reality_connector())
                .into_async_runtime_with_placeholder(),
            TrojanInboundHost::Literal(addr) => inputs
                .with_target_connector(network.reality_connector())
                .with_resolved_target(*addr)
                .map_err(|err| io::Error::other(err.to_string()))?
                .into_runtime(),
            TrojanInboundHost::Domain { name, port } => {
                let answers = network
                    .scoped_resolver(&context)
                    .lookup(name, ResolveQuery::BOTH)
                    .map_err(|err| io::Error::other(err.to_string()))?;
                let ip = answers
                    .first()
                    .ok_or_else(|| io::Error::other("empty DNS answer for Trojan REALITY target"))?;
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
        let _ = self.live.set(LiveTrojanReality {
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

#[derive(Clone)]
pub enum TrojanInboundSecurity {
    None,
    Tls {
        tls: PreparedServerTls,
        reject_unknown_sni: bool,
    },
    Reality(Arc<TrojanRealitySlot>),
}

#[derive(Clone)]
pub enum TrojanInboundCarrier {
    Tcp(Option<Arc<weneed_config_adapter::TcpHttpHeaderPlan>>),
    #[cfg(feature = "transport-ws")]
    Ws(crate::ws_transport::WsOptions),
    #[cfg(feature = "transport-httpupgrade")]
    HttpUpgrade(Arc<weneed_config_adapter::HttpUpgradePlan>),
    #[cfg(feature = "transport-legacy-http")]
    LegacyHttp(Arc<weneed_config_adapter::LegacyHttpPlan>),
    #[cfg(feature = "transport-grpc")]
    Grpc(Arc<TrojanGrpcConfig>),
    #[cfg(feature = "transport-xhttp")]
    Xhttp(Arc<TrojanXhttpSlot>),
    #[cfg(feature = "transport-quic")]
    Quic(weneed_config_adapter::QuicPlan),
    #[cfg(feature = "transport-mkcp")]
    Mkcp(crate::mkcp::Options),
}

#[cfg(feature = "transport-grpc")]
#[derive(Clone)]
pub struct TrojanGrpcConfig {
    pub(super) tun_path: Option<Box<str>>,
    pub(super) tun_multi_path: Option<Box<str>>,
    pub(super) max_streams_per_parent: u32,
    pub(super) keepalive: Option<Duration>,
    pub(super) ping_timeout: Duration,
}

#[cfg(feature = "transport-grpc")]
impl TrojanGrpcConfig {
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
pub struct TrojanXhttpSlot {
    pub(super) options: Mutex<Option<crate::xhttp_server::Options>>,
    pub(super) live: OnceLock<Arc<TrojanXhttpRuntime>>,
}

#[cfg(feature = "transport-xhttp")]
pub(super) struct TrojanXhttpRuntime {
    pub(super) has_h1: bool,
    pub(super) allows_h2: bool,
    pub(super) h1: Option<Arc<crate::XhttpH1PacketApplicationRouter>>,
    pub(super) h1_policy: crate::H1ServerPolicy,
    pub(super) h2: crate::XhttpH2ConnectionService,
    pub(super) legacy: crate::xhttp_h2_legacy::XhttpH2LegacyExecutor,
}

#[cfg(feature = "transport-xhttp")]
impl TrojanXhttpSlot {
    pub(super) fn new(options: crate::xhttp_server::Options) -> Self {
        Self {
            options: Mutex::new(Some(options)),
            live: OnceLock::new(),
        }
    }
}

/// Prepared immutable configuration and live account handle for one `trojan` inbound.
#[derive(Clone)]
pub struct PreparedTrojanInbound {
    pub tag: Box<str>,
    pub plan: NativeTrojanInboundPlan,
    pub runtime: TrojanInboundRuntime,
    pub identity: Arc<InboundIdentity>,
    pub trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    pub security: TrojanInboundSecurity,
    pub carrier: TrojanInboundCarrier,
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

impl PreparedTrojanInbound {
    /// Prepares an immutable Trojan inbound configuration and live account runtime from a validated handler plan.
    ///
    /// # Errors
    ///
    /// Returns a static error description if the handler plan is missing Trojan/transport/security settings,
    /// requires a disabled transport feature, or fails TLS/REALITY configuration preparation.
    #[allow(
        clippy::too_many_lines,
        reason = "inbound preparation validates all 8 Trojan carriers and security/ALPN combinations cohesively"
    )]
    pub fn prepare(
        handler: &InboundHandlerPlan,
        policy: CoreHostPolicy,
        quic_general: NativeQuicGeneralPlan,
        quic_limits: GeneralQuicLimits,
        ntp_clock: &Arc<NtpClock>,
    ) -> Result<Self, &'static str> {
        let plan = handler
            .trojan()
            .ok_or("expected validated Trojan inbound plan")?
            .clone();
        let limits = PlainVlessServerPolicy::new(
            policy.listener().max_active_sessions(),
            policy.listener().max_pending_handshakes(),
            policy.connect_poll_interval(),
        )
        .and_then(|p| p.with_handshake_timeout(policy.listener().session().establishment_timeout()))
        .map_err(|_| "invalid Trojan server limits policy")?;

        let stream = handler.stream();
        let network = stream.map_or(StreamNetwork::Tcp, weneed_config_adapter::StreamPlan::network);

        #[cfg(feature = "transport-xhttp-h3")]
        let mut h3_tls: Option<PreparedServerTls> = None;
        #[cfg(feature = "transport-xhttp-h3")]
        let mut xhttp_plan_out: Option<weneed_config_adapter::XhttpPlan> = None;
        #[cfg(feature = "transport-xhttp-h3")]
        let mut xhttp_has_tcp = true;
        #[cfg(feature = "transport-xhttp-h3")]
        let mut xhttp_needs_h3 = false;

        let (is_pure_tcp, carrier, alpn_override) = match network {
            StreamNetwork::Tcp => {
                let tcp_header = stream.and_then(|s| s.tcp_header()).cloned().map(Arc::new);
                (
                    tcp_header.is_none(),
                    TrojanInboundCarrier::Tcp(tcp_header),
                    None,
                )
            }
            StreamNetwork::Ws => {
                #[cfg(not(feature = "transport-ws"))]
                return Err("Trojan WebSocket inbound requires transport-ws");
                #[cfg(feature = "transport-ws")]
                {
                    let ws_plan = stream
                        .and_then(|s| s.ws())
                        .ok_or("Trojan WebSocket inbound missing ws plan")?;
                    (
                        false,
                        TrojanInboundCarrier::Ws(crate::ws_core::options(ws_plan, "")),
                        None,
                    )
                }
            }
            StreamNetwork::HttpUpgrade => {
                #[cfg(not(feature = "transport-httpupgrade"))]
                return Err("Trojan HTTPUpgrade inbound requires transport-httpupgrade");
                #[cfg(feature = "transport-httpupgrade")]
                {
                    let hu_plan = stream
                        .and_then(|s| s.http_upgrade())
                        .ok_or("Trojan HTTPUpgrade inbound missing httpupgrade plan")?
                        .clone();
                    (
                        false,
                        TrojanInboundCarrier::HttpUpgrade(Arc::new(hu_plan)),
                        None,
                    )
                }
            }
            StreamNetwork::H2 | StreamNetwork::Http1 => {
                #[cfg(not(feature = "transport-legacy-http"))]
                return Err("Trojan HTTP inbound requires transport-legacy-http");
                #[cfg(feature = "transport-legacy-http")]
                {
                    let http_plan = stream
                        .and_then(|s| s.legacy_http())
                        .ok_or("Trojan HTTP inbound missing http plan")?
                        .clone();
                    (
                        false,
                        TrojanInboundCarrier::LegacyHttp(Arc::new(http_plan)),
                        None,
                    )
                }
            }
            StreamNetwork::Grpc => {
                #[cfg(not(feature = "transport-grpc"))]
                return Err("Trojan gRPC inbound requires transport-grpc");
                #[cfg(feature = "transport-grpc")]
                {
                    let grpc_plan = stream
                        .and_then(|s| s.grpc())
                        .ok_or("Trojan gRPC inbound missing grpc plan")?;
                    let opts = crate::grpc_server::GrpcServerOptions::from_plan(
                        grpc_plan,
                        limits,
                        Duration::ZERO,
                    );
                    let cfg = TrojanGrpcConfig {
                        tun_path: opts.tun_path,
                        tun_multi_path: opts.tun_multi_path,
                        max_streams_per_parent: opts.max_streams_per_parent,
                        keepalive: opts.keepalive,
                        ping_timeout: opts.ping_timeout,
                    };
                    (
                        false,
                        TrojanInboundCarrier::Grpc(Arc::new(cfg)),
                        Some(vec![b"h2".to_vec()]),
                    )
                }
            }
            StreamNetwork::Xhttp => {
                #[cfg(not(feature = "transport-xhttp"))]
                return Err("Trojan XHTTP inbound requires transport-xhttp");
                #[cfg(feature = "transport-xhttp")]
                {
                    let s = stream.ok_or("Trojan XHTTP missing stream plan")?;
                    let xhttp_plan = s.xhttp().ok_or("Trojan XHTTP missing xhttp settings")?;
                    let native_versions = match xhttp_plan.native() {
                        Some(weneed_config_adapter::NativeXhttpPlan::Inbound { versions, .. }) => {
                            Some(versions)
                        }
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
                        return Err("Trojan XHTTP HTTP/3 inbound requires transport-xhttp-h3");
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
                            xhttp_plan.mode(),
                            weneed_config_adapter::XhttpMode::Auto
                                | weneed_config_adapter::XhttpMode::PacketUp
                        ),
                        StreamSecurityPlan::Tls(tls) => {
                            tls.alpn().iter().any(|a| a.as_ref() == "http/1.1")
                        }
                        StreamSecurityPlan::Reality(_) => false,
                    };
                    let opts = crate::xhttp_server::Options::new(
                        xhttp_plan,
                        limits,
                        fallback_h1,
                        policy.listener().session().establishment_timeout(),
                        policy.listener().shutdown_timeout(),
                    )?
                    .with_trusted_proxies(s.trusted_proxies().cloned());
                    #[cfg(feature = "transport-xhttp-h3")]
                    {
                        h3_tls = if needs_h3 {
                            if let StreamSecurityPlan::Tls(tls_plan) = s.security() {
                                let raw_tls = tls_plan
                                    .raw_server()
                                    .ok_or("Trojan XHTTP H3 requires server TLS material")?;
                                let prepared = prepared_server_with_admission(raw_tls)
                                    .map_err(|_| "Trojan XHTTP H3 TLS configuration failed")?;
                                Some(prepared)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        xhttp_plan_out = Some(xhttp_plan.clone());
                        xhttp_has_tcp = has_tcp;
                        xhttp_needs_h3 = needs_h3;
                    }
                    #[cfg(not(feature = "transport-xhttp-h3"))]
                    let _ = has_tcp;
                    (
                        false,
                        TrojanInboundCarrier::Xhttp(Arc::new(TrojanXhttpSlot::new(opts))),
                        None,
                    )
                }
            }
            StreamNetwork::Quic => {
                #[cfg(not(feature = "transport-quic"))]
                return Err("Trojan QUIC inbound requires transport-quic");
                #[cfg(feature = "transport-quic")]
                {
                    let quic_plan = stream
                        .and_then(|s| s.quic())
                        .ok_or("Trojan QUIC inbound missing quic plan")?;
                    #[cfg(feature = "transport-xhttp-h3")]
                    {
                        xhttp_has_tcp = false;
                    }
                    (
                        false,
                        TrojanInboundCarrier::Quic(quic_plan.clone()),
                        None,
                    )
                }
            }
            StreamNetwork::Mkcp => {
                #[cfg(not(feature = "transport-mkcp"))]
                return Err("Trojan mKCP inbound requires transport-mkcp");
                #[cfg(feature = "transport-mkcp")]
                {
                    let mkcp_plan = stream
                        .and_then(|s| s.mkcp())
                        .ok_or("Trojan mKCP inbound missing mkcp plan")?;
                    #[cfg(feature = "transport-xhttp-h3")]
                    {
                        xhttp_has_tcp = false;
                    }
                    (
                        false,
                        TrojanInboundCarrier::Mkcp(crate::mkcp::Options::from_plan(mkcp_plan)),
                        None,
                    )
                }
            }
        };

        let has_vision = plan.default_flow() == Some(VlessFlow::Vision)
            || plan.users().iter().any(|u| u.flow() == VlessFlow::Vision);
        let security = match stream {
            None => TrojanInboundSecurity::None,
            Some(s) => match s.security() {
                StreamSecurityPlan::None => TrojanInboundSecurity::None,
                StreamSecurityPlan::Tls(tls_plan) => {
                    let raw_tls = tls_plan
                        .raw_server()
                        .ok_or("Trojan TLS inbound requires server TLS material")?;
                    let mut prepared = prepared_server_with_admission(raw_tls)
                        .map_err(|_| "Trojan TLS server configuration failed")?;
                    if has_vision {
                        crate::raw_tls_config::mark_server_config_vision(&prepared.config);
                    }
                    if let Some(alpns) = alpn_override {
                        if prepared
                            .config
                            .alpn_protocols
                            .iter()
                            .any(|v| v.as_slice() != b"h2")
                        {
                            return Err("Trojan gRPC TLS ALPN must select h2");
                        }
                        let old_cfg = Arc::clone(&prepared.config);
                        let mut cloned = (*old_cfg).clone();
                        cloned.alpn_protocols = alpns;
                        let rebound = Arc::new(cloned);
                        rebind_acme_server_config(&old_cfg, &rebound);
                        prepared.config = rebound;
                    } else if network == StreamNetwork::Xhttp {
                        let old_cfg = Arc::clone(&prepared.config);
                        let mut cloned = (*old_cfg).clone();
                        let native_versions =
                            match s.xhttp().and_then(weneed_config_adapter::XhttpPlan::native) {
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
                        prepared.config = rebound;
                    }
                    TrojanInboundSecurity::Tls {
                        reject_unknown_sni: raw_tls.reject_unknown_sni(),
                        tls: prepared,
                    }
                }
                StreamSecurityPlan::Reality(RealityPlan::Server(real_plan)) => {
                    let alpn = if plan.fallbacks().iter().any(|fb| !fb.alpn.is_empty()) {
                        RealityServerAlpnProfile::H2AndHttp1
                    } else {
                        RealityServerAlpnProfile::None
                    };
                    TrojanInboundSecurity::Reality(Arc::new(TrojanRealitySlot::prepare(
                        real_plan, alpn, has_vision,
                    )?))
                }
                StreamSecurityPlan::Reality(_) => {
                    return Err("Trojan inbound REALITY requires server security parameters");
                }
            },
        };

        let runtime = TrojanInboundRuntime::from_plan(&plan, Some(Arc::clone(ntp_clock)));
        let tag: Box<str> = handler.tag().into();
        let identity = Arc::new(InboundIdentity::new(tag.clone(), InboundProtocol::Trojan));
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
            establishment_timeout: policy.listener().session().establishment_timeout(),
            shutdown_timeout: policy.listener().shutdown_timeout(),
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

    /// Starts the REALITY runtime when this inbound uses REALITY security.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if REALITY slot startup fails.
    pub fn start_reality_if_needed(
        &self,
        params: &crate::inbound_reality::InboundRealityStartParams<'_>,
    ) -> io::Result<Option<RealityCpuOwner>> {
        match &self.security {
            TrojanInboundSecurity::Reality(slot) => slot.start(params),
            TrojanInboundSecurity::None | TrojanInboundSecurity::Tls { .. } => Ok(None),
        }
    }

    /// Starts the background XHTTP application dispatcher loop when this inbound uses XHTTP.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the XHTTP options were already consumed or H2 listener startup fails.
    #[cfg(feature = "transport-xhttp")]
    pub fn start_xhttp_if_needed(
        self: &Arc<Self>,
        services: &Arc<SniRouterServices>,
        streams: &StreamBudget,
        parent: &CancellationToken,
        stop: &CancellationToken,
    ) -> io::Result<Option<JoinHandle<()>>> {
        let TrojanInboundCarrier::Xhttp(slot) = &self.carrier else {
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
            .ok_or_else(|| io::Error::other("Trojan XHTTP options already consumed"))?;
        let (dispatch, rx) = crate::xhttp_server::application_queue(opts.limits, stop.clone());
        let crate::xhttp_server::ApplicationDispatchers {
            legacy: legacy_dispatch,
            duplex,
        } = dispatch;
        let capacity = opts.limits.max_active_connections();
        let (registry_policy, _) =
            crate::xhttp_session_registry::xhttp_registry_and_transition_policy(
                &opts.plan,
                std::num::NonZeroUsize::new(capacity.saturating_mul(2))
                    .unwrap_or(std::num::NonZeroUsize::MIN),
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
                    TrojanInboundSecurity::Tls { .. } | TrojanInboundSecurity::Reality(_)
                ),
        };
        let rt = Arc::new(TrojanXhttpRuntime {
            has_h1: h1.is_some(),
            allows_h2,
            h1,
            h1_policy: opts.h1,
            h2,
            legacy,
        });
        let _ = slot.live.set(Arc::clone(&rt));

        let handle = spawn_trojan_xhttp_app_loop(
            Arc::clone(self),
            Arc::clone(services),
            streams.clone(),
            parent.clone(),
            stop.clone(),
            rt,
            rx,
        );
        Ok(Some(handle))
    }

    /// Starts HTTP/3 UDP listeners for this Trojan XHTTP inbound when H3 is enabled.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the XHTTP runtime, plan, or TLS material is missing or listener startup fails.
    #[cfg(feature = "transport-xhttp-h3")]
    pub fn start_xhttp_h3_if_needed(
        &self,
        udp_sockets: Vec<(
            std::net::UdpSocket,
            Option<Arc<InboundAccessControl>>,
        )>,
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
    ///
    /// Returns an I/O error if the XHTTP runtime, plan, or TLS material is missing or listener startup fails.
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
        udp_sockets: Vec<(
            std::net::UdpSocket,
            Option<Arc<InboundAccessControl>>,
        )>,
        budgets: Option<(
            &Arc<crate::connection_budget::CoreResourceBudgets>,
            &Arc<crate::connection_budget::ConnectionBudget>,
        )>,
        stop: &CancellationToken,
    ) -> io::Result<Option<JoinHandle<()>>> {
        if udp_sockets.is_empty() || !self.xhttp_needs_h3 {
            return Ok(None);
        }
        let TrojanInboundCarrier::Xhttp(slot) = &self.carrier else {
            return Ok(None);
        };
        let rt = slot
            .live
            .get()
            .ok_or_else(|| io::Error::other("Trojan XHTTP runtime not initialized before H3"))?
            .clone();
        let xhttp_plan = self
            .xhttp_plan
            .as_ref()
            .ok_or_else(|| io::Error::other("Trojan XHTTP H3 plan missing"))?;
        let tls_prepared = self
            .h3_tls
            .as_ref()
            .ok_or_else(|| io::Error::other("Trojan XHTTP H3 TLS missing"))?;
        let mixed = self.xhttp_has_tcp;

        let mut listeners = Vec::with_capacity(udp_sockets.len());
        for (std_sock, acl) in udp_sockets {
            let mut h3_opts = crate::xhttp_h3_server::inbound::Options::new(
                xhttp_plan,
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
            let h3_tls = tls_prepared
                .for_h3(mixed)
                .map_err(|_| io::Error::other("Trojan XHTTP H3 TLS config failed"))?;
            let mut quinn_cfg = h3_opts
                .quinn_config((*h3_tls.current_config()).clone())
                .map_err(|_| io::Error::other("Trojan XHTTP H3 quinn config failed"))?;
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
fn spawn_trojan_xhttp_app_loop(
    prepared: Arc<PreparedTrojanInbound>,
    svcs: Arc<SniRouterServices>,
    st: StreamBudget,
    p_cancel: CancellationToken,
    s_cancel: CancellationToken,
    rt: Arc<TrojanXhttpRuntime>,
    mut rx: mpsc::Receiver<crate::xhttp_server::QueuedApplication>,
) -> JoinHandle<()> {
    let drain = prepared.shutdown_timeout;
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
                        io,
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
                        serve_trojan_xhttp_application(
                            io,
                            admitted_at,
                            &prep,
                            &svcs_c,
                            &st_c,
                            &sess_cancel,
                        )
                        .await;
                    });
                }
            }
        }
        drop(rx);
        rt.legacy.close();
        if tokio::time::timeout(drain, async {
            while app_tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            app_tasks.abort_all();
            while app_tasks.join_next().await.is_some() {}
        }
    })
}

#[cfg(feature = "transport-xhttp")]
async fn serve_trojan_xhttp_application(
    mut io: crate::xhttp_stream_io::XhttpStreamIo,
    admitted_at: Instant,
    prep: &PreparedTrojanInbound,
    svcs_c: &SniRouterServices,
    st_c: &StreamBudget,
    sess_cancel: &CancellationToken,
) {
    let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let Some(deadline) = admitted_at.checked_add(prep.establishment_timeout) else {
        return;
    };
    let mut first_byte = [0u8; 1];
    let first_read = match select_establishment(
        tokio::io::AsyncReadExt::read(&mut io, &mut first_byte),
        Some(deadline),
        sess_cancel,
    )
    .await
    {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let peer = io.application_peer().address();
    let endpoint = if let Some(addr) = peer {
        crate::proxy_protocol::InboundEndpointContext::direct_tcp(local_addr, addr)
    } else {
        let mut ep = crate::proxy_protocol::InboundEndpointContext::unix_local(local_addr, false);
        if prep.trusted_proxies.is_some() {
            ep.provenance = crate::proxy_protocol::ClientProvenance::UnverifiedProxy;
        }
        ep
    };
    let prefixed = PrefixedIo {
        io,
        prefix: Bytes::copy_from_slice(first_byte.get(..first_read).unwrap_or(&first_byte)),
    };
    let obs = RegisteredTrojanObserver(crate::outbound_mux_pool::MuxRegistryGuard::register(
        &svcs_c.registry,
    ));
    let mut rep = AsyncRawSocksSessionReport::new_report();
    let _ = Box::pin(serve_trojan_established_io(
        prefixed,
        false,
        None,
        String::new(),
        String::new(),
        endpoint,
        local_addr,
        deadline,
        prep,
        svcs_c,
        svcs_c.tcp_dispatcher.as_ref(),
        admitted_at,
        sess_cancel,
        &obs,
        st_c,
        &mut rep,
        None,
    ))
    .await;
}

#[cfg(test)]
mod trojan_prepare_edge_tests {
    use super::*;

    fn trojan_domain_dest(host: &[u8], port: u16) -> TrojanDest {
        TrojanDest {
            address: TrojanAddress::Domain(host.to_vec().into_boxed_slice()),
            port,
        }
    }

    #[test]
    fn b20_trojan_rejects_packet_addr_and_all_nested_mux_uot_magic_domains() {
        for (host, port) in [
            (b"sp.packet-addr.v2fly.arpa".as_slice(), 0),
            (b"SP.PACKET-ADDR.V2FLY.ARPA.".as_slice(), 443),
            (b"sp.udp-over-tcp.arpa".as_slice(), 0),
            (b"sp.v2.udp-over-tcp.arpa.".as_slice(), 443),
            (b"sp.mux.sing-box.arpa".as_slice(), 444),
            (b"sp.mux.sing-box.arpa".as_slice(), 666),
            (b"v1.mux.cool".as_slice(), 9527),
        ] {
            assert!(
                is_forbidden_mux_substream_dest(&trojan_domain_dest(host, port)),
                "expected {:?}:{port} to be rejected as forbidden Trojan mux substream target",
                String::from_utf8_lossy(host)
            );
        }
    }

    #[test]
    fn b20_trojan_allows_normal_domain_and_ip_substream_targets() {
        assert!(!is_forbidden_mux_substream_dest(&trojan_domain_dest(
            b"example.com",
            443
        )));
        assert!(!is_forbidden_mux_substream_dest(&TrojanDest {
            address: TrojanAddress::Ipv4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            port: 53,
        }));
    }
}

