// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
#[cfg(feature = "transport-xhttp")]
use std::net::Ipv4Addr;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
#[cfg(feature = "transport-xhttp")]
use std::time::Instant;

#[cfg(feature = "transport-legacy-http")]
use weneed_config_adapter::StreamNetwork;
use weneed_config_adapter::{
    AddressPlan, DirectDialSources, NativeVmessOutboundPlan, VlessFlow, VmessAuthLengthPlan,
    VmessOutboundCipher,
};
#[cfg(any(
    feature = "transport-xhttp",
    all(feature = "tun-tcp", feature = "transport-mkcp")
))]
use weneed_reality_server_flight::CancellationToken;

use crate::raw_tls_config::RawTlsConfigError;
use crate::reality_client::RealityClientConnector;
use crate::vless::VlessOutboundRuntime;
use crate::vless_raw_body::RawBodyKind;
#[cfg(feature = "tun-tcp")]
use crate::vless_raw_io::OwnedRawIo;
#[cfg(any(
    feature = "transport-xhttp",
    all(feature = "tun-tcp", feature = "transport-ws")
))]
use crate::vless_raw_io::RawIo;
#[cfg(feature = "transport-xhttp-h3")]
use crate::vless_raw_state::RawSessionFacts;
#[cfg(feature = "transport-xhttp")]
use crate::vless_raw_state::VlessRawFailure;
use crate::vless_raw_state::{RawCounters, VlessRawSecurity};
#[cfg(feature = "transport-xhttp")]
use weneed_xhttp::xhttp_client_request::XhttpDownloadStream;
use crate::ws_resolution::ScopedServerResolver;
use crate::{CoreVlessClientConfig, PlatformNetwork, PlatformNetworkError};

use super::tls_client::PreparedTlsClient;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessRawPrepareError {
    Unsupported(&'static str),
    Configuration(&'static str),
    Platform(PlatformNetworkError),
    TlsConfiguration(RawTlsConfigError),
}
impl fmt::Display for VlessRawPrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "raw VLESS preparation: {self:?}")
    }
}
impl std::error::Error for VlessRawPrepareError {}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum WsDomainResolutionMode {
    Startup,
    /// Resolve through the native or packet frontend's DNS context at dial time.
    Scoped,
}

#[derive(Clone)]
pub(super) struct NativeTrojanOutboundState {
    pub(super) password_sha224_hex: [u8; 56],
    pub(super) vision_sync_marker: [u8; 16],
    pub(super) flow: VlessFlow,
    pub(super) vision_padding: weneed_vision_core::PaddingParameters,
    pub(super) shadowsocks: Option<weneed_config_adapter::TrojanShadowsocksPlan>,
    pub(super) tcp_relay: bool,
    #[cfg(feature = "tun-tcp")]
    pub(super) udp_relay: bool,
}

#[derive(Clone)]
pub struct NativeVmessCarrier {
    pub(super) uuid: [u8; 16],
    pub(super) security: weneed_vmess_wire::Security,
    pub(super) global_padding: bool,
    pub(super) auth_len: weneed_vmess_wire::VmessAuthLengthMode,
    pub(super) tcp_relay: bool,
    pub(super) udp_relay: bool,
}

impl NativeVmessCarrier {
    /// Builds a native `VMess` AEAD carrier configuration.
    ///
    /// Note: `authenticatedLength: "strict"` (`Option = 0x20`) is **Weneed <-> Weneed ONLY**
    /// and disables legacy body chunk length negotiation; without outer TLS/REALITY,
    /// `VMess` AEAD does not provide handshake forward secrecy (PFS).
    pub(super) fn from_plan(plan: &NativeVmessOutboundPlan) -> Self {
        let security = match plan.cipher() {
            VmessOutboundCipher::Auto => weneed_vmess_wire::Security::Auto.resolve(),
            VmessOutboundCipher::Aes128Gcm => weneed_vmess_wire::Security::Aes128Gcm,
            VmessOutboundCipher::ChaCha20Poly1305 => {
                weneed_vmess_wire::Security::ChaCha20Poly1305
            }
            VmessOutboundCipher::None => weneed_vmess_wire::Security::None,
            VmessOutboundCipher::Zero => weneed_vmess_wire::Security::Zero,
        };
        let auth_len = if security.is_aead() {
            match plan.authenticated_length() {
                VmessAuthLengthPlan::Off => weneed_vmess_wire::VmessAuthLengthMode::Off,
                VmessAuthLengthPlan::Legacy => weneed_vmess_wire::VmessAuthLengthMode::Legacy,
                VmessAuthLengthPlan::Strict => weneed_vmess_wire::VmessAuthLengthMode::Strict,
            }
        } else {
            weneed_vmess_wire::VmessAuthLengthMode::Off
        };
        Self {
            uuid: plan.uuid(),
            security,
            global_padding: plan.global_padding() && security.is_aead(),
            auth_len,
            tcp_relay: plan.tcp_relay(),
            udp_relay: plan.udp_relay(),
        }
    }

    pub(super) fn session(
        &self,
        command: weneed_vmess_wire::Command,
        destination: Option<&weneed_vmess_wire::Destination>,
        timestamp_unix_secs: Option<i64>,
    ) -> Result<weneed_vmess_wire::ClientSession, weneed_vmess_wire::VmessError> {
        weneed_vmess_wire::ClientSession::new_configured(
            self.uuid,
            weneed_vmess_wire::ClientSessionConfig {
                security: self.security,
                command,
                global_padding: self.global_padding,
                auth_len: self.auth_len,
                timestamp_unix_secs,
            },
            destination,
        )
    }
}

#[derive(Clone)]
pub(super) struct NativeShadowsocksOutboundState {
    pub(super) plan: weneed_config_adapter::NativeShadowsocksOutboundPlan,
    pub(super) response_bloom: Arc<crate::shadowsocks_replay::PingPongBloomFilter>,
}

#[derive(Clone)]
pub(super) enum RawProtocolRuntime {
    Vless(VlessOutboundRuntime),
    Trojan(NativeTrojanOutboundState),
    Vmess(Arc<NativeVmessCarrier>),
    Shadowsocks(NativeShadowsocksOutboundState),
}

#[derive(Clone)]
pub struct RawEndpoint {
    pub(super) server: PhysicalServer,
    pub(super) unix_buffers: crate::unix_outbound::UnixDialBuffers,
    pub(super) legacy_source: Option<IpAddr>,
    pub(super) native_sources: DirectDialSources,
    pub(super) security: VlessRawSecurity,
    pub(super) body: RawBodyKind,
    pub(super) reality: Option<Arc<RealityClientConnector>>,
    pub(super) tls: Option<PreparedTlsClient>,
    #[cfg(feature = "transport-mkcp")]
    pub(super) mkcp: Option<crate::mkcp::Options>,
    #[cfg(feature = "transport-mkcp")]
    pub(super) mkcp_driver: Option<crate::mkcp::client::ClientDriverHandle>,
    #[cfg(feature = "transport-quic")]
    pub(super) quic: Option<Arc<crate::vless_quic::client::Client>>,
    #[cfg(feature = "transport-xhttp-h3")]
    pub(super) xhttp_h3: Option<Arc<crate::xhttp_h3_outbound::ClientPlan>>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) xhttp_h2_upload: Option<Arc<crate::xhttp_h2_outbound::UploadPlan>>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) xhttp_tcp_registry: Option<Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) xhttp_h1: Option<Arc<crate::xhttp_h1_outbound::Client>>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) xhttp_h1_packet: Option<Arc<crate::xhttp_h1_packet_outbound::Client>>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) xhttp_download: Option<XhttpDownloadEndpoint>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub(super) quic_registry: Option<Arc<crate::vless_quic::client::ClientRegistry>>,
    #[cfg(feature = "transport-ws")]
    pub(super) ws: Option<crate::ws_transport::WsOptions>,
    #[cfg(feature = "transport-httpupgrade")]
    pub(super) http_upgrade: Option<crate::http_upgrade::Client>,
    pub(super) tcp_header: Option<Arc<weneed_config_adapter::TcpHttpHeaderPlan>>,
    #[cfg(feature = "transport-grpc")]
    pub grpc: Option<crate::grpc_client::GrpcClientPool>,
    #[cfg(feature = "transport-legacy-http")]
    pub(super) legacy_http: Option<(StreamNetwork, Arc<weneed_config_adapter::LegacyHttpPlan>)>,
    pub(super) protocol: RawProtocolRuntime,
    pub(super) ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
    pub(super) platform: PlatformNetwork,
    pub counters: Arc<RawCounters>,
    pub mux_pool: Option<Arc<crate::outbound_mux_pool::OutboundMuxPool>>,
    pub xudp_mux_pool: Option<Arc<crate::outbound_mux_pool::OutboundMuxPool>>,
}

#[cfg(feature = "tun-tcp")]
pub struct NativeTrojanUdpCarrierReady {
    pub io: OwnedRawIo,
    pub authentication: [u8; 56],
    #[cfg(feature = "transport-ws")]
    pub maintenance:
        Option<crate::ws_transport::WsMaintenance<crate::ws_transport::WsClientIo<RawIo>>>,
}

#[cfg(feature = "tun-tcp")]
pub struct NativeShadowsocksUdpReady {
    pub reader: crate::shadowsocks_outbound::ShadowsocksUdpReader,
    pub writer: crate::shadowsocks_outbound::ShadowsocksUdpWriter,
    pub lease: Option<crate::PathLease>,
    #[cfg(feature = "transport-mkcp")]
    pub mkcp_peer_close: Option<CancellationToken>,
}

#[derive(Clone)]
pub enum PhysicalServer {
    Startup(Arc<OnceLock<SocketAddr>>),
    Scoped(ScopedServerResolver),
    Endpoint(crate::server_resolution::ServerEndpointResolver),
    Unix(Box<str>),
}

#[cfg(feature = "transport-xhttp")]
#[derive(Clone)]
pub struct XhttpDownloadEndpoint {
    pub(super) separate_server: Option<PhysicalServer>,
    pub(super) unix_buffers: crate::unix_outbound::UnixDialBuffers,
    pub(super) sources: DirectDialSources,
    pub(super) platform: PlatformNetwork,
    pub(super) tls: Option<PreparedTlsClient>,
    pub(super) reality: Option<Arc<RealityClientConnector>>,
    pub(super) managed: Option<DownloadCarrier>,
    pub(super) non_tls_ech_gate: Option<crate::ech_client::SharedMainEchIdentity>,
}

#[cfg(feature = "transport-xhttp")]
#[derive(Clone)]
pub(super) enum DownloadCarrier {
    Http1(Arc<crate::xhttp_h1_outbound::DownloadPlan>),
    Http2(Arc<crate::xhttp_h2_outbound::DownloadPlan>),
    Negotiated {
        h1: Arc<crate::xhttp_h1_outbound::DownloadPlan>,
        h2: Arc<crate::xhttp_h2_outbound::DownloadPlan>,
    },
    #[cfg(feature = "transport-xhttp-h3")]
    Http3(Arc<crate::xhttp_h3_outbound::DownloadPlan>),
}

#[cfg(feature = "transport-xhttp")]
pub enum ReservedDownload<'a> {
    Http1 { plan: &'a crate::xhttp_h1_outbound::DownloadPlan, io: RawIo, slot: crate::xhttp_h1_outbound::H1StreamLease },
    Http2 { plan: &'a crate::xhttp_h2_outbound::DownloadPlan, slot: crate::xhttp_h2_outbound::Reservation },
    #[cfg(feature = "transport-xhttp-h3")]
    Http3 {
        plan: &'a crate::xhttp_h3_outbound::DownloadPlan,
        registry: &'a crate::vless_quic::client::ClientRegistry,
        dial: crate::vless_quic::client::Dial<'a>,
        candidates: Vec<crate::vless_quic::client::DialCandidate>,
    },
    #[cfg(feature = "transport-xhttp-h3")]
    DeferredTcp {
        endpoint: &'a RawEndpoint,
        leg: &'a XhttpDownloadEndpoint,
        target: crate::server_resolution::ResolvedServerTarget,
        facts: Arc<RawSessionFacts>,
    },
}

#[cfg(feature = "transport-xhttp")]
impl ReservedDownload<'_> {
    /// Opens the reserved XHTTP download carrier stream.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if reserving or opening the download transport fails.
    pub async fn open(self, session: &str, deadline: Instant, cancel: &CancellationToken)
        -> Result<XhttpDownloadStream, VlessRawFailure> {
        match self {
            Self::Http1 { plan, io, slot } => plan.open(io, slot, session, deadline, cancel).await
                .map(|reader| Box::new(reader) as XhttpDownloadStream),
            Self::Http2 { plan, slot } => plan.open(slot, session, deadline, cancel).await
                .map(|reader| Box::new(reader) as XhttpDownloadStream),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Http3 {
                plan,
                registry,
                dial,
                candidates,
            } => plan
                .dial_candidates(registry, &dial, &candidates, session)
                .await
                .map(|reader| Box::new(reader) as XhttpDownloadStream),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::DeferredTcp { endpoint, leg, target, facts } => {
                let reserved = Box::pin(
                    endpoint.reserve_xhttp_download_at(leg, &target, deadline, cancel, &facts),
                )
                .await?;
                Box::pin(reserved.open(session, deadline, cancel)).await
            }
        }
    }
}

#[cfg(feature = "transport-xhttp")]
impl XhttpDownloadEndpoint {
    pub(super) async fn resolve(
        &self,
        main: &crate::server_resolution::ResolvedServerTarget,
        main_is_unix: bool,
        platform: &PlatformNetwork,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(crate::server_resolution::ResolvedServerTarget, bool), VlessRawFailure> {
        match &self.separate_server {
            Some(PhysicalServer::Unix(_)) => Ok((
                crate::server_resolution::ResolvedServerTarget::single_socket(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    main.scope(),
                ),
                true,
            )),
            Some(server) => crate::raw_native::resolve_server_target(
                server,
                platform,
                deadline,
                cancel,
                main.scope(),
            )
            .await
            .map(|target| (target, false)),
            None => Ok((main.clone(), main_is_unix)),
        }
    }
}

/// Shared options and runtime dependencies for preparing a [`RawEndpoint`].
pub struct RawEndpointPrepareContext<'a> {
    pub platform: PlatformNetwork,
    pub download_platform: Option<PlatformNetwork>,
    pub client: Option<&'a CoreVlessClientConfig>,
    pub counters: Arc<RawCounters>,
    pub resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
    pub selector: Arc<dyn weneed_routing_core::AddressSelector>,
    pub ws_domain_mode: WsDomainResolutionMode,
    pub quic_general: weneed_config_adapter::NativeQuicGeneralPlan,
    pub quic_limits: weneed_config_adapter::GeneralQuicLimits,
}

pub(super) struct PhysicalEndpointServerInput<'a> {
    pub address: &'a AddressPlan,
    pub port: u16,
    pub discovery: Option<&'a weneed_config_adapter::ServerDiscoveryPlan>,
    pub dial_options: &'a weneed_config_adapter::OutboundDialOptions,
    pub has_explicit_domain_resolver: bool,
    pub backend: Option<&'a crate::server_resolution::ServerResolutionBackend>,
    pub selector: &'a Arc<dyn weneed_routing_core::AddressSelector>,
    pub platform: &'a PlatformNetwork,
    pub named_resolver: Option<weneed_routing_core::DnsResolverId>,
    pub startup_domain: bool,
    pub allow_ipv6: bool,
}

pub(super) fn prepare_physical_endpoint_server(
    input: &PhysicalEndpointServerInput<'_>,
) -> Result<PhysicalServer, VlessRawPrepareError> {
    let pass_domain_to_detour =
        input.dial_options.detour.is_some() && !input.has_explicit_domain_resolver;
    if input.startup_domain && input.discovery.is_none() && !pass_domain_to_detour {
        return prepare_physical_server_with_ipv6(input, true);
    }
    if let AddressPlan::Ip(ip) = input.address
        && !(ip.is_ipv4() || input.allow_ipv6)
    {
        return Err(VlessRawPrepareError::Unsupported(
            "physical server must be an IPv4 literal or domain",
        ));
    }
    Ok(PhysicalServer::Endpoint(
        crate::server_resolution::ServerEndpointResolver::new(
            input.address.clone(),
            input.port,
            input.discovery.cloned(),
            input.named_resolver,
            pass_domain_to_detour,
            input.allow_ipv6,
            input.dial_options.ip_strategy,
            input.backend.cloned(),
            Arc::clone(input.selector),
            input.platform.network_authority().clone(),
        ),
    ))
}

pub(super) fn prepare_physical_server_with_ipv6(
    input: &PhysicalEndpointServerInput<'_>,
    startup_domain: bool,
) -> Result<PhysicalServer, VlessRawPrepareError> {
    match input.address {
        AddressPlan::Ip(address) if address.is_ipv4() || input.allow_ipv6 => {
            Ok(PhysicalServer::Startup(Arc::new(OnceLock::from(
                SocketAddr::new(*address, input.port),
            ))))
        }
        AddressPlan::Domain(_) if startup_domain => Ok(PhysicalServer::Startup(Arc::default())),
        AddressPlan::Domain(domain) => {
            let domain = weneed_routing_core::DomainName::new(domain.clone()).map_err(|_| {
                VlessRawPrepareError::Configuration("invalid physical server domain")
            })?;
            let backend = input.backend.cloned().ok_or(VlessRawPrepareError::Configuration(
                "scoped physical resolver backend required",
            ))?;
            Ok(PhysicalServer::Scoped(
                ScopedServerResolver::new(
                    domain,
                    input.port,
                    backend,
                    Arc::clone(input.selector),
                    input.platform.network_authority().clone(),
                )
                .with_named_resolver(input.named_resolver),
            ))
        }
        AddressPlan::Ip(_) => Err(VlessRawPrepareError::Unsupported(
            "physical server must be an IPv4 literal or domain",
        )),
    }
}

