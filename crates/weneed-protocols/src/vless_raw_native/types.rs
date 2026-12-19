// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use weneed_config_adapter::{
    AddressPlan, NativeVmessOutboundPlan, VlessFlow, VmessAuthLengthPlan, VmessOutboundCipher,
};
#[cfg(all(feature = "udp-relay", feature = "transport-mkcp"))]
use weneed_reality_server_flight::CancellationToken;
use zeroize::Zeroize;

use weneed_tls_certs::raw_tls_config::RawTlsConfigError;
use weneed_stream_transport::vless::VlessOutboundRuntime;
use crate::vless_raw_body::RawBodyKind;
#[cfg(feature = "udp-relay")]
use crate::vless_raw_io::OwnedRawIo;
#[cfg(all(feature = "udp-relay", feature = "transport-ws"))]
use crate::vless_raw_io::RawIo;
use crate::vless_raw_state::RawCounters;
use crate::ws_resolution::ScopedServerResolver;
use crate::{CoreVlessClientConfig, PlatformNetwork, PlatformNetworkError};

use super::physical::PhysicalDial;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessRawPrepareError {
    Unsupported(&'static str),
    Configuration(&'static str),
    Platform(PlatformNetworkError),
    TlsConfiguration(RawTlsConfigError),
}
impl fmt::Display for VlessRawPrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "stream endpoint preparation: {self:?}")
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
    #[cfg(feature = "udp-relay")]
    pub(super) udp_relay: bool,
}

impl Drop for NativeTrojanOutboundState {
    fn drop(&mut self) {
        self.password_sha224_hex.zeroize();
        self.vision_sync_marker.zeroize();
    }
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

impl Drop for NativeVmessCarrier {
    fn drop(&mut self) {
        self.uuid.zeroize();
    }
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
            VmessOutboundCipher::ChaCha20Poly1305 => weneed_vmess_wire::Security::ChaCha20Poly1305,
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
    pub(super) dial: Arc<PhysicalDial>,
    pub(super) body: RawBodyKind,
    pub(super) transport: super::transport::Transport,
    pub(super) protocol: RawProtocolRuntime,
    pub(super) ntp_clock: Option<Arc<weneed_platform_net::ntp_clock::NtpClock>>,
    pub mux_pool: Option<Arc<dyn crate::hooks::OutboundMuxPoolHandle>>,
    pub xudp_mux_pool: Option<Arc<dyn crate::hooks::OutboundMuxPoolHandle>>,
}

#[cfg(feature = "udp-relay")]
pub struct NativeTrojanUdpCarrierReady {
    pub io: OwnedRawIo,
    pub authentication: [u8; 56],
    #[cfg(feature = "transport-ws")]
    pub maintenance:
        Option<crate::ws_transport::WsMaintenance<crate::ws_transport::WsClientIo<RawIo>>>,
}

#[cfg(feature = "udp-relay")]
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

/// Runtime-owned resources installed before creating any shared carrier or pool.
/// Standalone clients and reverse bridges can omit this context.
pub struct RawEndpointRuntime<'a> {
    pub ntp_clock: &'a Arc<weneed_platform_net::ntp_clock::NtpClock>,
    #[cfg(feature = "transport-mkcp")]
    pub mkcp: Option<&'a crate::mkcp::client::ClientDrivers>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub quic: Option<&'a Arc<crate::vless_quic::client::ClientRegistry>>,
    #[cfg(feature = "transport-xhttp")]
    pub xhttp: Option<&'a Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>>,
}

impl<'a> RawEndpointRuntime<'a> {
    #[must_use]
    pub const fn new(ntp_clock: &'a Arc<weneed_platform_net::ntp_clock::NtpClock>) -> Self {
        Self {
            ntp_clock,
            #[cfg(feature = "transport-mkcp")]
            mkcp: None,
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            quic: None,
            #[cfg(feature = "transport-xhttp")]
            xhttp: None,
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
    pub resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    pub runtime: Option<RawEndpointRuntime<'a>>,
}

impl RawEndpointPrepareContext<'_> {
    /// Standalone context with no background driver owner or runtime clock.
    #[must_use]
    pub fn standalone(platform: PlatformNetwork, counters: Arc<RawCounters>) -> Self {
        Self {
            platform,
            download_platform: None,
            client: None,
            counters,
            resolution_backend: None,
            selector: Arc::new(weneed_routing_core::FirstAddress),
            ws_domain_mode: WsDomainResolutionMode::Scoped,
            quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            resource_budgets: None,
            runtime: None,
        }
    }

    /// Attaches explicit per-instance resource budgets (including `QuicMemoryBudget`)
    /// so carrier preparation never relies on thread-local budget state.
    #[must_use]
    pub fn with_resource_budgets(
        mut self,
        resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    ) -> Self {
        self.resource_budgets = resource_budgets;
        self
    }

    /// Returns the explicit per-instance [`weneed_platform_net::quic_memory_budget::QuicMemoryBudget`],
    /// if provided on this preparation context.
    #[cfg(feature = "quic")]
    #[must_use]
    pub fn explicit_quic_memory(
        &self,
    ) -> Option<Arc<weneed_platform_net::quic_memory_budget::QuicMemoryBudget>> {
        self.resource_budgets
            .as_ref()
            .map(|budgets| Arc::clone(&budgets.quic_memory))
    }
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
}

pub(super) fn prepare_physical_endpoint_server(
    input: &PhysicalEndpointServerInput<'_>,
) -> PhysicalServer {
    let pass_domain_to_detour =
        input.dial_options.detour.is_some() && !input.has_explicit_domain_resolver;
    if input.startup_domain && input.discovery.is_none() && !pass_domain_to_detour {
        let slot = match input.address {
            AddressPlan::Ip(address) => OnceLock::from(SocketAddr::new(*address, input.port)),
            AddressPlan::Domain(_) => OnceLock::new(),
        };
        return PhysicalServer::Startup(Arc::new(slot));
    }
    PhysicalServer::Endpoint(crate::server_resolution::ServerEndpointResolver::new(
        input.address.clone(),
        input.port,
        input.discovery.cloned(),
        input.named_resolver,
        pass_domain_to_detour,
        true,
        input.dial_options.ip_strategy,
        input.backend.cloned(),
        Arc::clone(input.selector),
        input.platform.network_authority().clone(),
    ))
}
