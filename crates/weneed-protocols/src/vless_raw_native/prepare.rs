// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "transport-grpc")]
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use weneed_config_adapter::{
    AddressPlan, DirectDialSources, NativeVmessOutboundPlan, OutboundHandlerPlan,
    OutboundProtocolPlan, RealityPlan, SendThroughAddressPlan, StreamNetwork, StreamSecurityPlan,
    VlessFlow, VlessOutboundEncryptionPlan,
};

use crate::reality_client::RealityClientConnector;
use crate::vless::VlessOutboundRuntime;
use crate::vless_raw_body::RawBodyKind;
#[cfg(feature = "transport-grpc")]
use crate::vless_raw_state::RawSessionFacts;
use crate::vless_raw_state::{RawCounters, VlessRawSecurity};
use crate::{CoreVlessClientConfig, PlatformNetwork, PlatformNetworkPurpose};

#[cfg(feature = "transport-grpc")]
use super::helpers::grpc_default_authority;
use super::tls_client::PreparedTlsClient;
#[cfg(feature = "transport-xhttp")]
use super::types::{DownloadCarrier, XhttpDownloadEndpoint};
use super::types::{
    NativeShadowsocksOutboundState, NativeTrojanOutboundState, NativeVmessCarrier,
    PhysicalEndpointServerInput, PhysicalServer, RawEndpoint, RawEndpointPrepareContext,
    RawProtocolRuntime, VlessRawPrepareError, WsDomainResolutionMode,
    prepare_physical_endpoint_server,
};

fn reality_alpn(fixed_h1: bool) -> &'static [&'static [u8]] {
    if fixed_h1 {
        &[b"http/1.1"]
    } else {
        &[b"h2", b"http/1.1"]
    }
}

#[cfg_attr(
    unix,
    allow(
        clippy::unnecessary_wraps,
        reason = "Cross-platform helper returns Err(Unsupported) on non-Unix targets"
    )
)]
fn prepare_unix_physical_server(
    path: &str,
    unsupported_msg: &'static str,
) -> Result<PhysicalServer, VlessRawPrepareError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(VlessRawPrepareError::Unsupported(unsupported_msg))
    }
    #[cfg(unix)]
    {
        let _ = unsupported_msg;
        Ok(PhysicalServer::Unix(Box::from(path)))
    }
}

impl RawEndpoint {
    /// Prepares a raw VLESS or native `VMess` endpoint with startup WebSocket domain resolution.
    ///
    /// # Errors
    /// Returns a [`VlessRawPrepareError`] if the outbound plan, security settings, or platform network coverage are unsupported or invalid.
    pub fn prepare(
        outbound: &OutboundHandlerPlan,
        platform: PlatformNetwork,
        client: Option<&CoreVlessClientConfig>,
        counters: Arc<RawCounters>,
        resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
        selector: Arc<dyn weneed_routing_core::AddressSelector>,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_ws_domain_mode(
            outbound,
            platform,
            client,
            counters,
            resolution_backend,
            selector,
            WsDomainResolutionMode::Startup,
        )
    }

    /// Prepares a raw VLESS or native `VMess` endpoint with an explicit WebSocket domain resolution mode.
    ///
    /// # Errors
    /// Returns a [`VlessRawPrepareError`] if the outbound plan, security settings, or platform network coverage are unsupported or invalid.
    pub fn prepare_with_ws_domain_mode(
        outbound: &OutboundHandlerPlan,
        platform: PlatformNetwork,
        client: Option<&CoreVlessClientConfig>,
        counters: Arc<RawCounters>,
        resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
        selector: Arc<dyn weneed_routing_core::AddressSelector>,
        ws_domain_mode: WsDomainResolutionMode,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_context(
            outbound,
            RawEndpointPrepareContext {
                platform,
                download_platform: None,
                client,
                counters,
                resolution_backend,
                selector,
                ws_domain_mode,
                quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
                quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            },
        )
    }
}

#[derive(Clone, Copy)]
pub(super) enum NativeEndpointProto<'a> {
    Vless(&'a weneed_config_adapter::VlessOutboundPlan),
    Trojan(&'a weneed_config_adapter::NativeTrojanOutboundPlan),
    Vmess(&'a NativeVmessOutboundPlan),
    Shadowsocks(&'a weneed_config_adapter::NativeShadowsocksOutboundPlan),
}

impl<'a> NativeEndpointProto<'a> {
    pub(super) const fn is_trojan(self) -> bool {
        matches!(self, Self::Trojan(_))
    }

    pub(super) const fn allow_ipv6(self) -> bool {
        match self {
            Self::Vless(v) => v.is_native(),
            Self::Trojan(_) | Self::Vmess(_) | Self::Shadowsocks(_) => true,
        }
    }

    pub(super) fn unix_path(self) -> Option<Box<str>> {
        match self {
            Self::Vless(v) => v.unix_path().map(Into::into),
            Self::Trojan(t) => match t.endpoint() {
                weneed_config_adapter::TrojanServerEndpoint::Unix { path } => Some(path.clone()),
                weneed_config_adapter::TrojanServerEndpoint::Tcp { .. } => None,
            },
            Self::Vmess(v) => v.unix_path().map(Into::into),
            Self::Shadowsocks(s) => match s.endpoint() {
                weneed_config_adapter::ShadowsocksServerEndpoint::Unix { path } => Some(path.clone()),
                weneed_config_adapter::ShadowsocksServerEndpoint::Tcp { .. } => None,
            },
        }
    }

    pub(super) fn physical_sources(self) -> DirectDialSources {
        match self {
            Self::Vless(v) => v.physical_sources(),
            Self::Trojan(t) => t.physical_sources(),
            Self::Vmess(v) => v.dial_sources(),
            Self::Shadowsocks(s) => s.physical_sources(),
        }
    }

    pub(super) fn tcp_address_port(self) -> Option<(&'a AddressPlan, u16)> {
        match self {
            Self::Vless(v) => v.unix_path().is_none().then(|| (v.address(), v.port())),
            Self::Trojan(t) => t.tcp_endpoint(),
            Self::Vmess(v) => (!v.is_unix()).then(|| (v.address(), v.port())),
            Self::Shadowsocks(s) => s.tcp_endpoint(),
        }
    }

    pub(super) fn tcp_purpose(self, is_reality: bool) -> PlatformNetworkPurpose {
        if is_reality {
            PlatformNetworkPurpose::RealityTcp
        } else {
            match self {
                Self::Vless(_) => PlatformNetworkPurpose::VlessRawTcp,
                Self::Trojan(_) => PlatformNetworkPurpose::TrojanRawTcp,
                Self::Vmess(_) => PlatformNetworkPurpose::VmessRawTcp,
                Self::Shadowsocks(_) => PlatformNetworkPurpose::ShadowsocksRawTcp,
            }
        }
    }
}

impl RawEndpoint {
    /// Prepares a raw VLESS or native `VMess` endpoint from a unified preparation context.
    ///
    /// # Errors
    /// Returns a [`VlessRawPrepareError`] if the outbound plan, security settings, or platform network coverage are unsupported or invalid.
    pub fn prepare_with_context(
        outbound: &OutboundHandlerPlan,
        ctx: RawEndpointPrepareContext<'_>,
    ) -> Result<Self, VlessRawPrepareError> {
        let unsupported = VlessRawPrepareError::Unsupported;
        if outbound
            .mux()
            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
        {
            return Err(unsupported("mux"));
        }
        match outbound.protocol() {
            OutboundProtocolPlan::Vless(vless) => {
                if vless.user().flow() == VlessFlow::VisionUdp443 {
                    return Err(unsupported("vision-u443"));
                }
                Self::prepare_endpoint_inner(outbound, NativeEndpointProto::Vless(vless), ctx)
            }
            OutboundProtocolPlan::Vmess(vmess) => {
                let Some(native) = vmess.native() else {
                    return Err(unsupported("non-native VMess outbound"));
                };
                #[cfg(not(unix))]
                if native.is_unix() {
                    return Err(unsupported("unixPath requires a unix platform"));
                }
                Self::prepare_endpoint_inner(outbound, NativeEndpointProto::Vmess(native), ctx)
            }
            _ => Err(unsupported("non-VLESS/VMess outbound")),
        }
    }

    /// Prepares a native Trojan endpoint from a unified preparation context.
    ///
    /// # Errors
    /// Returns a [`VlessRawPrepareError`] if the Trojan plan, security settings, or platform network coverage are unsupported or invalid.
    pub fn prepare_native_trojan_with_context(
        outbound: &OutboundHandlerPlan,
        trojan: &weneed_config_adapter::TrojanOutboundPlan,
        ctx: RawEndpointPrepareContext<'_>,
    ) -> Result<Self, VlessRawPrepareError> {
        let unsupported = VlessRawPrepareError::Unsupported;
        if outbound
            .mux()
            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
        {
            return Err(unsupported("mux"));
        }
        let Some(native) = trojan.native() else {
            return Err(unsupported("legacy Trojan outbound uses TrojanEndpoint"));
        };
        Self::prepare_endpoint_inner(outbound, NativeEndpointProto::Trojan(native), ctx)
    }

    /// Prepares a native Shadowsocks endpoint from a unified preparation context.
    ///
    /// # Errors
    /// Returns a [`VlessRawPrepareError`] if the Shadowsocks plan, security settings, or platform network coverage are unsupported or invalid.
    pub fn prepare_native_shadowsocks_with_context(
        outbound: &OutboundHandlerPlan,
        ss: &weneed_config_adapter::NativeShadowsocksOutboundPlan,
        ctx: RawEndpointPrepareContext<'_>,
    ) -> Result<Self, VlessRawPrepareError> {
        let unsupported = VlessRawPrepareError::Unsupported;
        if outbound
            .mux()
            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
        {
            return Err(unsupported("Shadowsocks uses settings.multiplex, not outbound.mux"));
        }
        Self::prepare_endpoint_inner(outbound, NativeEndpointProto::Shadowsocks(ss), ctx)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "shared validation and carrier preparation transaction"
    )]
    pub(super) fn prepare_endpoint_inner(
        outbound: &OutboundHandlerPlan,
        proto: NativeEndpointProto<'_>,
        ctx: RawEndpointPrepareContext<'_>,
    ) -> Result<Self, VlessRawPrepareError> {
        let RawEndpointPrepareContext {
            platform,
            download_platform,
            client,
            counters,
            resolution_backend,
            selector,
            ws_domain_mode,
            ..
        } = ctx;
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        let (quic_general, quic_limits) = (ctx.quic_general, ctx.quic_limits);
        let unsupported = VlessRawPrepareError::Unsupported;
        #[cfg(not(feature = "transport-xhttp"))]
        let _ = download_platform;
        let unix_path = proto.unix_path();
        let body = match proto {
            NativeEndpointProto::Vless(vless) => {
                match (vless.user().flow(), vless.user().encryption()) {
                    (VlessFlow::None, VlessOutboundEncryptionPlan::None) => RawBodyKind::Plain,
                    (VlessFlow::Vision, VlessOutboundEncryptionPlan::None) => RawBodyKind::Vision,
                    (VlessFlow::None, _) => RawBodyKind::Encrypted,
                    (VlessFlow::Vision, _) => RawBodyKind::VisionEncrypted,
                    (VlessFlow::VisionUdp443, _) => return Err(unsupported("vision-u443")),
                }
            }
            NativeEndpointProto::Trojan(trojan) => {
                if trojan.flow() == VlessFlow::Vision {
                    RawBodyKind::Vision
                } else {
                    RawBodyKind::Plain
                }
            }
            NativeEndpointProto::Vmess(_) | NativeEndpointProto::Shadowsocks(_) => {
                RawBodyKind::Plain
            }
        };
        let startup_ws = unix_path.is_none()
            && ws_domain_mode == WsDomainResolutionMode::Startup
            && outbound.stream().is_some_and(|stream| {
                cfg!(feature = "transport-ws") && stream.network() == StreamNetwork::Ws
            });
        let unix_buffers = crate::unix_outbound::UnixDialBuffers::from_dial_options(outbound.dial_options());
        let dial_opts = outbound.dial_options();
        let has_explicit_resolver = dial_opts.has_explicit_domain_resolver;
        let server = match proto {
            NativeEndpointProto::Vless(vless) => {
                if let Some(path) = vless.unix_path() {
                    prepare_unix_physical_server(path, "VLESS server.unixPath requires Unix")?
                } else {
                    prepare_physical_endpoint_server(&PhysicalEndpointServerInput {
                        address: vless.address(),
                        port: vless.port(),
                        discovery: vless.discovery(),
                        dial_options: dial_opts,
                        has_explicit_domain_resolver: has_explicit_resolver,
                        backend: resolution_backend.as_ref(),
                        selector: &selector,
                        platform: &platform,
                        named_resolver: vless.physical_resolver(),
                        startup_domain: startup_ws,
                        allow_ipv6: vless.is_native(),
                    })?
                }
            }
            NativeEndpointProto::Trojan(trojan) => match trojan.endpoint() {
                weneed_config_adapter::TrojanServerEndpoint::Tcp { address, port } => {
                    prepare_physical_endpoint_server(&PhysicalEndpointServerInput {
                        address,
                        port: *port,
                        discovery: trojan.discovery(),
                        dial_options: dial_opts,
                        has_explicit_domain_resolver: has_explicit_resolver,
                        backend: resolution_backend.as_ref(),
                        selector: &selector,
                        platform: &platform,
                        named_resolver: trojan.physical_resolver(),
                        startup_domain: startup_ws,
                        allow_ipv6: true,
                    })?
                }
                weneed_config_adapter::TrojanServerEndpoint::Unix { path } => {
                    prepare_unix_physical_server(path, "Trojan server.unixPath requires Unix")?
                }
            },
            NativeEndpointProto::Vmess(vmess) => {
                if let Some(path) = vmess.unix_path() {
                    prepare_unix_physical_server(path, "unixPath requires a unix platform")?
                } else {
                    prepare_physical_endpoint_server(&PhysicalEndpointServerInput {
                        address: vmess.address(),
                        port: vmess.port(),
                        discovery: vmess.discovery(),
                        dial_options: dial_opts,
                        has_explicit_domain_resolver: has_explicit_resolver,
                        backend: resolution_backend.as_ref(),
                        selector: &selector,
                        platform: &platform,
                        named_resolver: vmess.physical_resolver(),
                        startup_domain: startup_ws,
                        allow_ipv6: true,
                    })?
                }
            }
            NativeEndpointProto::Shadowsocks(ss) => match ss.endpoint() {
                weneed_config_adapter::ShadowsocksServerEndpoint::Tcp { address, port } => {
                    prepare_physical_endpoint_server(&PhysicalEndpointServerInput {
                        address,
                        port: *port,
                        discovery: ss.discovery(),
                        dial_options: dial_opts,
                        has_explicit_domain_resolver: has_explicit_resolver,
                        backend: resolution_backend.as_ref(),
                        selector: &selector,
                        platform: &platform,
                        named_resolver: ss.physical_resolver(),
                        startup_domain: startup_ws,
                        allow_ipv6: true,
                    })?
                }
                weneed_config_adapter::ShadowsocksServerEndpoint::Unix { path } => {
                    prepare_unix_physical_server(path, "Shadowsocks server.unixPath requires Unix")?
                }
            },
        };
        let legacy_source = match outbound.send_through() {
            None => None,
            Some(s) if s.prefix().is_some() => return Err(unsupported("sendThrough prefix")),
            Some(s) => match s.address() {
                SendThroughAddressPlan::Ip(ip) if ip.is_ipv4() || proto.allow_ipv6() => Some(*ip),
                _ => return Err(unsupported("sendThrough must be IPv4 literal")),
            },
        };
        #[cfg(feature = "transport-xhttp")]
        let download = outbound.stream().and_then(weneed_config_adapter::StreamPlan::xhttp_download);
        #[cfg(feature = "transport-xhttp")]
        let shared_roots = match (
            outbound.stream().map(weneed_config_adapter::StreamPlan::security),
            download.map(|leg| &leg.security),
        ) {
            (Some(StreamSecurityPlan::Tls(main)), Some(StreamSecurityPlan::Tls(download))) => {
                match (main.raw_client(), download.raw_client()) {
                    (Some(main), Some(download))
                        if !main.insecure()
                            && !download.insecure()
                            && main.trust().is_none()
                            && download.trust().is_none()
                            && main.verify_server_names().is_none()
                            && download.verify_server_names().is_none()
                            && main.root_certificates().is_some()
                            && main.root_certificates() == download.root_certificates()
                            && !main.trust_auto_reload()
                            && !download.trust_auto_reload()
                            && main.client_cert().is_none()
                            && download.client_cert().is_none() =>
                    {
                        Some(crate::raw_tls_config::read_client_roots(main)
                            .map_err(VlessRawPrepareError::TlsConfiguration)?)
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        #[cfg(not(feature = "transport-xhttp"))]
        let shared_roots = None;
        #[cfg(feature = "transport-xhttp")]
        let (main_ech_role, dl_ech_role) = {
            let main_has_ech = matches!(
                outbound.stream().map(weneed_config_adapter::StreamPlan::security),
                Some(StreamSecurityPlan::Tls(tls)) if tls.raw_client().is_some_and(|raw| raw.ech().is_some())
            );
            let dl_has_ech = download.is_some_and(|leg| matches!(
                &leg.security,
                StreamSecurityPlan::Tls(tls) if tls.raw_client().is_some_and(|raw| raw.ech().is_some())
            ));
            if download.is_some_and(|leg| leg.inherits_main_headers || leg.inherits_main_client_cert)
                && (main_has_ech || dl_has_ech)
            {
                let pair = crate::ech_client::SharedMainEchIdentity::new();
                (
                    Some(crate::ech_client::EchPairRole::Main(pair.clone())),
                    Some(crate::ech_client::EchPairRole::DownloadGate(pair)),
                )
            } else {
                (None, None)
            }
        };
        #[cfg(feature = "transport-xhttp-h3")]
        let xhttp_h3 = outbound.stream().filter(|stream| crate::xhttp_h3_outbound::is_h3(stream))
            .map(|stream| {
                if !matches!(
                    body,
                    RawBodyKind::Plain | RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted
                ) {
                    return Err(unsupported("XHTTP/H3 requires empty VLESS flow or VLESS encryption"));
                }
                let client = client.ok_or(VlessRawPrepareError::Configuration(
                    "XHTTP/H3 TLS client dependencies required",
                ))?;
                crate::xhttp_h3_outbound::ClientPlan::prepare_with_quic_limits_and_role(
                    outbound,
                    stream,
                    client,
                    shared_roots.as_ref(),
                    quic_general,
                    quic_limits,
                    main_ech_role.clone(),
                )
                    .map(Arc::new)
            }).transpose()?;
        #[cfg(feature = "transport-xhttp-h3")]
        let has_xhttp_h3 = xhttp_h3.is_some();
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let has_xhttp_h3 = false;
        #[cfg(feature = "transport-xhttp")]
        let xhttp_h1 = outbound.stream().filter(|stream| crate::xhttp_h1_outbound::is_streaming(stream))
            .map(|stream| {
                if !matches!(
                    body,
                    RawBodyKind::Plain | RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted
                ) {
                    return Err(unsupported(
                        "streaming XHTTP/H1 requires empty VLESS flow or VLESS encryption",
                    ));
                }
                crate::xhttp_h1_outbound::Client::prepare(stream).map(Arc::new)
            }).transpose()?;
        #[cfg(feature = "transport-xhttp")]
        let has_xhttp_h1 = xhttp_h1.is_some();
        #[cfg(not(feature = "transport-xhttp"))]
        let has_xhttp_h1 = false;
        #[cfg(feature = "transport-xhttp")]
        let xhttp_h1_packet = outbound.stream()
            .filter(|_| crate::xhttp_h1_packet_outbound::uses_native_upload(outbound))
            .map(crate::xhttp_h1_packet_outbound::Client::prepare)
            .transpose()?.map(Arc::new);
        #[cfg(feature = "transport-xhttp")]
        let has_xhttp_h1 = has_xhttp_h1 || xhttp_h1_packet.is_some();
        #[cfg(feature = "transport-xhttp")]
        let xhttp_h2_upload = outbound.stream().filter(|_| crate::xhttp_h2_outbound::uses_native_upload(outbound))
            .map(|stream| {
                if !matches!(
                    body,
                    RawBodyKind::Plain | RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted
                ) {
                    return Err(unsupported(
                        "native split XHTTP/H2 requires empty VLESS flow or VLESS encryption",
                    ));
                }
                crate::xhttp_h2_outbound::UploadPlan::prepare(stream).map(Arc::new)
            }).transpose()?;
        #[cfg(feature = "transport-xhttp")]
        let has_xhttp_h2_upload = xhttp_h2_upload.is_some();
        #[cfg(not(feature = "transport-xhttp"))]
        let has_xhttp_h2_upload = false;
        if let Some(stream) = outbound.stream() {
            let accepted_network = stream.network() == StreamNetwork::Tcp
                || cfg!(feature = "transport-mkcp") && stream.network() == StreamNetwork::Mkcp
                || cfg!(feature = "transport-quic") && stream.network() == StreamNetwork::Quic
                || cfg!(feature = "transport-ws") && stream.network() == StreamNetwork::Ws
                || cfg!(feature = "transport-httpupgrade")
                    && stream.network() == StreamNetwork::HttpUpgrade
                || cfg!(feature = "transport-grpc") && stream.network() == StreamNetwork::Grpc
                || cfg!(feature = "transport-legacy-http") && stream.network().is_legacy_http()
                || has_xhttp_h3
                || has_xhttp_h1
                || has_xhttp_h2_upload;
            if !accepted_network {
                return Err(unsupported("non-raw transport"));
            }
            if stream.address().is_some() || stream.port().is_some() {
                return Err(unsupported("stream address/port override"));
            }
            if stream.network().is_legacy_http()
                && !matches!(
                    body,
                    RawBodyKind::Plain | RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted
                )
            {
                return Err(unsupported(
                    "legacy HTTP requires empty VLESS flow or VLESS encryption",
                ));
            }
            if stream.network() == StreamNetwork::Mkcp
                && !matches!(
                    body,
                    RawBodyKind::Plain | RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted
                )
            {
                return Err(unsupported(
                    "mKCP requires empty VLESS flow or VLESS encryption",
                ));
            }
        }
        #[cfg(feature = "transport-quic")]
        let quic = if let Some(stream) = outbound.stream()
            && let Some(plan) = stream.quic()
        {
            if !matches!(
                body,
                RawBodyKind::Plain | RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted
            ) {
                return Err(unsupported(
                    "QUIC transport requires empty VLESS flow or VLESS encryption",
                ));
            }
            let tls = match stream.security() {
                StreamSecurityPlan::Tls(tls) => tls.raw_client(),
                _ => None,
            }.ok_or(unsupported("QUIC transport requires TLS with a verified server name"))?;
            Some(Arc::new(
                crate::vless_quic::client::Client::prepare_with_quic_limits(
                    plan,
                    tls,
                    quic_general,
                    quic_limits,
                )?,
            ))
        } else { None };
        #[cfg(feature = "transport-quic")]
        let has_quic = quic.is_some();
        #[cfg(not(feature = "transport-quic"))]
        let has_quic = false;
        let uses_quic_udp = has_quic || has_xhttp_h3;
        #[cfg(feature = "transport-xhttp")]
        let xhttp_download = download.map(|leg| {
            use weneed_config_adapter::{NativeXhttpPlan, XhttpHttpVersion as Version};
            let dl_platform = download_platform.unwrap_or_else(|| platform.clone());
            let version = match leg.transport.native() {
                Some(NativeXhttpPlan::Outbound { version, .. }) => Some(version),
                Some(NativeXhttpPlan::Negotiated { .. }) => None,
                _ => return Err(unsupported("download requires a native XHTTP version")),
            };
            let managed_path = has_xhttp_h1 || has_xhttp_h2_upload || has_xhttp_h3;
            let managed = match version {
                Some(Version::H1) if managed_path => Some(DownloadCarrier::Http1(Arc::new(
                    crate::xhttp_h1_outbound::DownloadPlan::prepare(leg)?,
                ))),
                Some(Version::H2) if managed_path => Some(DownloadCarrier::Http2(Arc::new(
                    crate::xhttp_h2_outbound::DownloadPlan::prepare(leg)?,
                ))),
                None if managed_path => Some(DownloadCarrier::Negotiated {
                    h1: Arc::new(crate::xhttp_h1_outbound::DownloadPlan::prepare(leg)?),
                    h2: Arc::new(crate::xhttp_h2_outbound::DownloadPlan::prepare(leg)?),
                }),
                #[cfg(feature = "transport-xhttp-h3")]
                Some(Version::H3) if managed_path => {
                    dl_platform.validate_coverage(&[PlatformNetworkPurpose::VlessQuicUdp])
                        .map_err(VlessRawPrepareError::Platform)?;
                    let client = client.ok_or(VlessRawPrepareError::Configuration("XHTTP/H3 TLS client dependencies required"))?;
                    Some(DownloadCarrier::Http3(Arc::new(crate::xhttp_h3_outbound::DownloadPlan::prepare_with_quic_limits_and_role(
                        leg, client, shared_roots.as_ref(), quic_general, quic_limits, dl_ech_role.clone(),
                    )?)))
                }
                _ => None,
            };
            let separate_server = if let Some(path) = leg.unix_path.as_deref() {
                Some(prepare_unix_physical_server(
                    path,
                    "XHTTP download server.unixPath requires Unix",
                )?)
            } else if leg.shares_main_target {
                None
            } else {
                Some(prepare_physical_endpoint_server(&PhysicalEndpointServerInput {
                    address: &leg.server,
                    port: leg.port,
                    discovery: leg.discovery.as_ref(),
                    dial_options: &leg.dial_options,
                    has_explicit_domain_resolver: leg.has_explicit_domain_resolver,
                    backend: resolution_backend.as_ref(),
                    selector: &selector,
                    platform: &dl_platform,
                    named_resolver: leg.resolver,
                    startup_domain: false,
                    allow_ipv6: proto.allow_ipv6(),
                })?)
            };
            let download_is_unix =
                leg.unix_path.is_some() || (leg.shares_main_target && unix_path.is_some());
            let tcp = version != Some(Version::H3);
            if tcp && !download_is_unix {
                dl_platform.validate_coverage(&[proto.tcp_purpose(matches!(
                    leg.security,
                    StreamSecurityPlan::Reality(_)
                ))])
                .map_err(VlessRawPrepareError::Platform)?;
            }
            let (tls, reality) = match (tcp, &leg.security) {
                (false, _) | (_, StreamSecurityPlan::None) => (None, None),
                (true, StreamSecurityPlan::Tls(plan)) => {
                    let prepared = PreparedTlsClient::prepare_with_roots(
                        plan.raw_client().ok_or(unsupported("download TLS needs a client plan"))?,
                        shared_roots.as_ref(),
                    )?;
                    let prepared = match &dl_ech_role {
                        Some(role) => prepared.with_ech_role(role.clone()),
                        None => prepared,
                    };
                    (Some(prepared), None)
                }
                (true, StreamSecurityPlan::Reality(RealityPlan::Client(plan))) => {
                    let client = client.ok_or(VlessRawPrepareError::Configuration(
                        "Reality client dependencies required",
                    ))?;
                    let connector = RealityClientConnector::from_plan_with_platform_and_alpn(
                        plan,
                        client.client_version(),
                        Arc::clone(client.crypto_provider()),
                        Arc::clone(client.fallback_verifier()),
                        client.reality_deadlines(),
                        dl_platform.clone(),
                        reality_alpn(version == Some(Version::H1)),
                    )
                    .map_err(|_| VlessRawPrepareError::Configuration("invalid Reality client plan"))?;
                    (None, Some(Arc::new(connector)))
                }
                _ => return Err(unsupported("TCP XHTTP download requires plaintext, TLS, or REALITY")),
            };
            // H3 has its own TLS carrier. Only a TCP leg without a TLS
            // client needs the explicit missing-ECH check at reservation.
            let non_tls_ech_gate = match &dl_ech_role {
                Some(crate::ech_client::EchPairRole::DownloadGate(gate)) if tcp && tls.is_none() => Some(gate.clone()),
                _ => None,
            };
            let dl_unix_buffers =
                crate::unix_outbound::UnixDialBuffers::from_dial_options(&leg.dial_options);
            Ok(XhttpDownloadEndpoint {
                separate_server,
                unix_buffers: dl_unix_buffers,
                sources: leg.sources,
                platform: dl_platform,
                tls,
                reality,
                managed,
                non_tls_ech_gate,
            })
        }).transpose()?;
        let (security, reality, tls) = match outbound
            .stream()
            .map(weneed_config_adapter::StreamPlan::security)
        {
            None | Some(StreamSecurityPlan::None) => (VlessRawSecurity::Plain, None, None),
            Some(StreamSecurityPlan::Reality(RealityPlan::Client(plan))) => {
                let client = client.ok_or(VlessRawPrepareError::Configuration(
                    "Reality client dependencies required",
                ))?;
                // Each physical leg has its own carrier. A split download must not
                // change the upload offer, even when the two share a target.
                let fixed_h1 = (has_xhttp_h1 && !has_xhttp_h2_upload)
                    || outbound.stream().is_some_and(|stream| {
                        matches!(
                            stream.network(),
                            StreamNetwork::Ws | StreamNetwork::HttpUpgrade | StreamNetwork::Http1
                        )
                    });
                let is_vision_outbound =
                    matches!(body, RawBodyKind::Vision | RawBodyKind::VisionEncrypted)
                        || matches!(
                            proto,
                            NativeEndpointProto::Trojan(trojan) if trojan.flow() == VlessFlow::Vision
                        );
                let connector = RealityClientConnector::from_plan_with_platform_and_alpn(
                    plan,
                    client.client_version(),
                    Arc::clone(client.crypto_provider()),
                    Arc::clone(client.fallback_verifier()),
                    client.reality_deadlines(),
                    platform.clone(),
                    reality_alpn(fixed_h1),
                )
                .map_err(|_| VlessRawPrepareError::Configuration("invalid Reality client plan"))?
                .with_vision_flow(is_vision_outbound);
                (VlessRawSecurity::Reality, Some(Arc::new(connector)), None)
            }
            Some(StreamSecurityPlan::Tls(plan)) => {
                let allow_vision_or_enc_tls = matches!(
                    proto,
                    NativeEndpointProto::Trojan(trojan) if trojan.flow() == VlessFlow::Vision
                ) && outbound
                    .stream()
                    .is_none_or(|s| s.network() == StreamNetwork::Tcp)
                    || matches!(proto, NativeEndpointProto::Vless(_))
                        && outbound.stream().is_none_or(|s| {
                            s.network() == StreamNetwork::Tcp && s.tcp_header().is_none()
                        });
                let allow_encrypted_transport_tls = matches!(
                    body,
                    RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted
                )
                    && outbound.stream().is_some_and(|s| {
                        matches!(s.network(), StreamNetwork::Xhttp | StreamNetwork::Quic)
                            || s.network().is_legacy_http()
                    });
                if !matches!(body, RawBodyKind::Plain)
                    && !allow_vision_or_enc_tls
                    && !allow_encrypted_transport_tls
                    && outbound.stream().is_none_or(|s| {
                        !matches!(
                            s.network(),
                            StreamNetwork::Ws
                                | StreamNetwork::Grpc
                                | StreamNetwork::HttpUpgrade
                                | StreamNetwork::Mkcp
                        )
                    })
                {
                    return Err(unsupported(
                        "raw TLS requires empty flow and encryption=none",
                    ));
                }
                let tls = if uses_quic_udp {
                    None
                } else {
                    let plan = plan.raw_client()
                        .ok_or(unsupported("raw TLS client configuration required"))?;
                    let prepared = PreparedTlsClient::prepare_with_roots(plan, shared_roots.as_ref())?;
                    if matches!(body, RawBodyKind::Vision | RawBodyKind::VisionEncrypted) {
                        crate::raw_tls_config::mark_client_config_vision(&prepared.config);
                    }
                    #[cfg(feature = "transport-xhttp")]
                    let prepared = match main_ech_role {
                        Some(role) => prepared.with_ech_role(role),
                        None => prepared,
                    };
                    Some(prepared)
                };
                (VlessRawSecurity::Tls, None, tls)
            }
            _ => {
                return Err(unsupported(
                    "only plaintext, client Reality or ordinary TLS",
                ));
            }
        };
        if unix_path.is_some()
            && (uses_quic_udp
                || outbound
                    .stream()
                    .is_some_and(|s| cfg!(feature = "transport-mkcp") && s.mkcp().is_some()))
        {
            return Err(unsupported(
                "unixPath supports TCP-stream transports with none, tls, or reality security only",
            ));
        }
        let purpose = match security {
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            _ if uses_quic_udp => PlatformNetworkPurpose::VlessQuicUdp,
            #[cfg(feature = "transport-mkcp")]
            _ if outbound
                .stream()
                .and_then(weneed_config_adapter::StreamPlan::mkcp)
                .is_some() =>
            {
                PlatformNetworkPurpose::VlessMkcpUdp
            }
            VlessRawSecurity::Plain | VlessRawSecurity::Tls => proto.tcp_purpose(false),
            VlessRawSecurity::Reality => PlatformNetworkPurpose::RealityTcp,
        };
        if unix_path.is_none() || proto.is_trojan() {
            platform
                .validate_coverage(&[purpose])
                .map_err(VlessRawPrepareError::Platform)?;
        }
        let default_scheme_port = if matches!(security, VlessRawSecurity::Plain) {
            80u16
        } else {
            443u16
        };
        let physical_host_string = || {
            proto
                .tcp_address_port()
                .filter(|(_, port)| *port != 0)
                .map_or_else(
                    || "localhost".to_owned(),
                    |(address, port)| {
                        let host = match address {
                            AddressPlan::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
                            AddressPlan::Ip(ip) => ip.to_string(),
                            AddressPlan::Domain(domain) => domain.clone(),
                        };
                        if port == default_scheme_port {
                            host
                        } else {
                            format!("{host}:{port}")
                        }
                    },
                )
        };
        let _ = &physical_host_string;
        #[cfg(feature = "transport-ws")]
        let ws = outbound
            .stream()
            .and_then(weneed_config_adapter::StreamPlan::ws)
            .map(|plan| {
                let physical_host = physical_host_string();
                let host = outbound
                    .stream()
                    .and_then(|stream| match stream.security() {
                        StreamSecurityPlan::Tls(tls) => tls.server_name(),
                        StreamSecurityPlan::Reality(RealityPlan::Client(r)) => Some(r.server_name()),
                        _ => None,
                    })
                    .unwrap_or(&physical_host);
                crate::ws_core::options(plan, host)
            });
        #[cfg(feature = "transport-httpupgrade")]
        let http_upgrade = outbound.stream().and_then(|stream| {
            stream
                .http_upgrade()
                .map(|plan| crate::http_upgrade::Client {
                    plan: plan.clone(),
                    host: plan
                        .host()
                        .or_else(|| match stream.security() {
                            StreamSecurityPlan::Tls(tls) => tls.server_name(),
                            StreamSecurityPlan::Reality(RealityPlan::Client(r)) => Some(r.server_name()),
                            _ => None,
                        })
                        .map_or_else(physical_host_string, str::to_owned),
                })
        });
        let native_sources = proto.physical_sources();
        let (mux_plan, mux_udp_enc, protocol) = match proto {
            NativeEndpointProto::Vless(v) => (
                v.multiplex().copied(),
                Some(v.udp_encoding()),
                RawProtocolRuntime::Vless(
                    VlessOutboundRuntime::from_plan(v)
                        .map_err(|_| VlessRawPrepareError::Configuration("invalid VLESS account"))?,
                ),
            ),
            NativeEndpointProto::Trojan(t) => (
                t.multiplex().copied(),
                None,
                RawProtocolRuntime::Trojan(NativeTrojanOutboundState {
                    password_sha224_hex: *t.password_sha224_hex(),
                    vision_sync_marker: *t.vision_sync_marker(),
                    flow: t.flow(),
                    vision_padding: crate::trojan_accounts::vision_padding_params(t.vision_padding()),
                    shadowsocks: t.shadowsocks().cloned(),
                    tcp_relay: t.tcp_relay(),
                    #[cfg(feature = "tun-tcp")]
                    udp_relay: t.udp_relay(),
                }),
            ),
            NativeEndpointProto::Shadowsocks(s) => (
                s.multiplex().copied(),
                None,
                RawProtocolRuntime::Shadowsocks(NativeShadowsocksOutboundState {
                    plan: s.clone(),
                    response_bloom: Arc::new(
                        crate::shadowsocks_replay::PingPongBloomFilter::new_client(),
                    ),
                }),
            ),
            NativeEndpointProto::Vmess(v) => (
                v.multiplex().copied(),
                Some(v.udp_encoding()),
                RawProtocolRuntime::Vmess(Arc::new(NativeVmessCarrier::from_plan(v))),
            ),
        };
        let endpoint = Self {
            server,
            unix_buffers,
            legacy_source,
            native_sources,
            security,
            body,
            reality,
            tls,
            #[cfg(feature = "transport-mkcp")]
            mkcp: outbound
                .stream()
                .and_then(weneed_config_adapter::StreamPlan::mkcp)
                .map(crate::mkcp::Options::from_plan),
            #[cfg(feature = "transport-mkcp")]
            mkcp_driver: None,
            #[cfg(feature = "transport-quic")]
            quic,
            #[cfg(feature = "transport-xhttp-h3")]
            xhttp_h3,
            #[cfg(feature = "transport-xhttp")]
            xhttp_h2_upload,
            #[cfg(feature = "transport-xhttp")]
            xhttp_tcp_registry: None,
            #[cfg(feature = "transport-xhttp")]
            xhttp_h1,
            #[cfg(feature = "transport-xhttp")]
            xhttp_h1_packet,
            #[cfg(feature = "transport-xhttp")]
            xhttp_download,
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            quic_registry: None,
            #[cfg(feature = "transport-grpc")]
            grpc: None,
            #[cfg(feature = "transport-ws")]
            ws,
            #[cfg(feature = "transport-httpupgrade")]
            http_upgrade,
            tcp_header: outbound
                .stream()
                .and_then(weneed_config_adapter::StreamPlan::tcp_header)
                .cloned()
                .map(Arc::new),
            #[cfg(feature = "transport-legacy-http")]
            legacy_http: outbound.stream().and_then(|stream| {
                stream
                    .legacy_http()
                    .map(|plan| (stream.network(), Arc::new(plan.clone())))
            }),
            protocol,
            ntp_clock: None,
            platform,
            counters,
            mux_pool: None,
            xudp_mux_pool: None,
        };
        #[cfg(any(feature = "transport-grpc", feature = "experimental-vless-raw-async"))]
        let mut endpoint = endpoint;
        #[cfg(feature = "transport-grpc")]
        if let Some(plan) = outbound
            .stream()
            .and_then(weneed_config_adapter::StreamPlan::grpc)
        {
            let host = proto.tcp_address_port().map_or_else(
                String::new,
                |(address, port)| match address {
                    AddressPlan::Ip(ip) => format!("{ip}:{port}"),
                    AddressPlan::Domain(domain) => format!("{domain}:{port}"),
                },
            );
            let is_unix = unix_path.is_some();
            let options = crate::grpc_client::GrpcClientOptions::from_plan(
                plan,
                &grpc_default_authority(outbound, &host),
                security != VlessRawSecurity::Plain,
            );
            let physical = endpoint.clone();
            let connector: crate::grpc_client::GrpcConnector = Arc::new(move |deadline, cancel| {
                let physical = physical.clone();
                Box::pin(async move {
                    let facts = Arc::new(RawSessionFacts::new());
                    let io = physical
                        .connect(deadline, &cancel, &facts, None)
                        .await
                        .map_err(io::Error::other)?;
                    debug_assert!(
                        is_unix || io.network_lease().is_some(),
                        "raw parent connections carry an instance network lease"
                    );
                    let alpn = io.negotiated_alpn();
                    if !crate::grpc_policy::grpc_carrier_alpn_is_compatible(physical.security, alpn)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "gRPC carrier selected an incompatible ALPN",
                        ));
                    }
                    Ok((io, facts))
                })
            });
            let mut pool = crate::grpc_client::GrpcClientPool::new_with_authority(
                options,
                crate::GrpcCorePolicy::strict(),
                connector,
                endpoint.platform.network_authority().clone(),
            );
            pool.configure_native_pool(plan);
            endpoint.grpc = Some(pool);
        }
        if let NativeEndpointProto::Vmess(native) = proto {
            endpoint.init_mux_pool_vmess(native);
        } else if let NativeEndpointProto::Trojan(native) = proto {
            endpoint.init_trojan_mux_pool(native);
        } else if let Some(plan) = mux_plan.filter(|m| m.enabled) {
            endpoint.init_mux_pool_parts(plan, mux_udp_enc);
        }
        Ok(endpoint)
    }

}
