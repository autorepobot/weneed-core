// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Protocol selection and the ordinary physical TCP seam shared by native raw
//! VLESS and `VMess`. Protocol sessions remain dispatch-local.
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use weneed_config_adapter::OutboundHandlerPlan;
use weneed_routing_core::AddressSelector;

use crate::vless_raw_native::{RawEndpoint, VlessRawPrepareError, WsDomainResolutionMode};
use crate::vless_raw_state::RawCounters;
use crate::vmess_raw_native::{VmessRawEndpoint, VmessRawPrepareError};
use crate::{CoreVlessClientConfig, PlatformNetwork};

#[derive(Clone)]
pub(crate) enum RawNativeEndpoint {
    Vless(Box<RawEndpoint>),
    Vmess(Box<VmessRawEndpoint>),
    Trojan(Box<crate::trojan_raw_native::TrojanEndpoint>),
    #[cfg(feature = "transport-anytls")]
    AnyTls(Box<crate::anytls_native::AnyTlsEndpoint>),
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2(Box<crate::hysteria2::Hysteria2OutboundEndpoint>),
    #[cfg(feature = "transport-tuic")]
    Tuic(Box<crate::tuic::TuicOutboundEndpoint>),
    Http(Box<crate::proxy_outbound::HttpOutboundEndpoint>),
    Socks(Box<crate::proxy_outbound::SocksOutboundEndpoint>),
    VlessReverse(Box<crate::vless_reverse::PortalOutboundEndpoint>),
    Wireguard(Arc<crate::wireguard::WireguardEndpointRuntime>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RawNativePrepareError {
    Unsupported(&'static str),
    Vless(VlessRawPrepareError),
    Vmess(VmessRawPrepareError),
}

pub(crate) struct RawNativePrepareInputs<'a> {
    pub(crate) platform: PlatformNetwork,
    pub(crate) download_platform: Option<PlatformNetwork>,
    pub(crate) client: Option<&'a CoreVlessClientConfig>,
    pub(crate) counters: Arc<RawCounters>,
    pub(crate) resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
    pub(crate) selector: Arc<dyn AddressSelector>,
    pub(crate) ws_domain_mode: WsDomainResolutionMode,
    pub(crate) quic_general: weneed_config_adapter::NativeQuicGeneralPlan,
    pub(crate) quic_limits: weneed_config_adapter::GeneralQuicLimits,
}

impl RawNativeEndpoint {
    pub(crate) fn set_ntp_clock(&mut self, clock: Option<Arc<crate::ntp_sync::NtpClock>>) {
        match self {
            Self::Vless(endpoint) => endpoint.set_ntp_clock(clock),
            Self::Vmess(endpoint) => endpoint.set_ntp_clock(clock),
            #[cfg(feature = "transport-anytls")]
            Self::AnyTls(endpoint) => endpoint.set_ntp_clock(clock),
            #[cfg(feature = "transport-hysteria2")]
            Self::Hysteria2(endpoint) => endpoint.set_ntp_clock(clock),
            #[cfg(feature = "transport-tuic")]
            Self::Tuic(endpoint) => endpoint.set_ntp_clock(clock),
            _ => {
                let _ = clock;
            }
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "exhaustive protocol dispatch mapping each OutboundProtocolPlan variant to its native endpoint builder"
    )]
    pub(crate) fn prepare(
        outbound: &OutboundHandlerPlan,
        inputs: RawNativePrepareInputs<'_>,
    ) -> Result<Self, RawNativePrepareError> {
        fn to_raw_ctx(
            i: RawNativePrepareInputs<'_>,
        ) -> crate::vless_raw_native::RawEndpointPrepareContext<'_> {
            crate::vless_raw_native::RawEndpointPrepareContext {
                platform: i.platform,
                download_platform: i.download_platform,
                client: i.client,
                counters: i.counters,
                resolution_backend: i.resolution_backend,
                selector: i.selector,
                ws_domain_mode: i.ws_domain_mode,
                quic_general: i.quic_general,
                quic_limits: i.quic_limits,
            }
        }
        crate::protocols_runtime_bridge::ensure_protocols_runtime_hooks_installed();
        match outbound.protocol() {
            weneed_config_adapter::OutboundProtocolPlan::Vless(_) => {
                RawEndpoint::prepare_with_context(outbound, to_raw_ctx(inputs))
                    .map(|ep| Self::Vless(Box::new(ep)))
                    .map_err(RawNativePrepareError::Vless)
            }
            weneed_config_adapter::OutboundProtocolPlan::Trojan(trojan)
                if trojan.native().is_some() =>
            {
                RawEndpoint::prepare_native_trojan_with_context(
                    outbound,
                    trojan,
                    to_raw_ctx(inputs),
                )
                .map(|ep| Self::Vless(Box::new(ep)))
                .map_err(RawNativePrepareError::Vless)
            }
            weneed_config_adapter::OutboundProtocolPlan::Vmess(vmess) if vmess.native().is_some() => {
                RawEndpoint::prepare_with_context(outbound, to_raw_ctx(inputs))
                    .map(|ep| Self::Vless(Box::new(ep)))
                    .map_err(RawNativePrepareError::Vless)
            }
            weneed_config_adapter::OutboundProtocolPlan::Shadowsocks(ss) => {
                RawEndpoint::prepare_native_shadowsocks_with_context(
                    outbound,
                    ss,
                    to_raw_ctx(inputs),
                )
                .map(|ep| Self::Vless(Box::new(ep)))
                .map_err(RawNativePrepareError::Vless)
            }
            weneed_config_adapter::OutboundProtocolPlan::Vmess(_) => VmessRawEndpoint::prepare(
                outbound,
                inputs.platform,
                inputs.counters,
                inputs.resolution_backend,
                inputs.selector,
            )
            .map(|ep| Self::Vmess(Box::new(ep)))
            .map_err(RawNativePrepareError::Vmess),
            #[cfg(feature = "transport-anytls")]
            weneed_config_adapter::OutboundProtocolPlan::AnyTls(_) => {
                crate::anytls_native::AnyTlsEndpoint::prepare(
                    outbound,
                    inputs.platform,
                    inputs.client,
                    inputs.counters,
                    inputs.resolution_backend,
                    inputs.selector,
                )
                .map(|ep| Self::AnyTls(Box::new(ep)))
                .map_err(RawNativePrepareError::Vless)
            }
            #[cfg(feature = "transport-hysteria2")]
            weneed_config_adapter::OutboundProtocolPlan::Hysteria2(plan) => {
                crate::hysteria2::Hysteria2OutboundEndpoint::prepare_with_dial(
                    plan,
                    Some(outbound.dial_options()),
                    inputs.platform,
                    inputs.client,
                    inputs.counters,
                    inputs.resolution_backend,
                    inputs.selector,
                    inputs.quic_general,
                    inputs.quic_limits,
                )
                .map(|ep| Self::Hysteria2(Box::new(ep)))
                .map_err(RawNativePrepareError::Vless)
            }
            #[cfg(feature = "transport-tuic")]
            weneed_config_adapter::OutboundProtocolPlan::Tuic(plan) => {
                crate::tuic::TuicOutboundEndpoint::prepare_with_dial(
                    plan,
                    Some(outbound.dial_options()),
                    inputs.platform,
                    inputs.counters,
                    inputs.resolution_backend,
                    inputs.selector,
                    inputs.quic_general,
                    inputs.quic_limits,
                )
                .map(|ep| Self::Tuic(Box::new(ep)))
                .map_err(RawNativePrepareError::Vless)
            }
            weneed_config_adapter::OutboundProtocolPlan::Http(_) => {
                crate::proxy_outbound::HttpOutboundEndpoint::prepare(
                    outbound,
                    inputs.platform,
                    inputs.client,
                    inputs.counters,
                    inputs.resolution_backend,
                    inputs.selector,
                )
                .map(|ep| Self::Http(Box::new(ep)))
                .map_err(RawNativePrepareError::Vless)
            }
            weneed_config_adapter::OutboundProtocolPlan::Socks(_) => {
                crate::proxy_outbound::SocksOutboundEndpoint::prepare(
                    outbound,
                    inputs.platform,
                    inputs.client,
                    inputs.counters,
                    inputs.resolution_backend,
                    inputs.selector,
                )
                .map(|ep| Self::Socks(Box::new(ep)))
                .map_err(RawNativePrepareError::Vless)
            }
            weneed_config_adapter::OutboundProtocolPlan::VlessReverse(rev) => Ok(
                Self::VlessReverse(Box::new(
                    crate::vless_reverse::PortalOutboundEndpoint::prepare(outbound.tag(), rev),
                )),
            ),
            _ => Err(RawNativePrepareError::Unsupported(
                "native raw endpoint requires VLESS, VMess, AnyTLS, Hysteria 2, HTTP, SOCKS, or vlessReverse",
            )),
        }
    }

    pub(crate) fn startup_physical_address_slot(&self) -> Option<Arc<OnceLock<SocketAddr>>> {
        match self {
            Self::Vless(endpoint) => endpoint.startup_physical_address_slot(),
            _ => None,
        }
    }

    #[cfg(feature = "transport-grpc")]
    pub(crate) fn grpc_mut(&mut self) -> Option<&mut crate::grpc_client::GrpcClientPool> {
        match self {
            Self::Vless(endpoint) => endpoint.grpc.as_mut(),
            _ => None,
        }
    }
}

pub(crate) use weneed_protocols::plain_tcp::connect_plain_tcp_platform_candidates;
