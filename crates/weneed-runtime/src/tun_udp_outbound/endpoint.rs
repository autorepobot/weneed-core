// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! UDP operations derived from prepared carriers. No additional physical dial is
//! allowed when an endpoint is unavailable or a relay is disabled.

use std::sync::Arc;

use weneed_config_adapter::{
    OutboundHandlerPlan, OutboundProtocolPlan, VlessFlow, VlessUdpEncoding,
};

use crate::raw_native::{EndpointTransport, RawNativeEndpoint};
use crate::vless_raw_native::RawEndpoint;

pub(super) enum Endpoint {
    Direct,
    Blackhole,
    Trojan {
        endpoint: Arc<RawEndpoint>,
        tag: Box<str>,
    },
    Shadowsocks {
        endpoint: Arc<RawEndpoint>,
    },
    Socks(Arc<crate::proxy_outbound::SocksOutboundEndpoint>),
    #[cfg(feature = "transport-anytls")]
    AnyTls(Arc<crate::anytls_native::AnyTlsEndpoint>),
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2(Arc<crate::hysteria2::Hysteria2OutboundEndpoint>),
    #[cfg(feature = "transport-tuic")]
    Tuic(Arc<crate::tuic::TuicOutboundEndpoint>),
    VlessReverse(Arc<crate::vless_reverse::PortalOutboundEndpoint>),
    Mux(Arc<crate::outbound_mux_pool::OutboundMuxPool>),
    Vmess {
        endpoint: Arc<RawEndpoint>,
        packet_addr: bool,
    },
    Vless {
        endpoint: Arc<RawEndpoint>,
        packet_addr: bool,
    },
    Wireguard {
        endpoint: Arc<crate::wireguard::WireguardEndpointRuntime>,
        udp_relay: bool,
    },
    Unsupported,
}

impl Endpoint {
    pub(super) fn prepare(
        outbound: &OutboundHandlerPlan,
        prepared: Option<&RawNativeEndpoint>,
    ) -> Self {
        match outbound.protocol() {
            OutboundProtocolPlan::Freedom(_) => return Self::Direct,
            OutboundProtocolPlan::Blackhole => return Self::Blackhole,
            _ => {}
        }
        let Some(prepared) = prepared else {
            return Self::Unsupported;
        };
        let capabilities = prepared.relay_capabilities();
        match prepared.transport() {
            // An ICMP echo uses the tunnel directly, even when the endpoint
            // does not admit application UDP associations.
            EndpointTransport::Wireguard(ep) => {
                if !capabilities.icmp && !capabilities.udp {
                    return Self::Unsupported;
                }
                Self::Wireguard {
                    endpoint: Arc::clone(ep),
                    udp_relay: capabilities.udp,
                }
            }
            _ if !capabilities.udp => Self::Unsupported,
            EndpointTransport::Stream(endpoint) => Self::from_carrier(outbound, endpoint),
            #[cfg(feature = "transport-anytls")]
            EndpointTransport::AnyTls(ep) => Self::AnyTls(Arc::clone(ep)),
            #[cfg(feature = "transport-hysteria2")]
            EndpointTransport::Hysteria2(ep) => Self::Hysteria2(Arc::clone(ep)),
            #[cfg(feature = "transport-tuic")]
            EndpointTransport::Tuic(ep) => Self::Tuic(Arc::clone(ep)),
            EndpointTransport::Socks(ep) => Self::Socks(Arc::clone(ep)),
            EndpointTransport::VlessReverse(ep) => Self::VlessReverse(Arc::clone(ep)),
            EndpointTransport::Http(_) => Self::Unsupported,
        }
    }

    fn from_carrier(outbound: &OutboundHandlerPlan, endpoint: &Arc<RawEndpoint>) -> Self {
        if let Some(pool) = endpoint.udp_mux_pool() {
            return crate::protocols_runtime_bridge::downcast_mux_pool(pool)
                .map_or(Self::Unsupported, Self::Mux);
        }
        let endpoint = Arc::clone(endpoint);
        match outbound.protocol() {
            OutboundProtocolPlan::Trojan(plan) if plan.flow() != VlessFlow::Vision => {
                Self::Trojan {
                    endpoint,
                    tag: outbound.tag().into(),
                }
            }
            OutboundProtocolPlan::Shadowsocks(_) => Self::Shadowsocks { endpoint },
            OutboundProtocolPlan::Vless(plan) => Self::Vless {
                endpoint,
                packet_addr: plan.udp_encoding() == VlessUdpEncoding::PacketAddr,
            },
            OutboundProtocolPlan::Vmess(plan) => Self::Vmess {
                endpoint,
                packet_addr: plan.udp_encoding() == VlessUdpEncoding::PacketAddr,
            },
            _ => Self::Unsupported,
        }
    }

    /// Eligibility only. Mapping, filtering, account and association policies
    /// can still require isolation for a particular request.
    pub(super) const fn multi_target_candidate(&self) -> bool {
        match self {
            Self::Direct | Self::Blackhole | Self::VlessReverse(_) | Self::Unsupported => false,
            Self::Vless { packet_addr, .. } | Self::Vmess { packet_addr, .. } => *packet_addr,
            Self::Wireguard { udp_relay, .. } => *udp_relay,
            Self::Trojan { .. } | Self::Shadowsocks { .. } | Self::Socks(_) | Self::Mux(_) => true,
            #[cfg(feature = "transport-anytls")]
            Self::AnyTls(_) => true,
            #[cfg(feature = "transport-hysteria2")]
            Self::Hysteria2(_) => true,
            #[cfg(feature = "transport-tuic")]
            Self::Tuic(_) => true,
        }
    }
}
