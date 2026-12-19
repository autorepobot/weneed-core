// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Preparation and dispatch for protocol-owned outbound endpoints.
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use weneed_config_adapter::{OutboundHandlerPlan, OutboundProtocolPlan};

use crate::vless_raw_native::{RawEndpoint, RawEndpointPrepareContext, VlessRawPrepareError};

mod adapter;
mod clients;
mod resources;
mod stream;

#[cfg(feature = "udp-relay")]
pub(crate) use adapter::DatagramAdapter;
pub(crate) use adapter::RelayRequest;
pub(crate) use resources::RelayOwners;
#[cfg(test)]
mod tests;
pub(crate) use stream::{OpenPurpose, StreamOpenError, StreamRequest};

pub(crate) fn raw_physical_target(
    outbound: &OutboundHandlerPlan,
) -> Option<(
    &weneed_config_adapter::AddressPlan,
    u16,
    Option<weneed_routing_core::DnsResolverId>,
)> {
    let server = outbound.protocol().stream_server()?;
    let (address, port) = server.endpoint.network()?;
    Some((address, port, server.resolver))
}

#[derive(Clone)]
pub(crate) struct RawNativeEndpoint {
    descriptor: weneed_config_adapter::OutboundDescriptor,
    transport: EndpointTransport,
}

#[derive(Clone)]
pub(crate) enum EndpointTransport {
    Stream(Arc<RawEndpoint>),
    Relay(adapter::Binding),
    Wireguard(Arc<crate::wireguard::WireguardEndpointRuntime>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RawNativePrepareError {
    Unsupported(&'static str),
    Transport(VlessRawPrepareError),
}

#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
fn quic_context<'a>(
    outbound: &'a OutboundHandlerPlan,
    inputs: RawEndpointPrepareContext<'_>,
) -> weneed_protocols::quic_endpoint::QuicEndpointPrepareContext<'a> {
    weneed_protocols::quic_endpoint::QuicEndpointPrepareContext {
        dial_options: Some(outbound.dial_options()),
        platform: inputs.platform,
        counters: inputs.counters,
        resolution_backend: inputs.resolution_backend,
        selector: inputs.selector,
        general_quic: inputs.quic_general,
        quic_limits: inputs.quic_limits,
    }
}

impl RawNativeEndpoint {
    pub(crate) fn wireguard(
        outbound: &OutboundHandlerPlan,
        runtime: Arc<crate::wireguard::WireguardEndpointRuntime>,
    ) -> Self {
        Self {
            descriptor: outbound.protocol().descriptor(),
            transport: EndpointTransport::Wireguard(runtime),
        }
    }

    pub(crate) const fn transport(&self) -> &EndpointTransport {
        &self.transport
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) const fn relay_capabilities(&self) -> weneed_config_adapter::RelayCapabilities {
        self.descriptor.capabilities
    }

    pub(crate) fn prepare(
        outbound: &OutboundHandlerPlan,
        inputs: RawEndpointPrepareContext<'_>,
        registration: Option<(&mut RelayOwners, usize)>,
    ) -> Result<Self, RawNativePrepareError> {
        crate::protocols_runtime_bridge::ensure_protocols_runtime_hooks_installed();
        let descriptor = outbound.protocol().descriptor();
        #[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
        let clock = inputs
            .runtime
            .as_ref()
            .map(|owner| Arc::clone(owner.ntp_clock));
        let transport = match outbound.protocol() {
            OutboundProtocolPlan::Vless(_)
            | OutboundProtocolPlan::Trojan(_)
            | OutboundProtocolPlan::Vmess(_)
            | OutboundProtocolPlan::Shadowsocks(_) => RawEndpoint::prepare(outbound, inputs)
                .map(|ep| EndpointTransport::Stream(Arc::new(ep)))
                .map_err(RawNativePrepareError::Transport),
            #[cfg(feature = "transport-anytls")]
            OutboundProtocolPlan::AnyTls(_) => {
                let endpoint = crate::anytls_native::AnyTlsEndpoint::prepare(outbound, inputs)
                    .map_err(RawNativePrepareError::Transport)?;
                if let Some((owners, index)) = registration {
                    owners.anytls.register(index, endpoint.client());
                }
                Ok(EndpointTransport::Relay(adapter::Binding::new(endpoint)))
            }
            #[cfg(feature = "transport-hysteria2")]
            OutboundProtocolPlan::Hysteria2(plan) => {
                let endpoint = crate::hysteria2::Hysteria2OutboundEndpoint::prepare(
                    plan,
                    quic_context(outbound, inputs),
                )
                .map_err(RawNativePrepareError::Transport)?;
                endpoint.set_ntp_clock(clock);
                if let Some((owners, _)) = registration {
                    endpoint.register_pool(&mut owners.quic).map_err(RawNativePrepareError::Transport)?;
                    owners.pending_dispatchers.push(endpoint.clone());
                }
                Ok(EndpointTransport::Relay(adapter::Binding::new(endpoint)))
            }
            #[cfg(feature = "transport-tuic")]
            OutboundProtocolPlan::Tuic(plan) => {
                let endpoint = crate::tuic::TuicOutboundEndpoint::prepare(
                    plan,
                    quic_context(outbound, inputs),
                )
                .map_err(RawNativePrepareError::Transport)?;
                endpoint.set_ntp_clock(clock);
                if let Some((owners, _)) = registration {
                    endpoint.register_pool(&mut owners.quic).map_err(RawNativePrepareError::Transport)?;
                }
                Ok(EndpointTransport::Relay(adapter::Binding::new(endpoint)))
            }
            #[cfg(feature = "transport-nowhere")]
            OutboundProtocolPlan::Nowhere(plan) => {
                let endpoint = weneed_protocols::nowhere::Vector::prepare(outbound, plan, inputs)
                    .map_err(RawNativePrepareError::Transport)?;
                #[cfg(feature = "quic")]
                if let Some((owners, _)) = registration {
                    endpoint
                        .register_pool(&mut owners.quic)
                        .map_err(RawNativePrepareError::Transport)?;
                }
                #[cfg(not(feature = "quic"))]
                let _ = registration;
                Ok(EndpointTransport::Relay(adapter::Binding::new(endpoint)))
            }
            OutboundProtocolPlan::Http(_) => {
                let endpoint = crate::proxy_outbound::HttpOutboundEndpoint::prepare(
                    outbound,
                    inputs.platform,
                    inputs.client,
                    inputs.counters,
                    inputs.resolution_backend,
                    inputs.selector,
                )
                .map_err(RawNativePrepareError::Transport)?;
                if let Some((owners, _)) = registration {
                    owners.http.push(endpoint.clone());
                }
                Ok(EndpointTransport::Relay(adapter::Binding::new(endpoint)))
            }
            OutboundProtocolPlan::Socks(_) => {
                crate::proxy_outbound::SocksOutboundEndpoint::prepare(
                    outbound,
                    inputs.platform,
                    inputs.client,
                    inputs.counters,
                    inputs.resolution_backend,
                    inputs.selector,
                )
                .map(|ep| EndpointTransport::Relay(adapter::Binding::new(ep)))
                .map_err(RawNativePrepareError::Transport)
            }
            OutboundProtocolPlan::VlessReverse(rev) => {
                let endpoint =
                    crate::vless_reverse::PortalOutboundEndpoint::prepare(outbound.tag(), rev);
                if let Some((owners, _)) = registration {
                    owners.vless_reverse.push(endpoint.clone());
                }
                Ok(EndpointTransport::Relay(adapter::Binding::new(endpoint)))
            }
            #[cfg(not(feature = "transport-anytls"))]
            OutboundProtocolPlan::AnyTls(_) => {
                Err(RawNativePrepareError::Unsupported("AnyTLS disabled"))
            }
            #[cfg(not(feature = "transport-hysteria2"))]
            OutboundProtocolPlan::Hysteria2(_) => {
                Err(RawNativePrepareError::Unsupported("Hysteria2 disabled"))
            }
            #[cfg(not(feature = "transport-tuic"))]
            OutboundProtocolPlan::Tuic(_) => {
                Err(RawNativePrepareError::Unsupported("TUIC disabled"))
            }
            #[cfg(not(feature = "transport-nowhere"))]
            OutboundProtocolPlan::Nowhere(_) => {
                Err(RawNativePrepareError::Unsupported("Nowhere disabled"))
            }
            #[cfg(feature = "transport-nowhere")]
            OutboundProtocolPlan::NowhereEgress(plan) => {
                let endpoint_index = registration.as_ref().map_or(0, |(_, idx)| *idx);
                let endpoint = weneed_protocols::nowhere::PortalEgressOutbound::new(
                    outbound.tag(),
                    endpoint_index,
                    plan,
                    Arc::clone(&inputs.counters),
                );
                if let Some((owners, _)) = registration {
                    owners.nowhere_egress.push(endpoint.clone());
                }
                Ok(EndpointTransport::Relay(adapter::Binding::new(endpoint)))
            }
            #[cfg(not(feature = "transport-nowhere"))]
            OutboundProtocolPlan::NowhereEgress(_) => {
                Err(RawNativePrepareError::Unsupported("Nowhere disabled"))
            }
            OutboundProtocolPlan::Blackhole
            | OutboundProtocolPlan::Freedom(_)
            | OutboundProtocolPlan::Wireguard(_)
            | OutboundProtocolPlan::Group(_) => Err(RawNativePrepareError::Unsupported(
                "outbound uses a dedicated route or network endpoint",
            )),
        }?;
        Self::bind(descriptor, transport)
    }

    fn bind(
        descriptor: weneed_config_adapter::OutboundDescriptor,
        transport: EndpointTransport,
    ) -> Result<Self, RawNativePrepareError> {
        if descriptor.capabilities.icmp && matches!(&transport, EndpointTransport::Relay(_)) {
            return Err(RawNativePrepareError::Unsupported(
                "ICMP capability requires a network endpoint",
            ));
        }
        #[cfg(feature = "udp-relay")]
        let transport = match transport {
            EndpointTransport::Relay(mut binding) => {
                if !descriptor.capabilities.udp {
                    binding.datagrams = None;
                } else if binding.datagrams.is_none() {
                    return Err(RawNativePrepareError::Unsupported(
                        "UDP capability requires a datagram adapter",
                    ));
                }
                EndpointTransport::Relay(binding)
            }
            other => other,
        };
        Ok(Self {
            descriptor,
            transport,
        })
    }

    pub(crate) fn wireguard_runtime(
        &self,
    ) -> Option<&Arc<crate::wireguard::WireguardEndpointRuntime>> {
        match &self.transport {
            EndpointTransport::Wireguard(endpoint) => Some(endpoint),
            _ => None,
        }
    }

    pub(crate) fn startup_physical_address_slot(&self) -> Option<Arc<OnceLock<SocketAddr>>> {
        match &self.transport {
            EndpointTransport::Stream(endpoint) => endpoint.startup_physical_address_slot(),
            _ => None,
        }
    }

    #[cfg(feature = "transport-grpc")]
    pub(crate) fn grpc_mut(&mut self) -> Option<&mut crate::grpc_client::GrpcClientPool> {
        match &mut self.transport {
            EndpointTransport::Stream(endpoint) => Arc::make_mut(endpoint).grpc_pool_mut(),
            _ => None,
        }
    }
}
