// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stream protocol choices and their constraints on the underlying transport.

use super::types::{
    NativeShadowsocksOutboundState, NativeTrojanOutboundState, NativeVmessCarrier,
    RawProtocolRuntime, VlessRawPrepareError,
};
use crate::PlatformNetworkPurpose;
use weneed_stream_transport::vless::VlessOutboundRuntime;
use crate::vless_raw_body::RawBodyKind;
use std::sync::Arc;
use weneed_config_adapter::{
    NativeVmessOutboundPlan, OutboundHandlerPlan, OutboundProtocolPlan, StreamNetwork, StreamPlan,
    StreamSecurityPlan, VlessFlow, VlessOutboundEncryptionPlan,
};

#[cfg(feature = "transport-xhttp")]
pub(crate) fn supports_xhttp_upload(outbound: &OutboundHandlerPlan) -> bool {
    match outbound.protocol() {
        OutboundProtocolPlan::Vless(vless) => {
            vless.user().flow() == VlessFlow::None
                || (vless.user().flow() == VlessFlow::Vision
                    && !matches!(vless.user().encryption(), VlessOutboundEncryptionPlan::None))
        }
        OutboundProtocolPlan::Trojan(_)
        | OutboundProtocolPlan::Vmess(_)
        | OutboundProtocolPlan::Shadowsocks(_) => true,
        _ => false,
    }
}

#[derive(Clone, Copy)]
pub(super) enum NativeEndpointProto<'a> {
    Vless(&'a weneed_config_adapter::VlessOutboundPlan),
    Trojan(&'a weneed_config_adapter::NativeTrojanOutboundPlan),
    Vmess(&'a NativeVmessOutboundPlan),
    Shadowsocks(&'a weneed_config_adapter::NativeShadowsocksOutboundPlan),
}

impl NativeEndpointProto<'_> {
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

impl<'a> NativeEndpointProto<'a> {
    pub(super) fn parse(outbound: &'a OutboundHandlerPlan) -> Result<Self, VlessRawPrepareError> {
        let unsupported = VlessRawPrepareError::Unsupported;
        if outbound
            .mux()
            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
        {
            let reason = match outbound.protocol() {
                OutboundProtocolPlan::Shadowsocks(_) => {
                    "Shadowsocks uses settings.multiplex, not outbound.mux"
                }
                _ => "mux",
            };
            return Err(unsupported(reason));
        }
        let protocol = match outbound.protocol() {
            OutboundProtocolPlan::Vless(plan) => {
                if plan.user().flow() == VlessFlow::VisionUdp443 {
                    return Err(unsupported("vision-u443"));
                }
                NativeEndpointProto::Vless(plan)
            }
            OutboundProtocolPlan::Trojan(plan) => NativeEndpointProto::Trojan(plan),
            OutboundProtocolPlan::Vmess(plan) => NativeEndpointProto::Vmess(plan),
            OutboundProtocolPlan::Shadowsocks(plan) => NativeEndpointProto::Shadowsocks(plan),
            _ => return Err(unsupported("unsupported stream protocol")),
        };
        Ok(protocol)
    }

    pub(super) fn body(self) -> Result<RawBodyKind, VlessRawPrepareError> {
        let unsupported = VlessRawPrepareError::Unsupported;
        let body = match self {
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
        Ok(body)
    }

    pub(super) fn validate(
        self,
        body: RawBodyKind,
        stream: &StreamPlan,
    ) -> Result<(), VlessRawPrepareError> {
        let unsupported = VlessRawPrepareError::Unsupported;
        if stream.address().is_some() || stream.port().is_some() {
            return Err(unsupported("stream address/port override"));
        }
        if matches!(body, RawBodyKind::Plain) {
            return Ok(());
        }
        let network = stream.network();
        if matches!(body, RawBodyKind::Vision) {
            let reason = match network {
                StreamNetwork::Http1 | StreamNetwork::H2 => {
                    Some("legacy HTTP requires empty VLESS flow or VLESS encryption")
                }
                StreamNetwork::Mkcp => Some("mKCP requires empty VLESS flow or VLESS encryption"),
                StreamNetwork::Quic => {
                    Some("QUIC transport requires empty VLESS flow or VLESS encryption")
                }
                StreamNetwork::Xhttp => Some("XHTTP requires empty VLESS flow or VLESS encryption"),
                _ => None,
            };
            if let Some(reason) = reason {
                return Err(unsupported(reason));
            }
        }
        if matches!(stream.security(), StreamSecurityPlan::Tls(_))
            && network == StreamNetwork::Tcp
            && matches!(self, Self::Vless(_))
            && stream.tcp_header().is_some()
        {
            return Err(unsupported(
                "raw TLS requires empty flow and encryption=none",
            ));
        }
        Ok(())
    }

    pub(super) fn build(self) -> Result<RawProtocolRuntime, VlessRawPrepareError> {
        let protocol = match self {
            NativeEndpointProto::Vless(v) => RawProtocolRuntime::Vless(
                VlessOutboundRuntime::from_plan(v)
                    .map_err(|_| VlessRawPrepareError::Configuration("invalid VLESS account"))?,
            ),
            NativeEndpointProto::Trojan(t) => {
                RawProtocolRuntime::Trojan(NativeTrojanOutboundState {
                    password_sha224_hex: *t.password_sha224_hex(),
                    vision_sync_marker: *t.vision_sync_marker(),
                    flow: t.flow(),
                    vision_padding: crate::trojan_accounts::vision_padding_params(
                        t.vision_padding(),
                    ),
                    shadowsocks: t.shadowsocks().cloned(),
                    tcp_relay: t.tcp_relay(),
                    #[cfg(feature = "udp-relay")]
                    udp_relay: t.udp_relay(),
                })
            }
            NativeEndpointProto::Shadowsocks(s) => {
                RawProtocolRuntime::Shadowsocks(NativeShadowsocksOutboundState {
                    plan: s.clone(),
                    response_bloom: Arc::new(
                        crate::shadowsocks_replay::PingPongBloomFilter::new_client(),
                    ),
                })
            }
            NativeEndpointProto::Vmess(v) => {
                RawProtocolRuntime::Vmess(Arc::new(NativeVmessCarrier::from_plan(v)))
            }
        };
        Ok(protocol)
    }
}

impl RawProtocolRuntime {
    pub(super) const fn label(&self) -> &'static str {
        match self {
            RawProtocolRuntime::Vless(_) => "vless",
            RawProtocolRuntime::Trojan(_) => "trojan",
            RawProtocolRuntime::Vmess(_) => "vmess",
            RawProtocolRuntime::Shadowsocks(_) => "shadowsocks",
        }
    }
}
