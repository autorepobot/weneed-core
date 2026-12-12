// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! XHTTP/3 request authority and QUIC transport configuration.

use std::time::Duration;

use weneed_config_adapter::{AddressPlan, H3OutboundSkeleton, XhttpPlan};
use weneed_h3_transport::quinn;

use crate::xhttp_packet_request::{PacketHttpEndpoint, PacketHttpScheme, PacketRequestBuildError};

/// Client endpoint plan for H3.
///
/// Compiling `H3OutboundSkeleton` and the XHTTP/VLESS plans has no side effects.
/// It starts no DNS work or threads and opens no sockets or QUIC connections.
/// Resolve the authority in order of `xhttp.host`, TLS server name and VLESS address.
/// Configuration rejects an empty `serverName`, so the last choice is defensive.
#[derive(Clone, Debug)]
pub struct H3ClientEndpointPlan {
    endpoint: PacketHttpEndpoint,
    authority: Box<str>,
    server_name: Box<str>,
}

impl H3ClientEndpointPlan {
    /// # Errors
    ///
    /// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
    pub fn from_h3_outbound_address(
        skeleton: &H3OutboundSkeleton,
        xhttp: &XhttpPlan,
        fallback_address: &AddressPlan,
    ) -> Result<Self, PacketRequestBuildError> {
        let authority = h3_authority(xhttp, skeleton.server_name(), fallback_address);
        let endpoint = PacketHttpEndpoint::new(PacketHttpScheme::H3, authority.clone())?;
        Ok(Self {
            endpoint,
            authority: authority.into_boxed_str(),
            server_name: skeleton.server_name().into(),
        })
    }

    /// Resolved H3 endpoint. The scheme is always [`PacketHttpScheme::H3`].
    #[must_use]
    pub const fn endpoint(&self) -> &PacketHttpEndpoint {
        &self.endpoint
    }

    /// Request authority for Host or :authority.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Nonempty server name used to verify QUIC TLS.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }
}

/// Choose `xhttp.host`, TLS `serverName` or destination address, in that order.
fn h3_authority(xhttp: &XhttpPlan, server_name: &str, fallback_address: &AddressPlan) -> String {
    let raw = if !xhttp.host().is_empty() {
        xhttp.host().to_owned()
    } else if !server_name.is_empty() {
        server_name.to_owned()
    } else {
        fallback_address.as_text()
    };
    if raw.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{raw}]")
    } else {
        raw
    }
}

/// Maximum concurrent bidirectional streams per H3 connection. This matches
/// the automatic H3 XMUX limit of 96. Reject explicit values that let logical
/// sessions or in-flight request streams exceed the limit on one connection.
pub const H3_MAX_CONCURRENT_BIDI_STREAMS: u32 = 96;

/// H3 needs up to three unidirectional streams per direction for control and
/// QPACK encoding and decoding. Push is disabled. Eight leaves bounded headroom.
pub const H3_MAX_CONCURRENT_UNI_STREAMS: u32 = 8;

/// Maximum idle duration of an H3 connection (60 seconds).
pub const H3_MAX_IDLE_TIMEOUT: Duration = Duration::from_mins(1);

/// H3 keepalive interval, matching Go's `common/net.QuicgoH3KeepAlivePeriod` (10 seconds).
pub const H3_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Limit for draining a packet-up POST response. Go sends only headers via
/// `writer.WriteHeader(http.StatusOK)` in `hub.go`. Drain unexpected bodies
/// defensively and classify more than 1 MiB as `Ambiguous(Transport)`.
pub const H3_RESPONSE_BODY_DRAIN_CAP: usize = 1_000_000;

#[cfg(feature = "transport-xhttp-h3")]
fn h3_transport_config_with(
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(H3_MAX_CONCURRENT_BIDI_STREAMS));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(H3_MAX_CONCURRENT_UNI_STREAMS));
    if let Ok(idle) = quinn::IdleTimeout::try_from(H3_MAX_IDLE_TIMEOUT) {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(H3_KEEP_ALIVE_INTERVAL));
    transport.enable_segmentation_offload(quic.gso);
    transport
}

#[cfg(feature = "transport-xhttp-h3")]
#[must_use]
pub fn native_h3_transport_config(
    xhttp: &weneed_config_adapter::XhttpPlan,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    limits: weneed_config_adapter::GeneralQuicLimits,
) -> (quinn::TransportConfig, u64) {
    let Some(nq) = xhttp.native_quic() else {
        let mut t = h3_transport_config_with(quic);
        let defaults = crate::quic_shared::QuicWindowDefaults::client();
        let resolved = weneed_config_adapter::NativeQuicWindowPlan::default().resolve_windows(
            defaults.init_stream,
            defaults.max_stream,
            defaults.init_conn,
            defaults.max_conn,
            10_000_000,
            limits,
        );
        let clamp_vi = |v: u64| {
            quinn::VarInt::try_from(v.min(quinn::VarInt::MAX.into_inner()))
                .unwrap_or(quinn::VarInt::MAX)
        };
        t.stream_receive_window(clamp_vi(resolved.init_stream));
        t.max_stream_receive_window(clamp_vi(resolved.max_stream));
        t.receive_window(clamp_vi(resolved.init_conn));
        t.max_receive_window(clamp_vi(resolved.max_conn));
        t.send_window(resolved.send);
        t.enable_segmentation_offload(quic.gso);
        let cost =
            crate::quic_shared::QuicMemoryBudget::connection_cost(resolved.max_conn, resolved.send);
        return (t, cost);
    };
    let keep_alive_interval = match xhttp.native() {
        Some(weneed_config_adapter::NativeXhttpPlan::Outbound { xmux, .. })
            if xmux.keep_alive_secs > 0 =>
        {
            Some(Duration::from_secs(u64::from(xmux.keep_alive_secs)))
        }
        Some(weneed_config_adapter::NativeXhttpPlan::Outbound { .. }) => None,
        _ => Some(H3_KEEP_ALIVE_INTERVAL),
    };
    crate::quic_shared::build_transport_config(&crate::quic_shared::QuicTransportSpec {
        congestion: &nq.congestion,
        windows: nq.windows,
        max_idle_timeout: Duration::from_secs(u64::from(nq.max_idle_timeout_secs.get())),
        keep_alive_interval,
        initial_packet_size_bytes: nq.initial_packet_size_bytes,
        disable_path_mtu_discovery: nq.disable_path_mtu_discovery,
        node_gso: nq.gso,
        general_quic: quic,
        limits,
        window_defaults: crate::quic_shared::QuicWindowDefaults::client(),
        default_send_window: 10_000_000,
        max_concurrent_bidi_streams: Some(H3_MAX_CONCURRENT_BIDI_STREAMS),
        max_concurrent_uni_streams: Some(H3_MAX_CONCURRENT_UNI_STREAMS),
        congestion_override: None,
    })
}

#[cfg(test)]
#[path = "unit_tests/xhttp_h3_config_tests.rs"]
pub(crate) mod tests;
