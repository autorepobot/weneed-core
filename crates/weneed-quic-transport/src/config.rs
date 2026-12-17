// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Window resolution and controller selection shared by all QUIC protocols.

use crate::congestion::{BbrProfile, BrutalConfig, ProfiledBbrConfig};
use quinn::congestion::{ControllerFactory, CubicConfig, NewRenoConfig};
use quinn::{IdleTimeout, TransportConfig, VarInt};
use std::sync::Arc;
use std::time::Duration;
use weneed_config_adapter::{
    GeneralQuicLimits, NativeBbrProfile, NativeQuicCongestion, NativeQuicGeneralPlan,
    NativeQuicWindowPlan,
};

/// Role-based default QUIC receive windows (`init -> max` auto-tuning bounds).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuicWindowDefaults {
    pub init_stream: u64,
    pub max_stream: u64,
    pub init_conn: u64,
    pub max_conn: u64,
}

impl QuicWindowDefaults {
    /// Unified outbound client defaults (`8 MiB -> 8 MiB` stream, `20 MiB -> 20 MiB` conn).
    #[must_use]
    pub const fn client() -> Self {
        Self {
            init_stream: weneed_config_adapter::DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW,
            max_stream: weneed_config_adapter::DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW,
            init_conn: weneed_config_adapter::DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW,
            max_conn: weneed_config_adapter::DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW,
        }
    }

    /// Unified inbound server defaults (`1 MiB -> 8 MiB` stream, `2.5 MiB -> 20 MiB` conn).
    #[must_use]
    pub const fn server() -> Self {
        Self {
            init_stream: weneed_config_adapter::DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW,
            max_stream: weneed_config_adapter::DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW,
            init_conn: weneed_config_adapter::DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW,
            max_conn: weneed_config_adapter::DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW,
        }
    }
}

/// Parameters required to construct a [`quinn::TransportConfig`] from native QUIC configuration.
pub struct QuicTransportSpec<'a> {
    pub congestion: &'a NativeQuicCongestion,
    pub windows: NativeQuicWindowPlan,
    pub max_idle_timeout: Duration,
    pub keep_alive_interval: Option<Duration>,
    pub initial_packet_size_bytes: u16,
    pub disable_path_mtu_discovery: bool,
    pub node_gso: bool,
    pub general_quic: NativeQuicGeneralPlan,
    pub limits: GeneralQuicLimits,
    pub window_defaults: QuicWindowDefaults,
    pub default_send_window: u64,
    pub max_concurrent_bidi_streams: Option<u32>,
    pub max_concurrent_uni_streams: Option<u32>,
    pub congestion_override: Option<Arc<dyn ControllerFactory + Send + Sync>>,
}

fn clamp_varint(value: u64) -> VarInt {
    let clamped = value.min(VarInt::MAX.into_inner());
    VarInt::try_from(clamped).unwrap_or(VarInt::MAX)
}

/// Apply the resolved windows to the actual QUIC transport, including both
/// the initial values and the auto-tuning ceilings. DNS and proxy sessions
/// retain separate policy defaults and admission limits.
pub fn apply_windows(
    transport: &mut TransportConfig,
    resolved: weneed_config_adapter::EffectiveQuicWindows,
) -> &mut TransportConfig {
    transport
        .stream_receive_window(clamp_varint(resolved.init_stream))
        .max_stream_receive_window(clamp_varint(resolved.max_stream))
        .receive_window(clamp_varint(resolved.init_conn))
        .max_receive_window(clamp_varint(resolved.max_conn))
        .send_window(resolved.send)
}

#[must_use]
pub fn congestion_factory(
    congestion: &NativeQuicCongestion,
) -> Arc<dyn ControllerFactory + Send + Sync> {
    match congestion {
        NativeQuicCongestion::Bbr {
            profile,
            initial_cwnd_packets,
        } => {
            let mapped = match profile {
                NativeBbrProfile::Standard => BbrProfile::Standard,
                NativeBbrProfile::Conservative => BbrProfile::Conservative,
                NativeBbrProfile::Aggressive => BbrProfile::Aggressive,
            };
            Arc::new(ProfiledBbrConfig::new(mapped, initial_cwnd_packets.get()))
        }
        NativeQuicCongestion::Cubic => Arc::new(CubicConfig::default()),
        NativeQuicCongestion::Reno => Arc::new(NewRenoConfig::default()),
        NativeQuicCongestion::Brutal {
            up_mbps,
            disable_loss_compensation,
        } => Arc::new(BrutalConfig::from_mbps(
            up_mbps.get(),
            *disable_loss_compensation,
        )),
    }
}

/// Encodes a [`Duration`] as a QUIC millisecond [`IdleTimeout`] without truncating
/// positive sub-millisecond durations to `0` (which disables local idle timeout per RFC 9000).
/// Exact `Duration::ZERO` stays `0`, positive fractional milliseconds round up, and values
/// exceeding `VarInt::MAX` milliseconds return `None` so callers keep the existing fallback
/// without risking platform `Instant::add` overflow.
#[must_use]
fn encode_idle_timeout(timeout: Duration) -> Option<IdleTimeout> {
    let millis = timeout.as_nanos().div_ceil(1_000_000);
    VarInt::try_from(millis).ok().map(IdleTimeout::from)
}

#[must_use]
pub fn build_transport_config(spec: &QuicTransportSpec<'_>) -> (TransportConfig, u64) {
    let (transport, windows) = build_transport_windows(spec);
    (
        transport,
        windows.reservation(false, weneed_config_adapter::QuicDatagrams::Disabled),
    )
}

/// Return resolved windows for protocols which configure datagram queues or
/// pin the client receive window before admission.
#[must_use]
pub fn build_transport_windows(
    spec: &QuicTransportSpec<'_>,
) -> (TransportConfig, weneed_config_adapter::EffectiveQuicWindows) {
    let mut transport = TransportConfig::default();
    transport
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0);
    if let Some(bidi) = spec.max_concurrent_bidi_streams {
        transport.max_concurrent_bidi_streams(VarInt::from_u32(bidi));
    }
    if let Some(uni) = spec.max_concurrent_uni_streams {
        transport.max_concurrent_uni_streams(VarInt::from_u32(uni));
    }

    let resolved = spec.windows.resolve_windows(
        spec.window_defaults.init_stream,
        spec.window_defaults.max_stream,
        spec.window_defaults.init_conn,
        spec.window_defaults.max_conn,
        spec.default_send_window,
        spec.limits,
    );
    apply_windows(&mut transport, resolved);

    if let Some(idle) = encode_idle_timeout(spec.max_idle_timeout) {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(spec.keep_alive_interval);
    transport.initial_mtu(spec.initial_packet_size_bytes.max(1200));
    if spec.disable_path_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    transport.enable_segmentation_offload(spec.general_quic.gso && spec.node_gso);

    let factory = spec
        .congestion_override
        .as_ref()
        .map_or_else(|| congestion_factory(spec.congestion), Arc::clone);
    transport.congestion_controller_factory(factory);

    (transport, resolved)
}

#[cfg(test)]
mod tests;
