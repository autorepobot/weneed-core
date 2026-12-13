// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Host-owned QUIC carriers for `V2Ray` QUIC and XHTTP/HTTP3.

#[cfg(feature = "transport-quic")]
use std::io;
#[cfg(feature = "transport-quic")]
use std::pin::Pin;
#[cfg(feature = "transport-quic")]
use std::task::{Context, Poll};
use std::time::Duration;

#[cfg(feature = "transport-quic")]
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub mod client;
mod drivers;
#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
pub(crate) mod pool;
mod prepare;
mod retirement;
#[cfg(feature = "transport-quic")]
pub mod server;
pub mod socket;
mod window;

pub use drivers::QuicTransportSnapshot;
pub(crate) use drivers::ListenerDrivers;
#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
pub(crate) use drivers::Tasks as SessionTasks;

/// Configure and reserve both datagram queues from the same size.
#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
pub(crate) fn configure_datagram_budget(
    transport: &mut quinn::TransportConfig,
    window_cost: u64,
    bytes_per_direction: usize,
) -> u64 {
    transport
        .datagram_receive_buffer_size((bytes_per_direction != 0).then_some(bytes_per_direction));
    transport.datagram_send_buffer_size(bytes_per_direction);
    let bytes = u64::try_from(bytes_per_direction).unwrap_or(u64::MAX);
    window_cost.saturating_add(bytes.saturating_mul(2))
}

#[cfg(feature = "transport-xhttp-h3")]
pub use client::StreamReservation;
#[cfg(feature = "transport-hysteria2")]
pub use socket::wrap_hysteria2_udp_socket;
#[cfg(feature = "transport-tuic")]
pub use socket::wrap_tuic_udp_socket;
#[cfg(any(
    feature = "transport-quic",
    feature = "transport-hysteria2",
    feature = "transport-tuic"
))]
pub use socket::wrap_abstract_udp_socket;

#[cfg(feature = "transport-quic")]
const STREAMS_PER_CONNECTION: u32 = 32;
#[cfg(feature = "transport-quic")]
pub(crate) const DEFAULT_VLESS_QUIC_SEND_WINDOW: u64 = 8_388_608;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

#[must_use]
pub(crate) fn clamp_quic_varint(value: u64) -> quinn::VarInt {
    quinn::VarInt::try_from(value.min(quinn::VarInt::MAX.into_inner()))
        .unwrap_or(quinn::VarInt::MAX)
}

#[cfg(feature = "transport-quic")]
fn apply_vless_quic_windows(
    config: &mut quinn::TransportConfig,
    server: bool,
    windows: weneed_config_adapter::NativeQuicWindowPlan,
    limits: weneed_config_adapter::GeneralQuicLimits,
) -> weneed_config_adapter::EffectiveQuicWindows {
    let (def_init_stream, def_max_stream, def_init_conn, def_max_conn) = if server {
        (
            weneed_config_adapter::DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW,
            weneed_config_adapter::DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW,
            weneed_config_adapter::DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW,
            weneed_config_adapter::DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW,
        )
    } else {
        (
            weneed_config_adapter::DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW,
            weneed_config_adapter::DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW,
            weneed_config_adapter::DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW,
            weneed_config_adapter::DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW,
        )
    };
    let resolved = windows.resolve_windows(
        def_init_stream,
        def_max_stream,
        def_init_conn,
        def_max_conn,
        DEFAULT_VLESS_QUIC_SEND_WINDOW,
        limits,
    );
    config
        .stream_receive_window(clamp_quic_varint(resolved.init_stream))
        .max_stream_receive_window(clamp_quic_varint(resolved.max_stream))
        .receive_window(clamp_quic_varint(resolved.init_conn))
        .max_receive_window(clamp_quic_varint(resolved.max_conn))
        .send_window(resolved.send);
    resolved
}

#[cfg(all(test, feature = "transport-quic"))]
fn transport_config(server: bool) -> quinn::TransportConfig {
    transport_config_with(server, weneed_config_adapter::NativeQuicGeneralPlan::default())
}

#[cfg(feature = "transport-quic")]
#[must_use]
pub fn transport_config_with_quic_plan(
    server: bool,
    plan: &weneed_config_adapter::QuicPlan,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    limits: weneed_config_adapter::GeneralQuicLimits,
    max_streams_per_connection: u32,
) -> (quinn::TransportConfig, u64) {
    let effective_quic = weneed_config_adapter::NativeQuicGeneralPlan {
        gso: quic.gso && plan.gso(),
        ..quic
    };
    let mut config = transport_config_with(server, effective_quic);
    let resolved = apply_vless_quic_windows(&mut config, server, plan.windows(), limits);
    let keep_alive = (plan.keep_alive_secs() > 0)
        .then(|| Duration::from_secs(u64::from(plan.keep_alive_secs())));
    let idle_ms = u64::from(plan.max_idle_timeout_secs())
        .saturating_mul(1000)
        .min(quinn::VarInt::MAX.into_inner());
    let idle = quinn::IdleTimeout::from(
        quinn::VarInt::try_from(idle_ms).unwrap_or(quinn::VarInt::MAX),
    );
    config
        .keep_alive_interval(keep_alive)
        .max_idle_timeout(Some(idle))
        .initial_mtu(plan.initial_packet_size_bytes().max(1200))
        .congestion_controller_factory(crate::quic_shared::congestion_factory(&plan.congestion()));
    if plan.disable_path_mtu_discovery() {
        config.mtu_discovery_config(None);
    }
    if server {
        let max_inc = plan.max_incoming_streams();
        let bidi = match (max_inc, max_streams_per_connection) {
            (0, 0) => 100,
            (a, 0) => a,
            (0, b) => b,
            (a, b) => a.min(b),
        };
        config.max_concurrent_bidi_streams(bidi.into());
    }
    let cost =
        crate::quic_shared::QuicMemoryBudget::connection_cost(resolved.max_conn, resolved.send);
    (config, cost)
}

#[cfg(feature = "transport-quic")]
#[must_use]
pub fn transport_config_with_limits(
    server: bool,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    limits: weneed_config_adapter::GeneralQuicLimits,
) -> quinn::TransportConfig {
    transport_config_with_server_limits(server, quic, limits, 0).0
}

#[cfg(feature = "transport-quic")]
#[must_use]
pub fn transport_config_with_server_limits(
    server: bool,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    limits: weneed_config_adapter::GeneralQuicLimits,
    max_streams_per_connection: u32,
) -> (quinn::TransportConfig, u64) {
    let mut config = transport_config_with(server, quic);
    if server && max_streams_per_connection > 0 {
        config.max_concurrent_bidi_streams(
            STREAMS_PER_CONNECTION.min(max_streams_per_connection).into(),
        );
    }
    let resolved = apply_vless_quic_windows(
        &mut config,
        server,
        weneed_config_adapter::NativeQuicWindowPlan::default(),
        limits,
    );
    let cost =
        crate::quic_shared::QuicMemoryBudget::connection_cost(resolved.max_conn, resolved.send);
    (config, cost)
}

#[cfg(feature = "transport-quic")]
#[must_use]
pub fn transport_config_with(
    server: bool,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
) -> quinn::TransportConfig {
    let mut config = quinn::TransportConfig::default();
    config
        .max_concurrent_bidi_streams(if server { STREAMS_PER_CONNECTION } else { 0 }.into())
        .max_concurrent_uni_streams(0u32.into())
        .max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
            45_000,
        ))))
        .keep_alive_interval(Some(Duration::from_secs(15)))
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .enable_segmentation_offload(quic.gso);
    config
}

#[cfg(feature = "transport-quic")]
pub struct Stream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    // Drop both halves before releasing the parent stream reservation.
    _reservation: Option<client::StreamReservation>,
}

#[cfg(feature = "transport-quic")]
impl Stream {
    fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            _reservation: None,
        }
    }
}

#[cfg(feature = "transport-quic")]
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.get_mut().recv), cx, output)
    }
}

#[cfg(feature = "transport-quic")]
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.get_mut().send), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.get_mut().send), cx)
    }
}

#[cfg(all(test, feature = "transport-quic"))]
#[path = "unit_tests/quic_transport_congestion_tests.rs"]
mod quic_transport_congestion_tests;
