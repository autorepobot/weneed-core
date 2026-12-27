// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! QUIC byte streams and the shared HTTP/3 client registry.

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
mod prepare;
#[cfg(feature = "transport-quic")]
pub mod server;
#[cfg(feature = "transport-xhttp-h3")]
pub use client::StreamReservation;
#[cfg(feature = "transport-quic")]
const STREAMS_PER_CONNECTION: u32 = 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

#[cfg(feature = "transport-quic")]
fn apply_vless_quic_windows(
    config: &mut quinn::TransportConfig,
    server: bool,
    windows: weneed_config_adapter::NativeQuicWindowPlan,
    limits: weneed_config_adapter::GeneralQuicLimits,
) -> weneed_config_adapter::EffectiveQuicWindows {
    let resolved = windows.proxy_windows(server, limits);
    weneed_quic_transport::apply_windows(config, resolved);
    resolved
}

#[cfg(all(test, feature = "transport-quic"))]
fn transport_config(server: bool) -> quinn::TransportConfig {
    transport_config_with(server, weneed_config_adapter::NativeQuicGeneralPlan::default())
}

#[cfg(feature = "transport-quic")]
fn adapt_keep_alive(connection: &quinn::Connection) {
    let usual = Duration::from_secs(u64::from(weneed_config_adapter::QuicPlan::DEFAULT_KEEP_ALIVE_SECS));
    // Preserve the ordinary 15 s cadence whenever the negotiated window
    // can accommodate it. Never override an explicit value on either end.
    if let Some(idle) = connection.idle_timeout()
        && idle < usual * 2
    {
        let interval = weneed_quic_transport::runtime::automatic_interval(usual, Some(idle));
        connection.set_keep_alive_interval(Some(interval));
    }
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
        .congestion_controller_factory(weneed_quic_transport::congestion_factory(&plan.congestion()));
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
        weneed_quic_transport::QuicMemoryBudget::connection_cost(resolved.max_conn, resolved.send);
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
        weneed_quic_transport::QuicMemoryBudget::connection_cost(resolved.max_conn, resolved.send);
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
impl weneed_platform_net::RecordPlaintextBudget for Stream {}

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
