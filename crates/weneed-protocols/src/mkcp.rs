// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The V2Ray-derived mKCP stream, shared by the VLESS client and UDP listener.

pub mod client;
mod codec;
pub(crate) mod framed_tls;
mod session;
mod socket;

pub use client::MkcpClientSnapshot;
use codec::Codec;
pub use codec::{MAX_UDP_DATAGRAM, Packet};
pub use session::MkcpDriverFailure;
#[cfg(feature = "udp-relay")]
pub use session::{dial_detour, prepare_dial_detour};
pub use session::{BoxedDriver, PacketIo, Stream, accept, dial, is_peer_write_closed, prepare_dial};
pub use socket::LeasedUdp;

use std::sync::Arc;
use std::time::Duration;

use weneed_config_adapter::MkcpPlan;

#[derive(Clone)]
pub struct Options {
    pub codec: Arc<Codec>,
    mss: usize,
    tti: Duration,
    tx_in_flight: u32,
    rx_window: u32,
    tx_window_segments: usize,
    pipe_capacity: usize,
    congestion: bool,
    cwnd_multiplier: u32,
    read_buffer_bytes: u32,
    write_buffer_bytes: u32,
}

impl Options {
    #[must_use]
    pub fn from_plan(plan: &MkcpPlan) -> Self {
        let codec = Codec::from_plan(plan);
        let mtu = usize::from(plan.mtu());
        let mss = mtu
            .saturating_sub(codec.overhead())
            .saturating_sub(codec::DATA_HEADER)
            .max(1);
        let tti_ms = u64::from(plan.tti()).max(1);
        let mtu_u64 = u64::from(plan.mtu()).max(1);
        let tx_in_flight = u32::try_from(
            ((u64::from(plan.uplink_capacity_mbps()) * 1_048_576 * tti_ms) / (mtu_u64 * 1000))
                .clamp(8, 4096),
        )
        .unwrap_or(4096);
        let rx_window = u32::try_from(
            ((u64::from(plan.downlink_capacity_mbps()) * 1_048_576 * tti_ms) / (mtu_u64 * 1000))
                .clamp(32, 4096),
        )
        .unwrap_or(4096);
        let tx_window_segments = usize::try_from(
            (u64::from(plan.max_sending_window_bytes()) / mtu_u64).clamp(8, 8192),
        )
        .unwrap_or(8192);
        let pipe_bytes = usize::try_from(plan.read_buffer_bytes().max(plan.write_buffer_bytes()))
            .unwrap_or(usize::MAX)
            .clamp(32 * 1024, 4 * 1024 * 1024);
        Self {
            codec: Arc::new(codec),
            mss,
            tti: Duration::from_millis(tti_ms),
            tx_in_flight,
            rx_window,
            tx_window_segments,
            pipe_capacity: pipe_bytes,
            congestion: plan.congestion(),
            cwnd_multiplier: plan.cwnd_multiplier().max(1),
            read_buffer_bytes: plan.read_buffer_bytes(),
            write_buffer_bytes: plan.write_buffer_bytes(),
        }
    }

    #[cfg(unix)]
    pub fn apply_udp_socket_buffers<S: std::os::fd::AsFd>(&self, socket: &S) {
        let sock = socket2::SockRef::from(socket);
        let _ = sock.set_recv_buffer_size(
            usize::try_from(self.read_buffer_bytes).unwrap_or(i32::MAX as usize),
        );
        let _ = sock.set_send_buffer_size(
            usize::try_from(self.write_buffer_bytes).unwrap_or(i32::MAX as usize),
        );
    }

    #[cfg(windows)]
    pub fn apply_udp_socket_buffers<S: std::os::windows::io::AsSocket>(&self, socket: &S) {
        let sock = socket2::SockRef::from(socket);
        let _ = sock.set_recv_buffer_size(
            usize::try_from(self.read_buffer_bytes).unwrap_or(i32::MAX as usize),
        );
        let _ = sock.set_send_buffer_size(
            usize::try_from(self.write_buffer_bytes).unwrap_or(i32::MAX as usize),
        );
    }
}
