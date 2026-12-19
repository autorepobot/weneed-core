#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! Protocol-independent QUIC windows, admission budgets, congestion
//! controllers and datagram sockets. HTTP/3 is a separate consumer.

mod config;
pub mod congestion;
mod hopping;
mod multi_socket;
mod reset;
pub mod runtime;
mod snapshot;
pub use snapshot::QuicTransportSnapshot;

pub use config::{
    QuicTransportSpec, QuicWindowDefaults, apply_windows, build_transport_config,
    build_transport_windows, congestion_factory,
};
pub use hopping::{
    HopDialFn, HopDialFuture, HoppingController, HoppingUdpSocket, sample_hop_destination,
};
pub use multi_socket::MultiSocketUdpAdapter;
pub use reset::{KnownHmacKey, StatelessResetFilterSocket, prepare_endpoint_config};
pub use weneed_platform_net::quic_memory_budget::{QuicMemoryBudget, QuicMemoryGuard};

const QUIC_SHORT_HEADER_BIT: u8 = 0x80;
