// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Nowhere (`NW3`) over QUIC v1: Morph UDP 12-byte MTU deduction, Stream 0
//! authentication, multi-socket server listener, `HoppingUdpSocket` client pool,
//! and (`#[cfg(feature = "udp-relay")]`) `DATA`/`FRAGMENT`/`CLOSE` UDP routes.

#[cfg(feature = "udp-relay")]
pub(in crate::nowhere) mod channel;
pub(in crate::nowhere) mod client;
#[cfg(feature = "udp-relay")]
mod control_close;
#[cfg(feature = "udp-relay")]
pub(in crate::nowhere) mod datagram;
mod delivery;
mod establish;
mod receipts;
#[cfg(feature = "udp-relay")]
pub(in crate::nowhere) mod routes;
mod server;
mod session;
pub(in crate::nowhere) mod transport;

#[cfg(feature = "udp-relay")]
pub(in crate::nowhere) use channel::Channel;
pub(in crate::nowhere) use client::{Client, QuicEgressClient, Session as QuicSession};
pub(super) use server::ListenOriginTracker;
#[cfg(all(test, feature = "udp-relay"))]
pub(super) use transport::configure_endpoint_config;
pub use receipts::{QuicFlowReports, QuicListenerServices};
pub use server::{prepare_nowhere_quic_endpoint, run_nowhere_quic_endpoint};
