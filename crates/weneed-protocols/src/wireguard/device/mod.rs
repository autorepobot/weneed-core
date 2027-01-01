// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Multi-peer WireGuard/WARP/AmneziaWG device engine and session lifecycle.

mod command_queue;
mod crypto_actor;
mod endpoint_failover;
mod engine;
mod handle;
#[cfg(feature = "experimental-vless-raw-async")]
pub(super) mod management;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
pub(super) mod peer_fixture;

pub use crypto_actor::{compute_wire_mac1, verify_wire_mac1};
#[cfg(test)]
pub(crate) use crypto_actor::{WgSocketMeta, select_outbound_socket};
pub use handle::{
    PreHandshakeIpFilter, WgDevice, WgDeviceCounters, WgDeviceHandle, WgEndpointDeviceConfig,
    WgOuterTransport, WgPeerSnapshot, WgPeerSpec, WgUdpNoiseConfig, WgUdpNoisePacket,
};
