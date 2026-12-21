// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure user-space WireGuard, Cloudflare WARP, and AmneziaWG v1.0-v3.1 stack.

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::similar_names,
    clippy::struct_excessive_bools,
    clippy::too_many_lines,
    clippy::type_complexity,
    reason = "WireGuard protocol & stack internals match standard WireGuard/AmneziaWG naming"
)]

pub mod allowed_ips;
pub mod crypto;
pub mod device;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod endpoint_runtime;
pub mod protocol;
mod shutdown;
pub mod stack;
pub(crate) mod weneed_stack;

#[cfg(test)]
mod failover_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod tcp_probe;

pub use allowed_ips::{AllowedIpsTable, WgCidr};
pub use crypto::WgSecretKey;
pub use device::{
    PreHandshakeIpFilter, WgDevice, WgDeviceHandle, WgEndpointDeviceConfig, WgOuterTransport,
    WgPeerSnapshot, WgPeerSpec,
};
#[cfg(all(feature = "experimental-vless-raw-async", feature = "udp-relay"))]
pub use endpoint_runtime::{WgOutboundUdpReader, WgOutboundUdpWriter};
#[cfg(feature = "experimental-vless-raw-async")]
pub use endpoint_runtime::{
    WgIcmpRouteRequest, WgIcmpRouteTarget, WgIcmpRouter, WireguardEndpointRuntime, WireguardStartServices,
    with_wireguard_detour_hub,
};
pub use protocol::{AmneziaWireConfig, CpsToken, InclusiveRange, SignaturePacketSpec};
pub use stack::{WgStackConfig, WgTcpStream, WgUdpNatMode};
