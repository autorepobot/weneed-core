// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Runtime host for `endpoints[type = "wireguard"]`.
//!
//! Coordinates listener socket binding, pre-handshake `accessControl` filters,
//! `dial.detour` UDP pumping, dual-DNS resolution (`dial.domainResolver` for peer
//! endpoints vs `settings.domainResolver` for inner tunnel targets), inbound TCP/UDP/ICMP
//! admission & routing without local `settings.address` loopback rewriting, live peer
//! CRUD + instant Noise/session revocation, and graceful shutdown draining.

mod flow_tasks;
mod inbound;
mod lifecycle;
mod peers_helpers;
mod types;
#[cfg(feature = "udp-relay")]
mod udp_route;

#[cfg(test)]
pub(super) use lifecycle::dial_inner_tcp_candidates;
#[cfg(feature = "udp-relay")]
pub use types::{WgOutboundUdpReader, WgOutboundUdpWriter};
pub use types::{
    WgIcmpRouteRequest, WgIcmpRouteTarget, WgIcmpRouter, WireguardEndpointRuntime, WireguardStartServices,
    with_wireguard_detour_hub,
};
