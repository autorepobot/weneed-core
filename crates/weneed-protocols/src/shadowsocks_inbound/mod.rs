#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Native `protocol: "shadowsocks"` TCP, 8-carrier × 3-security, Unix,
//! `sing-UoT` (v1/v2), `sing-mux`, SIP023 EIH relay, and bare UDP inbound server.

mod prepare;
mod carriers;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
mod transports;
mod wire_tcp;
mod udp;

pub use prepare::{ShadowsocksRealitySlot, ShadowsocksInboundSecurity, ShadowsocksInboundCarrier, PreparedShadowsocksInbound};
#[cfg(feature = "transport-grpc")]
pub use prepare::ShadowsocksGrpcConfig;
#[cfg(feature = "transport-xhttp")]
pub use prepare::ShadowsocksXhttpSlot;
pub use carriers::serve_shadowsocks_direct_listener;
#[cfg(feature = "transport-quic")]
pub use transports::run_shadowsocks_quic_listener;
#[cfg(feature = "transport-mkcp")]
pub use transports::run_shadowsocks_mkcp_listener;
pub use udp::run_shadowsocks_bare_udp_listener;
