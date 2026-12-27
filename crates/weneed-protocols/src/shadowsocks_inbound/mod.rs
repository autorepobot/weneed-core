#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Native `protocol: "shadowsocks"` TCP, 8-carrier × 3-security, Unix,
//! `sing-UoT` (v1/v2), `sing-mux`, SIP023 EIH relay, and bare UDP inbound server.

mod prepare;
mod carriers;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
mod transports;
mod wire_tcp;
mod udp;
#[cfg(feature = "udp-relay")]
mod uot;

pub use prepare::PreparedShadowsocksInbound;
pub(crate) use carriers::serve_shadowsocks_direct_listener;
pub use udp::run_shadowsocks_bare_udp_listener;
