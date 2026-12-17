// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unified native `VLESS` carrier hub.
//!
//! Mounts `VLESS` over all transport carriers (`tcp`, `ws`, `httpupgrade`, `http` H1/H2/h2c,
//! `grpc` `Tun`/`TunMulti`, `xhttp` H1/H2/H3, `mkcp`, and `quic`), across `none`/`tls`/`reality`
//! outer security, standalone TCP/UDP listeners, `#[cfg(unix)]` Unix domain listeners, `sniRouter`,
//! and `inbound.detour`, with full `Plain`, `Vision`, ML-KEM-768 `decryption`, `Command::Udp`
//! (`native` and `packetAddr`), `Command::Mux`, `sing-mux`, `Command::Reverse`, `routeIdFromUuid`,
//! live account control, pure-TCP `fallbacks[]`, and post-auth Vision TLS 1.3 gating.

mod listener;
mod observation;
pub use observation::VlessInboundState;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
mod carriers;
mod protocol_tcp;
#[cfg(any(feature = "transport-grpc", feature = "transport-legacy-http"))]
mod reverse_h2;
#[cfg(feature = "udp-relay")]
mod udp;

pub use listener::PreparedVlessInbound;
pub(crate) use listener::serve_vless_direct_listener;
pub use protocol_tcp::{VlessCarrierMeta, VlessSessionContext, serve_vless_protocol_io};
