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
mod carriers;
mod protocol_tcp;
mod udp;

pub use listener::{PreparedVlessInbound, VlessListenerContext, serve_vless_direct_listener};
#[cfg(feature = "transport-xhttp")]
pub use carriers::{VlessXhttpAppConfig, run_vless_xhttp_applications};
#[cfg(feature = "transport-mkcp")]
pub use carriers::serve_vless_mkcp_listener;
#[cfg(feature = "transport-quic")]
pub use carriers::serve_vless_quic_listener;
pub use protocol_tcp::{VlessCarrierMeta, VlessSessionContext, serve_vless_protocol_io};
