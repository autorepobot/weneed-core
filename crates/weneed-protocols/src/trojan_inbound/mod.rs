#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Native JSON `trojan` inbound runtime.
//!
//! Supports:
//! - Byte-by-byte `[0-9a-f]{56}\r\n` prefix fast-fail fallback without waiting
//!   for 58 bytes on pure `tcp` (`none` / `tls` / `reality`)
//! - Optional Trojan-Go secondary Shadowsocks AEAD carrier layer
//! - Three-way mux coexistence (`sing-mux` at `sp.mux.sing-box.arpa:444`,
//!   `trojanGoMux` `0x7F` `smux` v1, and Xray/V2Fly `Mux.Cool` `0x01` + `v1.mux.cool`)
//!   with strict anti-nesting, `sing-UoT` `0x01` block, and `maxStreamsPerConnection`
//! - Native Full-Cone `0x03` UDP (`0..=65535B`, silent `0B` skip)
//! - All 8 carriers (`tcp`, `ws`, `httpupgrade`, `http` H1/H2, `grpc` Tun/TunMulti,
//!   `xhttp` H1/H2/H3, `quic`, `mkcp`) plus `sniRouter` and `#[cfg(unix)]` Unix sockets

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
mod wire_session;
mod udp_mux;

pub use prepare::{TrojanRealitySlot, TrojanInboundSecurity, TrojanInboundCarrier, PreparedTrojanInbound};
#[cfg(feature = "transport-grpc")]
pub use prepare::TrojanGrpcConfig;
#[cfg(feature = "transport-xhttp")]
pub use prepare::TrojanXhttpSlot;
pub use carriers::serve_trojan_direct_listener;
#[cfg(feature = "transport-quic")]
pub use transports::run_trojan_quic_listener;
#[cfg(feature = "transport-mkcp")]
pub use transports::run_trojan_mkcp_listener;
pub use wire_session::AutoFlushIo;
