// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Transport carrier mounting for native `VMess` AEAD inbounds.
//!
//! Handles `ws`, `httpupgrade`, `http` (`Http1` / `H2`), `grpc` (`Tun` / `TunMulti`),
//! `xhttp` (`H1` / `H2` / `H3`), `mkcp`, and `quic` over plain/TLS/REALITY carriers
//! shared identically across standalone TCP listeners, UDP listeners, `sniRouter`, and
//! `#[cfg(unix)]` Unix listeners.

mod types;
mod prepare;
mod dispatch;

#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
pub use types::UdpCarrierListenerContext;
pub use types::VmessInboundTransport;
#[cfg(any(
feature = "transport-legacy-http",
feature = "transport-grpc",
feature = "transport-xhttp",
feature = "transport-mkcp",
feature = "transport-quic"
))]
pub use types::VmessStreamObserver;
#[cfg(feature = "transport-quic")]
pub use types::VmessQuicInbound;
#[cfg(feature = "transport-xhttp")]
pub use types::VmessXhttpTcpMode;
#[cfg(feature = "transport-xhttp")]
pub use types::VmessXhttpInbound;
#[cfg(feature = "transport-xhttp-h3")]
pub use types::VmessXhttpH3Config;
#[cfg(feature = "transport-xhttp")]
pub use types::VmessXhttpLive;
pub use prepare::{InboundTransportError, prepare_transport_and_security, prepare_transport_and_security_with_options, validate_tls_transport_alpn, validate_reality_transport_alpn};
pub use dispatch::{VmessCarrierContext, dispatch_transport_carrier};
#[cfg(feature = "transport-xhttp")]
pub use dispatch::serve_xhttp_tcp;
#[cfg(feature = "transport-mkcp")]
pub use dispatch::serve_vmess_mkcp_listener;
#[cfg(feature = "transport-quic")]
pub use dispatch::serve_vmess_quic_listener;
