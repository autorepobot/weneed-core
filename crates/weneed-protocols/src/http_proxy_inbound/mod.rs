// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native HTTP/1.1, Mixed (HTTP/1.1 + SOCKS4/4a/5), and TLS proxy inbound runtime.
//!
//! Enforces strict anti-smuggling HTTP/1.1 parsing, raw UTF-8 Basic auth,
//! bidirectional hop-by-hop header stripping and re-framing, `CONNECT` (`sing-uot`,
//! `connectReply: onDial | onRoute`), and post-handshake TLS ALPN/SNI rules.

mod codec;
mod session;
mod tls_accept;

pub use session::{
    HttpBodyFraming, HttpExchangeOutcome, PreparedForwardHttpRequest,
    execute_http_exchange_on_upstream, serve_http_inbound_io, serve_mixed_inbound_session,
};
pub(crate) use tls_accept::accept_proxy_reality_with_nodelay;
pub use tls_accept::{
    HttpView, InboundClientIo, accept_proxy_reality_with_context, accept_proxy_tls,
    accept_proxy_tls_with_context, accept_proxy_tls_with_prefix,
};
