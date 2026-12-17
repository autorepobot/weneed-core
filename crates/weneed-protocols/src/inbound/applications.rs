// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Match a prepared protocol to its XHTTP applications without transferring listener ownership.

use super::transport::{Applications, InboundTransport, XhttpInbound};
use super::{InboundServices, PreparedInboundSlot};
use crate::raw_server_async_observe::RawServerAsyncObserver;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use weneed_reality_server_flight::CancellationToken;

impl PreparedInboundSlot {
    #[must_use]
    pub fn xhttp(&self) -> Option<&Arc<XhttpInbound>> {
        if let InboundTransport::Xhttp(xhttp) = self.transport()? {
            Some(xhttp)
        } else {
            None
        }
    }

    /// # Errors
    /// Requires a prepared XHTTP application and a unique queue owner.
    pub fn start_xhttp(
        &self,
        services: Arc<InboundServices>,
        local_addr: SocketAddr,
        accept_stop: CancellationToken,
        sessions: CancellationToken,
    ) -> io::Result<impl std::future::Future<Output = io::Result<()>> + Send + 'static + use<>>
    {
        let invalid = || io::Error::other("expected an XHTTP inbound");
        let transport = self.xhttp().ok_or_else(invalid)?;
        let (handler, tag) = self.stream_handler()?;
        let observer = match self {
            Self::Vless(v) => v.state.raw.clone(),
            _ => RawServerAsyncObserver::new(
                transport.options.limits.max_active_connections(),
                transport.options.limits.max_pending_handshakes(),
            ),
        };
        let handshake = if let Self::Shadowsocks(ss) = self {
            services
                .tcp_dispatcher
                .inbound_handshake_timeout(Some(tag))
                .unwrap_or(ss.establishment_timeout)
        } else {
            transport.options.handshake
        };
        let inbound_stop = match self {
            Self::Vless(v) => Some(v.state.stop.clone()),
            _ => None,
        };
        Applications {
            handler,
            transport: Arc::clone(transport),
            services,
            local_addr,
            handshake,
            stop: CancellationToken::new(),
            inbound_stop,
            observer,
        }
        .start(tag, accept_stop, sessions)
    }
}
