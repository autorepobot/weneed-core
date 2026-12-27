// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A logical stream retains one registration from admission to relay completion.

use super::super::child_session::ChildSession;
use crate::inbound::{HandshakeDropGuard, InboundServices};
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Instant;
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;

type Outcome = Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>;
pub(crate) type SessionFuture<'a> = Pin<Box<dyn Future<Output = Outcome> + Send + 'a>>;

#[derive(Default)]
pub(crate) struct Negotiation {
    pub tls13: bool,
    pub server_name: String,
    pub alpn: String,
}

pub(crate) struct StreamRequest<'a, IO> {
    #[cfg(feature = "transport-xhttp")]
    pub upload_boundary: Option<weneed_xhttp::upload_boundary::UploadBoundary>,
    pub io: IO,
    pub negotiated: Negotiation,
    pub endpoint: InboundEndpointContext,
    pub local_addr: SocketAddr,
    pub deadline: Instant,
    pub services: &'a InboundServices,
    pub admitted_at: Instant,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a ChildSession,
    pub report: &'a mut AsyncRawSocksSessionReport,
    pub guard: HandshakeDropGuard<'a, ChildSession>,
}

pub(crate) trait StreamHandler<IO>: Send + Sync + 'static {
    fn serve<'a>(&'a self, request: StreamRequest<'a, IO>) -> SessionFuture<'a>;
}

#[cfg(feature = "transport-mkcp")]
pub(crate) trait MkcpHandler:
    StreamHandler<crate::mkcp::Stream> + StreamHandler<crate::mkcp::framed_tls::Accepted>
{
    // Framed protocols may defer TLS shutdown until both application terminals arrive.
    fn serve_tls<'a>(
        &'a self,
        request: StreamRequest<'a, crate::mkcp::framed_tls::Accepted>,
    ) -> SessionFuture<'a> {
        self.serve(request)
    }
}
