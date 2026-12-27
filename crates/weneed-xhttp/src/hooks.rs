// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Completion and duplex callbacks supplied by the application owner.

#[cfg(feature = "transport-xhttp")]
use std::net::SocketAddr;
#[cfg(feature = "transport-xhttp")]
use std::sync::Arc;
#[cfg(feature = "transport-xhttp")]
use crate::xhttp_h2_connection::XhttpH2ApplicationDispatchError;

#[cfg(feature = "transport-xhttp")]
pub type DuplexDispatcher = Arc<
    dyn Fn(
            tokio::io::DuplexStream,
            crate::upload_boundary::UploadBoundary,
            Option<SocketAddr>,
            Option<usize>,
        ) -> Result<(), XhttpH2ApplicationDispatchError>
        + Send
        + Sync,
>;

#[cfg(feature = "transport-xhttp-h3")]
pub trait H3CoreObserver: Send + Sync + 'static {
    fn connection_accepted(&self);
    fn tls_handshake_completed(&self);
    fn record_alpn(&self, alpn: Option<&[u8]>);
    fn dispatch_failure(&self, message: String);
}
