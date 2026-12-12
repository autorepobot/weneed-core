// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io;
use std::sync::Arc;

use weneed_reality_server_runtime::{CancellationAwareAuthenticatedSession, DeadlineError, RuntimeError};
use rustls::ServerConnection;
use tokio::runtime::{Builder, Handle};

use crate::reality_async::EstablishedRealityAsyncStream;
use crate::{H1ServerConnectionReport, H1ServerHandler, H1ServerPolicy, serve_h1_connection};

const HTTP1_ALPN: &[u8] = b"http/1.1";

/// Blocking Reality-server adapter for one authenticated XHTTP H1 parent.
///
/// The surrounding [`crate::RealityServer`] owns admission and Reality
/// authentication. This adapter validates negotiated ALPN before touching
/// socket handoff or creating a connection-local Tokio runtime, then transfers
/// Rustls state into the ordinary H1 server state machine.
pub struct RealityXhttpH1ConnectionService<H>
where
    H: H1ServerHandler,
{
    handler: Arc<H>,
    policy: H1ServerPolicy,
}

impl<H> RealityXhttpH1ConnectionService<H>
where
    H: H1ServerHandler,
{
    #[must_use]
    pub const fn new(handler: Arc<H>, policy: H1ServerPolicy) -> Self {
        Self { handler, policy }
    }

    #[must_use]
    pub fn from_handler(handler: H, policy: H1ServerPolicy) -> Self {
        Self::new(Arc::new(handler), policy)
    }

    #[must_use]
    pub const fn policy(&self) -> H1ServerPolicy {
        self.policy
    }

    /// Drives one authenticated Reality connection as an XHTTP H1 parent.
    ///
    /// This blocking entry must not run inside an existing Tokio runtime. The
    /// session's cancellation scope is passed to both H1 drain and forced-I/O
    /// boundaries so no connection-local task survives the authenticated
    /// socket owner.
    ///
    /// # Errors
    ///
    /// Returns a typed handoff, runtime, async-socket, or ALPN failure.
    pub fn serve(
        &self,
        session: CancellationAwareAuthenticatedSession,
    ) -> Result<H1ServerConnectionReport, RealityXhttpH1ConnectionError> {
        if Handle::try_current().is_ok() {
            return Err(RealityXhttpH1ConnectionError::NestedTokioRuntime);
        }
        if !h1_alpn_is_compatible(session.negotiated_alpn()) {
            return Err(RealityXhttpH1ConnectionError::AlpnMismatch);
        }
        let handoff = session
            .into_relay_handoff()
            .map_err(RealityXhttpH1ConnectionError::Handoff)?;
        let runtime = Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map_err(RealityXhttpH1ConnectionError::Runtime)?;

        runtime.block_on(async {
            let (io, connection_cancellation, _connection_cancellation_poll) =
                EstablishedRealityAsyncStream::<ServerConnection>::from_authenticated_handoff(
                    handoff,
                )
                .map_err(RealityXhttpH1ConnectionError::AsyncIo)?;
            Ok(Box::pin(serve_h1_connection(
                io,
                Arc::clone(&self.handler),
                connection_cancellation.clone(),
                connection_cancellation,
                self.policy,
            ))
            .await)
        })
    }
}

impl<H> Clone for RealityXhttpH1ConnectionService<H>
where
    H: H1ServerHandler,
{
    fn clone(&self) -> Self {
        Self {
            handler: Arc::clone(&self.handler),
            policy: self.policy,
        }
    }
}

impl<H> fmt::Debug for RealityXhttpH1ConnectionService<H>
where
    H: H1ServerHandler,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityXhttpH1ConnectionService")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// Failure while transferring one authenticated Reality session into H1.
#[derive(Debug)]
pub enum RealityXhttpH1ConnectionError {
    NestedTokioRuntime,
    Handoff(RuntimeError),
    Runtime(io::Error),
    AsyncIo(io::Error),
    AlpnMismatch,
}

impl RealityXhttpH1ConnectionError {
    #[must_use]
    pub const fn is_cancellation(&self) -> bool {
        matches!(
            self,
            Self::Handoff(RuntimeError::Deadline(DeadlineError::Cancelled { .. }))
        )
    }
}

impl fmt::Display for RealityXhttpH1ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NestedTokioRuntime => formatter
                .write_str("Reality XHTTP H1 blocking handler cannot run inside a Tokio runtime"),
            Self::Handoff(error) => write!(formatter, "preparing Reality H1 handoff: {error}"),
            Self::Runtime(error) => write!(formatter, "building Reality H1 runtime: {error}"),
            Self::AsyncIo(error) => write!(formatter, "registering Reality H1 socket: {error}"),
            Self::AlpnMismatch => formatter
                .write_str("Reality peer selected an application protocol incompatible with H1"),
        }
    }
}

impl Error for RealityXhttpH1ConnectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NestedTokioRuntime | Self::AlpnMismatch => None,
            Self::Handoff(error) => Some(error),
            Self::Runtime(error) | Self::AsyncIo(error) => Some(error),
        }
    }
}

fn h1_alpn_is_compatible(protocol: Option<&[u8]>) -> bool {
    protocol.is_none_or(|protocol| protocol == HTTP1_ALPN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h1_alpn_accepts_prior_knowledge_or_http1_but_not_h2() {
        assert!(h1_alpn_is_compatible(None));
        assert!(h1_alpn_is_compatible(Some(b"http/1.1")));
        assert!(!h1_alpn_is_compatible(Some(b"h2")));
    }
}
