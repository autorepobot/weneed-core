// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::{pin::Pin, task::{Context, Poll}};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use weneed_reality_server_runtime::{CancellationAwareAuthenticatedSession, DeadlineError, RuntimeError};
use rustls::ServerConnection;
use tokio::runtime::{Builder, Handle};
use weneed_config_adapter::XhttpPlan;

use crate::reality_async::EstablishedRealityAsyncStream;
use crate::{
    CancellationToken, XhttpH2ConnectionError, XhttpH2ConnectionReport, XhttpH2ConnectionService,
    XhttpH2ConnectionServiceBuildError, XhttpH2LegacyRequest,
};

/// Blocking Reality-server adapter for one authenticated XHTTP H2 parent.
///
/// The surrounding [`crate::RealityServer`] remains responsible for socket
/// admission and Reality authentication. This adapter consumes the resulting
/// session exactly once, transfers its Rustls state into Tokio I/O, and drives
/// one physical H2 parent on a connection-local current-thread runtime.
/// Enhanced applications leave that runtime through the caller's bounded
/// owner channel; Legacy requests remain connection-local.
#[derive(Clone, Debug)]
pub struct RealityXhttpH2ConnectionService {
    h2: XhttpH2ConnectionService,
}

impl RealityXhttpH2ConnectionService {
    pub fn application_registry(&self) -> crate::XhttpSessionRegistry {
        self.h2.application_registry()
    }

    /// Builds the H2 request/connection state from a validated XHTTP plan.
    ///
    /// This must run inside a Tokio runtime that remains alive for the whole
    /// service lifetime. The application registry stores that runtime handle;
    /// connection-local runtimes created by [`Self::serve`] are deliberately
    /// not its owner.
    ///
    /// # Errors
    ///
    /// Returns the underlying request-envelope or runtime construction
    /// failure.
    pub fn spawn(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
    ) -> Result<Self, XhttpH2ConnectionServiceBuildError> {
        Ok(Self::new(XhttpH2ConnectionService::spawn(
            plan,
            cancellation,
        )?))
    }

    /// Wraps an already-built H2 service without changing its policy or state.
    #[must_use]
    pub const fn new(h2: XhttpH2ConnectionService) -> Self {
        Self { h2 }
    }

    #[must_use]
    pub const fn h2_service(&self) -> &XhttpH2ConnectionService {
        &self.h2
    }

    /// Drives one authenticated Reality connection as an XHTTP H2 parent.
    ///
    /// This is a blocking entry intended for the handler supplied to
    /// [`crate::RealityServer::serve`]. It must not run from inside an existing
    /// Tokio runtime. The Reality handoff's cancellation scope is observed in
    /// addition to the H2 service's process scope, and either starts graceful
    /// H2 shutdown before the TLS socket is interrupted.
    ///
    /// # Errors
    ///
    /// Returns a typed handoff, runtime, async-socket, or physical-H2 failure.
    pub fn serve<L, LF, LE>(
        &self,
        session: CancellationAwareAuthenticatedSession,
        legacy: L,
    ) -> Result<XhttpH2ConnectionReport, RealityXhttpH2ConnectionError>
    where
        L: Fn(XhttpH2LegacyRequest) -> LF + Send + Sync + 'static,
        LF: Future<Output = Result<(), LE>> + Send + 'static,
        LE: fmt::Display + Send + 'static,
    {
        if Handle::try_current().is_ok() {
            return Err(RealityXhttpH2ConnectionError::NestedTokioRuntime);
        }
        let handoff = session
            .into_relay_handoff()
            .map_err(RealityXhttpH2ConnectionError::Handoff)?;
        let runtime = Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map_err(RealityXhttpH2ConnectionError::Runtime)?;

        runtime.block_on(async {
            let (io, connection_cancellation, connection_cancellation_poll) =
                EstablishedRealityAsyncStream::<ServerConnection>::from_authenticated_handoff(
                    handoff,
                )
                .map_err(RealityXhttpH2ConnectionError::AsyncIo)?;
            let h2 = self.h2.clone();
            let h2 = h2.with_normal_peer_close();
            let io = H2ServerIo(io);
            h2.serve_with_connection_cancellation(
                io,
                legacy,
                connection_cancellation,
                connection_cancellation_poll,
                None,
            )
            .await
            .map_err(RealityXhttpH2ConnectionError::H2)
        })
    }
}

/// Failure while transferring one authenticated Reality session into H2.
#[derive(Debug)]
pub enum RealityXhttpH2ConnectionError {
    /// A blocking handler tried to start beneath an existing Tokio runtime.
    NestedTokioRuntime,
    /// Clearing temporary Reality application deadlines failed.
    Handoff(RuntimeError),
    /// Creating the connection-local Tokio runtime failed.
    Runtime(io::Error),
    /// Registering the authenticated socket with Tokio failed.
    AsyncIo(io::Error),
    /// The physical H2 parent failed after successful ownership transfer.
    H2(XhttpH2ConnectionError),
}

impl RealityXhttpH2ConnectionError {
    /// Returns request accounting when the underlying H2 failure has it.
    #[must_use]
    pub fn report(&self) -> Option<&XhttpH2ConnectionReport> {
        match self {
            Self::H2(error) => error.report(),
            Self::NestedTokioRuntime | Self::Handoff(_) | Self::Runtime(_) | Self::AsyncIo(_) => {
                None
            }
        }
    }

    /// Returns true only when the typed error, rather than a later token
    /// sample, proves that cancellation ended this physical parent.
    #[must_use]
    pub const fn is_cancellation(&self) -> bool {
        matches!(
            self,
            Self::Handoff(RuntimeError::Deadline(DeadlineError::Cancelled { .. }))
                | Self::H2(XhttpH2ConnectionError::CancelledDuringHandshake)
        )
    }
}

impl fmt::Display for RealityXhttpH2ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NestedTokioRuntime => formatter
                .write_str("Reality XHTTP H2 blocking handler cannot run inside a Tokio runtime"),
            Self::Handoff(error) => write!(formatter, "preparing Reality H2 handoff: {error}"),
            Self::Runtime(error) => write!(formatter, "building Reality H2 runtime: {error}"),
            Self::AsyncIo(error) => write!(formatter, "registering Reality H2 socket: {error}"),
            Self::H2(error) => write!(formatter, "serving Reality H2 connection: {error}"),
        }
    }
}

impl Error for RealityXhttpH2ConnectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NestedTokioRuntime => None,
            Self::Handoff(error) => Some(error),
            Self::Runtime(error) | Self::AsyncIo(error) => Some(error),
            Self::H2(error) => Some(error),
        }
    }
}

// Only the Reality H2 service selects strict TLS+TCP EOF after write close.
// H1 and ordinary RustlsAsyncStream::poll_read retain their original behavior.
struct H2ServerIo(EstablishedRealityAsyncStream<ServerConnection>);
impl AsyncRead for H2ServerIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.0.poll_read_native_h2(cx, buf)
    }
}
impl AsyncWrite for H2ServerIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
