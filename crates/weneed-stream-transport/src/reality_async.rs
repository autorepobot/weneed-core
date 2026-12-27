// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read as _, Write as _};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

#[path = "tls_closure.rs"]
mod closure;
#[cfg(feature = "transport-ws")]
pub use closure::TlsFailureObservation;
pub use closure::{MissingPeerCloseNotify, TlsClosureSnapshot, TlsFailureOperation, TlsFailureSource};

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{AuthenticatedRelayHandoff, TlsRecordBoundary};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_reality_wire::RealityCertificateVerification;
use rustls::ProtocolVersion;
use rustls::{ClientConnection, ServerConnection};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use weneed_transport_core::PhysicalRealityClientConnection;

#[cfg(feature = "experimental-vless-raw-async")]
use crate::RealityClientRuntimeError;
use crate::RealityClientStream;
use crate::reality_direct::RealityDirectControl;

/// Tokio I/O over one rustls connection.
///
/// The byte adapter is deliberately private and contains no TLS policy. Reality
/// keeps its authenticated one-shot connection, while configured `DoH` supplies
/// an ordinary `ClientConnection` only after constructing the strict IP/WebPKI
/// policy in its own owner.
#[derive(Default)]
struct StreamIoFlags {
    eof: bool,
    need_flush: bool,
    sent_close_notify: bool,
}

#[cfg(feature = "experimental-vless-raw-async")]
enum RealityCloseObserverState {
    Unset,
    Active(std::sync::Arc<dyn crate::hooks::RealityCloseObserver>),
    Reported,
}

struct RustlsStreamState<C> {
    connection: ConnectionBackend<C>,
    io_flags: StreamIoFlags,
    #[cfg(feature = "transport-xhttp")]
    h2_peer_eof: bool,
    #[cfg(feature = "transport-xhttp")]
    explicit_flush: bool,
    closure: TlsClosureSnapshot,
    tls_record: TlsRecordBoundary,
    direct_control: Option<RealityDirectControl>,
    write_framing: WriteFraming,
    terminal_tls: Option<TerminalTlsDrain>,
    handshake_addrs: Option<(Option<std::net::IpAddr>, Option<std::net::IpAddr>)>,
    ktls_plan: weneed_config_adapter::KtlsPlan,
    vision_flow: bool,
    #[cfg(feature = "experimental-vless-raw-async")]
    reality_close_observer: RealityCloseObserverState,
}

pub struct RustlsAsyncStream<C, IO = TcpStream> {
    io: IO,
    state: Box<RustlsStreamState<C>>,
    #[cfg(target_os = "linux")]
    tcp_probe: Option<weneed_tls_certs::ktls_stream::TcpProbeFn<IO>>,
}

enum ConnectionBackend<C> {
    Rustls(C),
    Ktls(Box<weneed_tls_certs::ktls_stream::ActiveKtlsState>),
    Transitioning,
}

impl<C> ConnectionBackend<C> {
    fn as_rustls(&self) -> Option<&C> {
        match self {
            Self::Rustls(conn) => Some(conn),
            Self::Ktls(_) | Self::Transitioning => None,
        }
    }

    fn as_rustls_mut(&mut self) -> Option<&mut C> {
        match self {
            Self::Rustls(conn) => Some(conn),
            Self::Ktls(_) | Self::Transitioning => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriteFraming {
    Tls,
    TerminalTlsDrain,
    Direct,
}

// Only allocated after the restricted Vision entry requests Direct. The
// pinned rustls default send cap + four record overheads + one KU is 65,651;
// the immutable 66 KiB capacity leaves 1,933 bytes of checked headroom.
const TERMINAL_TLS_CAPACITY: usize = 66 * 1024;
const ADAPTER_POLL_OPERATIONS: usize = 16;
const ADAPTER_POLL_BYTES: usize = 64 * 1024;

struct TerminalTlsDrain {
    bytes: Box<[u8]>,
    len: usize,
    offset: usize,
    captured: bool,
}

impl TerminalTlsDrain {
    fn new() -> Self {
        Self {
            bytes: vec![0; TERMINAL_TLS_CAPACITY].into_boxed_slice(),
            len: 0,
            offset: 0,
            captured: false,
        }
    }
}

#[derive(Debug)]
struct TerminalTlsOverflow;

impl std::fmt::Display for TerminalTlsOverflow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Reality terminal TLS exceeds the fixed 66 KiB bound")
    }
}

impl std::error::Error for TerminalTlsOverflow {}

struct BoundedTerminalSink<'a>(&'a mut TerminalTlsDrain);

impl io::Write for BoundedTerminalSink<'_> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let end = self
            .0
            .len
            .checked_add(input.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, TerminalTlsOverflow))?;
        let Some(slot) = self.0.bytes.get_mut(self.0.len..end) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                TerminalTlsOverflow,
            ));
        };
        slot.copy_from_slice(input);
        self.0.len = end;
        Ok(input.len())
    }

    fn write_vectored(&mut self, buffers: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let total = buffers.iter().try_fold(0_usize, |total, buffer| {
            total
                .checked_add(buffer.len())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, TerminalTlsOverflow))
        })?;
        if total > self.0.bytes.len() - self.0.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                TerminalTlsOverflow,
            ));
        }
        for buffer in buffers {
            self.write(buffer)?;
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct AdapterPollBudget {
    operations: usize,
    bytes: usize,
}

impl AdapterPollBudget {
    fn new() -> Self {
        Self {
            operations: ADAPTER_POLL_OPERATIONS,
            bytes: ADAPTER_POLL_BYTES,
        }
    }

    fn spend(&mut self, bytes: usize) {
        self.operations = self.operations.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(bytes);
    }

    fn exhausted(&self, context: &mut Context<'_>) -> bool {
        if self.operations == 0 || self.bytes == 0 {
            context.waker().wake_by_ref();
            true
        } else {
            false
        }
    }
}

pub type EstablishedRealityAsyncStream<C = PhysicalRealityClientConnection, IO = TcpStream> =
    RustlsAsyncStream<C, IO>;

impl<C, IO> RustlsAsyncStream<C, IO> {
    /// Derive connection-bound material after a completed TLS handshake.
    /// The caller supplies the application label, context and output storage.
    ///
    /// # Errors
    /// Fails closed before handshake completion and after kernel handoff.
    /// An unsuccessful call clears the entire destination.
    pub fn export_keying_material<D: rustls::SideData>(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> io::Result<()>
    where
        C: std::ops::Deref<Target = rustls::ConnectionCommon<D>>,
    {
        use zeroize::Zeroize as _;

        let Some(connection) = self.state.connection.as_rustls() else {
            output.zeroize();
            return Err(io::ErrorKind::Unsupported.into());
        };
        if connection.is_handshaking() {
            output.zeroize();
            return Err(io::ErrorKind::NotConnected.into());
        }
        if let Err(error) = connection.export_keying_material(&mut *output, label, Some(context)) {
            output.zeroize();
            return Err(io::Error::other(error));
        }
        Ok(())
    }

    pub const fn inner_ref(&self) -> &IO {
        &self.io
    }
}

impl<C, IO> RustlsAsyncStream<C, IO>
where
    C: RustlsTlsConnection + Unpin,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    /// Wait for physical EOF after the authenticated TLS close when this socket carries HTTP/2.
    #[cfg(feature = "transport-xhttp")]
    pub fn enable_h2_peer_eof(&mut self) {
        self.state.h2_peer_eof = true;
    }

    /// Native H2's opt-in peer-close phase must distinguish authenticated TLS
    /// EOF from the original TCP EOF. Ordinary readers keep their old contract.
    pub fn poll_read_native_h2(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = output.filled().len();
        let has_room = output.remaining() != 0;
        match Pin::new(&mut *self).poll_plaintext(cx, output) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        if !has_room || output.filled().len() != before || !self.state.io_flags.sent_close_notify || self.state.io_flags.eof {
            return Poll::Ready(Ok(()));
        }
        // A nonempty-buffer plaintext read returned TLS EOF, after our own
        // close_notify. rustls read_tls now short-circuits without reading TCP,
        // so inspect the original socket strictly: extra bytes are an error,
        // never discarded and reported as a clean close.
        let mut byte = [0_u8; 1];
        let mut tail = ReadBuf::new(&mut byte);
        match Pin::new(&mut self.io).poll_read(cx, &mut tail) {
            Poll::Ready(Ok(())) if tail.filled().is_empty() => {
                self.state.io_flags.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(())) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bytes arrived after peer TLS close_notify during Native H2 retirement",
            ))),
            other => other,
        }
    }
}

impl RustlsAsyncStream<PhysicalRealityClientConnection> {
    /// Takes the same unique Tokio socket and one-shot physical TLS owner.
    /// The native connector remains responsible for phase and trust policy.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn from_reality(io: TcpStream, connection: PhysicalRealityClientConnection) -> Self {
        #[allow(
            unused_mut,
            reason = "stream is mutated only under test/test-support h2_security_gate instrumentation"
        )]
        let mut stream = Self::new(io, connection);
        stream
    }
}

impl<IO> RustlsAsyncStream<PhysicalRealityClientConnection, IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{


    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn from_reality_io(
        io: IO,
        connection: PhysicalRealityClientConnection,
    ) -> Self {
        Self::new(io, connection)
    }

    /// Grants direction requests only after the physical Reality identity was
    /// authenticated. A `WebPKI` fallback never acquires a raw bypass handle.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn direct_control(&mut self) -> io::Result<RealityDirectControl> {
        let Some(conn) = self.state.connection.as_rustls() else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Reality Direct is unavailable when kTLS is active",
            ));
        };
        if conn.connection().is_handshaking()
            || conn.verification_outcome()
                != RealityCertificateVerification::RealityAuthenticated
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Reality Direct requires a completed Reality-authenticated handshake",
            ));
        }
        Ok(self
            .state.direct_control
            .get_or_insert_with(RealityDirectControl::default)
            .clone())
    }

    /// Grants a Reality Direct handle while the session stays on Rustls, or returns
    /// `Ok(None)` when an authenticated non-Vision session has transitioned to kTLS.
    ///
    /// # Errors
    ///
    /// Returns `PermissionDenied` when the backend is transitioning, Vision is enabled
    /// on kTLS, or Reality authentication/handshake completion is not satisfied.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn direct_control_if_available(&mut self) -> io::Result<Option<RealityDirectControl>> {
        match &self.state.connection {
            ConnectionBackend::Rustls(_) => self.direct_control().map(Some),
            ConnectionBackend::Ktls(state) => {
                if self.state.vision_flow {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Reality Direct is unavailable when Vision is enabled on kTLS",
                    ));
                }
                if state.metadata().reality_verification
                    != Some(RealityCertificateVerification::RealityAuthenticated)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Reality Direct requires a Reality-authenticated kTLS session",
                    ));
                }
                Ok(None)
            }
            ConnectionBackend::Transitioning => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Reality Direct is unavailable while TLS backend is transitioning",
            )),
        }
    }

    #[cfg(all(
        any(test, feature = "test-support"),
        feature = "experimental-vless-raw-async"
    ))]
    pub fn from_test_ktls_state(
        io: IO,
        state: weneed_tls_certs::ktls_stream::ActiveKtlsState,
        vision_flow: bool,
    ) -> Self {
        Self {
            io,
            state: Box::new(RustlsStreamState {
                connection: ConnectionBackend::Ktls(Box::new(state)),
                io_flags: StreamIoFlags::default(),
                #[cfg(feature = "transport-xhttp")]
                h2_peer_eof: false,
                #[cfg(feature = "transport-xhttp")]
                explicit_flush: false,
                closure: TlsClosureSnapshot::default(),
                tls_record: TlsRecordBoundary::default(),
                direct_control: None,
                write_framing: WriteFraming::Tls,
                terminal_tls: None,
                handshake_addrs: None,
                ktls_plan: weneed_config_adapter::KtlsPlan { tx: true, rx: true },
                vision_flow,
                #[cfg(feature = "experimental-vless-raw-async")]
                reality_close_observer: RealityCloseObserverState::Unset,
            }),
            #[cfg(target_os = "linux")]
            tcp_probe: None,
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        match &self.state.connection {
            ConnectionBackend::Rustls(c) => c.connection().alpn_protocol(),
            ConnectionBackend::Ktls(state) => state.metadata().alpn_protocol.as_deref(),
            ConnectionBackend::Transitioning => None,
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn negotiated_protocol_version(&self) -> Option<ProtocolVersion> {
        match &self.state.connection {
            ConnectionBackend::Rustls(c) => c.connection().protocol_version(),
            ConnectionBackend::Ktls(state) => state.metadata().protocol_version,
            ConnectionBackend::Transitioning => None,
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn reality_verification(&self) -> RealityCertificateVerification {
        match &self.state.connection {
            ConnectionBackend::Rustls(c) => c.verification_outcome(),
            ConnectionBackend::Ktls(state) => state
                .metadata()
                .reality_verification
                .unwrap_or(RealityCertificateVerification::RealityAuthenticated),
            ConnectionBackend::Transitioning => RealityCertificateVerification::WebPkiFallback,
        }
    }

    /// Reuses rustls record/state processing, keeping typed TLS errors. The
    /// supplied pure check runs before every I/O step and after CPU progress.
    ///
    /// # Errors
    ///
    /// Returns `RealityClientRuntimeError` if validation, state transition, or transport execution fails.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub async fn complete_reality_client_handshake<C>(
        &mut self,
        check: C,
    ) -> Result<(), RealityClientRuntimeError>
    where
        C: Fn() -> Result<(), RealityClientRuntimeError>,
    {
        std::future::poll_fn(|context| self.poll_reality_client_handshake(context, &check)).await
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[allow(
        clippy::too_many_lines,
        reason = "Keep REALITY client TLS handshake progress, deadline checks, and alert flush in one poll"
    )]
    fn poll_reality_client_handshake<C>(
        &mut self,
        context: &mut Context<'_>,
        check: &C,
    ) -> Poll<Result<(), RealityClientRuntimeError>>
    where
        C: Fn() -> Result<(), RealityClientRuntimeError>,
    {
        loop {
            check()?;
            while self
                .state.connection
                .as_rustls()
                .is_some_and(|c| c.connection().wants_write())
            {
                check()?;
                match self.poll_write_tls(context) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(RealityClientRuntimeError::io(
                            "writing TLS handshake",
                            io::Error::new(io::ErrorKind::WriteZero, "TLS writer made no progress"),
                        )));
                    }
                    Poll::Ready(Ok(_)) => self.state.io_flags.need_flush = true,
                    Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                        // Preserve the synchronous handshake's retry on this
                        // socket, yielding so other shared-runtime work runs.
                        check()?;
                        context.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(RealityClientRuntimeError::io(
                            "writing TLS handshake",
                            error,
                        )));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            check()?;
            if self
                .state.connection
                .as_rustls()
                .is_none_or(|c| !c.connection().is_handshaking())
            {
                return match self.poll_flush_tls(context) {
                    Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                        check()?;
                        context.waker().wake_by_ref();
                        Poll::Pending
                    }
                    result => result.map(|result| {
                        result.map_err(|error| {
                            RealityClientRuntimeError::io("flushing TLS handshake", error)
                        })
                    }),
                };
            }
            if self
                .state.connection
                .as_rustls()
                .is_none_or(|c| !c.connection().wants_read())
            {
                return Poll::Ready(Err(RealityClientRuntimeError::HandshakeStalled));
            }
            check()?;
            match self.poll_read_tls_raw(context) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(RealityClientRuntimeError::UnexpectedHandshakeEof));
                }
                Poll::Ready(Ok(_)) => {
                    let processed = match self.state.connection.as_rustls_mut() {
                        Some(c) => c.connection_mut().process_new_packets(),
                        None => {
                            return Poll::Ready(Err(RealityClientRuntimeError::HandshakeStalled));
                        }
                    };
                    processed?;
                    check()?;
                }
                Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                    check()?;
                    context.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(RealityClientRuntimeError::io(
                        "reading TLS handshake",
                        error,
                    )));
                }
                Poll::Pending => {
                    return Poll::Pending;
                }
            }
        }
    }
}

impl RustlsAsyncStream<PhysicalRealityClientConnection> {
    /// Converts a completed blocking handshake for use by a Tokio runtime.
    ///
    /// This must run while entered into a Tokio runtime with I/O enabled.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn from_established(stream: RealityClientStream) -> io::Result<Self> {
        let (socket, connection, tls_record, direct_control, direct_write, sent_close_notify) =
            stream.into_async_parts()?;
        socket.set_nonblocking(true)?;
        let io = TcpStream::from_std(socket)?;
        let mut stream = Self::new(io, connection);
        stream.state.tls_record = tls_record;
        stream.state.direct_control = direct_control;
        stream.state.write_framing = if direct_write {
            WriteFraming::Direct
        } else {
            WriteFraming::Tls
        };
        stream.state.io_flags.sent_close_notify = sent_close_notify;
        Ok(stream)
    }
}

impl RustlsAsyncStream<ServerConnection> {
    pub fn from_server(io: TcpStream, connection: ServerConnection) -> Self {
        Self::new(io, connection)
    }
}

impl<IO> RustlsAsyncStream<ServerConnection, IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    /// Opt in only for a message writer that flushes every delivery unit.
    /// This lets its last data record and the local alert share one system
    /// write. The record boundaries and ordinary stream writes are unchanged.
    #[cfg(feature = "transport-xhttp")]
    pub fn enable_explicit_flush(&mut self) {
        self.state.explicit_flush = true;
    }

    /// Resumes an authenticated test peer without losing a partial TLS record.
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
    pub fn from_server_record_boundary(
        io: IO,
        connection: ServerConnection,
        boundary: TlsRecordBoundary,
    ) -> Self {
        let mut stream = Self::new(io, connection);
        stream.state.tls_record = boundary;
        stream
    }

    /// Only the authenticated Reality handshake owner can create this proof.
    /// Ordinary TLS construction never grants a raw bypass control.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn server_direct_control(
        &mut self,
        _proof: crate::hooks::AuthenticatedRealityServerProof,
    ) -> io::Result<RealityDirectControl> {
        let Some(conn) = self.state.connection.as_rustls() else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Reality server Direct is incompatible with active kTLS",
            ));
        };
        if conn.is_handshaking()
            || conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || self.state.io_flags.sent_close_notify
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Reality server Direct requires its completed authenticated TLS1.3 owner",
            ));
        }
        Ok(self
            .state.direct_control
            .get_or_insert_with(RealityDirectControl::default)
            .clone())
    }

    /// Grants a raw bypass control for a completed plain TLS 1.3 server stream
    /// on pure-TCP carriers. Never grants direct control on TLS 1.2, incomplete
    /// handshakes, active kTLS, or after local `close_notify` has been sent.
    ///
    /// # Errors
    ///
    /// Returns `PermissionDenied` if the stream is not a completed non-kTLS
    /// TLS 1.3 server connection without prior local `close_notify`.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn tls_server_direct_control(&mut self) -> io::Result<RealityDirectControl> {
        let Some(conn) = self.state.connection.as_rustls() else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TLS server Direct is incompatible with active kTLS",
            ));
        };
        if conn.is_handshaking()
            || conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || self.state.io_flags.sent_close_notify
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TLS server Direct requires a completed TLS 1.3 handshake before close_notify",
            ));
        }
        Ok(self
            .state.direct_control
            .get_or_insert_with(RealityDirectControl::default)
            .clone())
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn complete_server_handshake(&mut self) -> io::Result<()> {
        std::future::poll_fn(|context| self.poll_complete_server_handshake(context)).await
    }

    /// Retire an already rejected WSS TLS handshake without losing a queued
    /// fatal alert to TCP reset. The caller retains the original TLS error and
    /// supplies the original absolute budget/cancellation around this future.
    /// No application bytes are accepted or delivered on this terminal path.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn finish_rejected_handshake(&mut self) -> io::Result<()> {
        let mut write_shutdown = false;
        std::future::poll_fn(|cx| {
            let mut budget = AdapterPollBudget::new();
            while self.state.connection.as_rustls().is_some_and(ServerConnection::wants_write) {
                if budget.exhausted(cx) {
                    return Poll::Pending;
                }
                match self.poll_write_tls(cx) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(count)) => budget.spend(count),
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            if !write_shutdown {
                match Pin::new(&mut self.io).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => write_shutdown = true,
                    other => return other,
                }
            }
            // Handshake rejection is permanent. Drain only the failed carrier
            // so unread ClientHello/CCS bytes cannot turn the sent alert into RST.
            let mut discarded = [0_u8; 1024];
            loop {
                if budget.exhausted(cx) {
                    return Poll::Pending;
                }
                let mut read = ReadBuf::new(&mut discarded);
                match Pin::new(&mut self.io).poll_read(cx, &mut read) {
                    Poll::Ready(Ok(())) if read.filled().is_empty() => return Poll::Ready(Ok(())),
                    Poll::Ready(Ok(())) => budget.spend(read.filled().len()),
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        })
        .await
    }

    pub fn negotiated_server_alpn(&self) -> Option<&[u8]> {
        match &self.state.connection {
            ConnectionBackend::Rustls(c) => c.alpn_protocol(),
            ConnectionBackend::Ktls(state) => state.metadata().alpn_protocol.as_deref(),
            ConnectionBackend::Transitioning => None,
        }
    }

    pub fn peer_certificates(&self) -> Option<&[rustls::pki_types::CertificateDer<'static>]> {
        match &self.state.connection {
            ConnectionBackend::Rustls(c) => c.peer_certificates(),
            ConnectionBackend::Ktls(state) => state.metadata().peer_certificates.as_deref(),
            ConnectionBackend::Transitioning => None,
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn negotiated_protocol_version(&self) -> Option<ProtocolVersion> {
        match &self.state.connection {
            ConnectionBackend::Rustls(c) => c.protocol_version(),
            ConnectionBackend::Ktls(state) => state.metadata().protocol_version,
            ConnectionBackend::Transitioning => None,
        }
    }

    pub fn requested_server_name(&self) -> Option<&str> {
        match &self.state.connection {
            ConnectionBackend::Rustls(c) => c.server_name(),
            ConnectionBackend::Ktls(state) => state.metadata().server_name.as_deref(),
            ConnectionBackend::Transitioning => None,
        }
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.state.connection {
            ConnectionBackend::Rustls(c) => c.alpn_protocol(),
            ConnectionBackend::Ktls(state) => state.metadata().alpn_protocol.as_deref(),
            ConnectionBackend::Transitioning => None,
        }
    }

    fn poll_complete_server_handshake(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let tls13_post_handshake = self.state.connection.as_rustls().is_some_and(|c| {
                !c.is_handshaking() && c.protocol_version() == Some(ProtocolVersion::TLSv1_3)
            });
            while self.state.connection.as_rustls().is_some_and(ServerConnection::wants_write) {
                match self.poll_write_tls(context) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(_)) => self.state.io_flags.need_flush = true,
                    Poll::Ready(Err(error))
                        if tls13_post_handshake && is_peer_closed_write_error(&error) =>
                    {
                        self.state.io_flags.need_flush = false;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.state.connection.as_rustls().is_none_or(|c| !c.is_handshaking()) {
                return match self.poll_flush_tls(context) {
                    Poll::Ready(Err(error))
                        if tls13_post_handshake && is_peer_closed_write_error(&error) =>
                    {
                        self.state.io_flags.need_flush = false;
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                };
            }
            match self.poll_read_tls(context) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

fn is_peer_closed_write_error(error: &io::Error) -> bool {
    #[cfg(target_vendor = "apple")]
    let apple_closing_write = error.raw_os_error() == Some(libc::EPROTOTYPE);
    #[cfg(not(target_vendor = "apple"))]
    let apple_closing_write = false;

    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
    ) || apple_closing_write
}

impl<IO> RustlsAsyncStream<ServerConnection, IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn try_activate_server_ktls(&mut self) -> io::Result<()> {
        if !matches!(self.state.connection, ConnectionBackend::Rustls(_)) {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            self.tcp_probe = Some(crate::hooks::probe_ktls_socket::<IO>);
        }
        let ConnectionBackend::Rustls(conn) =
            std::mem::replace(&mut self.state.connection, ConnectionBackend::Transitioning)
        else {
            return Ok(());
        };
        match crate::hooks::try_activate_server_ktls(
            &self.io,
            conn,
            self.state.ktls_plan,
            self.state.vision_flow,
            self.state.direct_control.is_some(),
            self.state.tls_record.is_at_record_boundary(),
        ) {
            Ok(weneed_tls_certs::ktls_stream::KtlsActivation::Activated(active)) => {
                self.state.connection = ConnectionBackend::Ktls(active);
                Ok(())
            }
            Ok(weneed_tls_certs::ktls_stream::KtlsActivation::LeaveInRustls(conn)) => {
                self.state.connection = ConnectionBackend::Rustls(conn);
                Ok(())
            }
            Err(err) => {
                self.state.connection = ConnectionBackend::Transitioning;
                Err(err)
            }
        }
    }
}

impl<IO> RustlsAsyncStream<PhysicalRealityClientConnection, IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn try_activate_reality_client_ktls(&mut self) -> io::Result<()> {
        if !matches!(self.state.connection, ConnectionBackend::Rustls(_)) {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            self.tcp_probe = Some(crate::hooks::probe_ktls_socket::<IO>);
        }
        let ConnectionBackend::Rustls(conn) =
            std::mem::replace(&mut self.state.connection, ConnectionBackend::Transitioning)
        else {
            return Ok(());
        };
        match crate::hooks::try_activate_reality_client_ktls(
            &self.io,
            conn,
            self.state.ktls_plan,
            self.state.vision_flow,
            self.state.direct_control.is_some(),
            self.state.tls_record.is_at_record_boundary(),
        ) {
            Ok(weneed_tls_certs::ktls_stream::KtlsActivation::Activated(active)) => {
                self.state.connection = ConnectionBackend::Ktls(active);
                Ok(())
            }
            Ok(weneed_tls_certs::ktls_stream::KtlsActivation::LeaveInRustls(conn)) => {
                self.state.connection = ConnectionBackend::Rustls(conn);
                Ok(())
            }
            Err(err) => {
                self.state.connection = ConnectionBackend::Transitioning;
                Err(err)
            }
        }
    }
}

impl RustlsAsyncStream<ServerConnection> {
    /// Converts one authenticated server handoff for use by a Tokio runtime.
    ///
    /// This must run while entered into a Tokio runtime with I/O enabled. The
    /// cancellation token and poll interval are returned to the physical-H2
    /// owner rather than hidden inside the byte adapter: cancellation must
    /// start protocol-aware H2 shutdown before the TLS writer is interrupted.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn from_authenticated_handoff(
        handoff: AuthenticatedRelayHandoff,
    ) -> io::Result<(Self, CancellationToken, Duration)> {
        let (connection, socket, cancellation, cancellation_poll) = handoff.into_parts();
        socket.set_nonblocking(true)?;
        let io = TcpStream::from_std(socket)?;
        Ok((Self::new(io, connection), cancellation, cancellation_poll))
    }
}

impl RustlsAsyncStream<ClientConnection> {
    pub fn from_client(io: TcpStream, connection: ClientConnection) -> Self {
        Self::new(io, connection)
    }
}

impl<IO> RustlsAsyncStream<ClientConnection, IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        match &self.state.connection {
            ConnectionBackend::Rustls(c) => c.alpn_protocol(),
            ConnectionBackend::Ktls(state) => state.metadata().alpn_protocol.as_deref(),
            ConnectionBackend::Transitioning => None,
        }
    }

    pub fn negotiated_protocol_version(&self) -> Option<ProtocolVersion> {
        match &self.state.connection {
            ConnectionBackend::Rustls(c) => c.protocol_version(),
            ConnectionBackend::Ktls(state) => state.metadata().protocol_version,
            ConnectionBackend::Transitioning => None,
        }
    }

    pub fn peer_certificates(&self) -> Option<&[rustls::pki_types::CertificateDer<'static>]> {
        match &self.state.connection {
            ConnectionBackend::Rustls(c) => c.peer_certificates(),
            ConnectionBackend::Ktls(state) => state.metadata().peer_certificates.as_deref(),
            ConnectionBackend::Transitioning => None,
        }
    }

    /// Grants a raw bypass control for a completed plain TLS 1.3 client stream
    /// on pure-TCP carriers, or returns `Ok(None)` when TLS 1.2 was negotiated
    /// or a non-Vision session has transitioned to kTLS.
    ///
    /// # Errors
    ///
    /// Returns `PermissionDenied` if the backend is transitioning, if Vision is
    /// enabled on an active kTLS session, or if the TLS handshake is incomplete
    /// or has already sent `close_notify`.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn client_tls_direct_control_if_available(
        &mut self,
    ) -> io::Result<Option<RealityDirectControl>> {
        match &self.state.connection {
            ConnectionBackend::Rustls(conn) => {
                if conn.is_handshaking() || self.state.io_flags.sent_close_notify {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "TLS client Direct requires a completed handshake before close_notify",
                    ));
                }
                if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
                    return Ok(None);
                }
                Ok(Some(
                    self.state
                        .direct_control
                        .get_or_insert_with(RealityDirectControl::default)
                        .clone(),
                ))
            }
            ConnectionBackend::Ktls(_) => {
                if self.state.vision_flow {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "TLS client Direct is unavailable when Vision is enabled on kTLS",
                    ));
                }
                Ok(None)
            }
            ConnectionBackend::Transitioning => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TLS client Direct is unavailable while TLS backend is transitioning",
            )),
        }
    }
}

impl<IO> RustlsAsyncStream<ClientConnection, IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn complete_client_handshake(&mut self) -> io::Result<()> {
        std::future::poll_fn(|context| self.poll_complete_client_handshake(context)).await
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn try_activate_client_ktls(&mut self) -> io::Result<()> {
        if !matches!(self.state.connection, ConnectionBackend::Rustls(_)) {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            self.tcp_probe = Some(crate::hooks::probe_ktls_socket::<IO>);
        }
        let ConnectionBackend::Rustls(conn) =
            std::mem::replace(&mut self.state.connection, ConnectionBackend::Transitioning)
        else {
            return Ok(());
        };
        match crate::hooks::try_activate_client_ktls(
            &self.io,
            conn,
            self.state.ktls_plan,
            self.state.vision_flow,
            self.state.tls_record.is_at_record_boundary(),
        ) {
            Ok(weneed_tls_certs::ktls_stream::KtlsActivation::Activated(active)) => {
                self.state.connection = ConnectionBackend::Ktls(active);
                Ok(())
            }
            Ok(weneed_tls_certs::ktls_stream::KtlsActivation::LeaveInRustls(conn)) => {
                self.state.connection = ConnectionBackend::Rustls(conn);
                Ok(())
            }
            Err(err) => {
                self.state.connection = ConnectionBackend::Transitioning;
                Err(err)
            }
        }
    }

    pub fn poll_complete_client_handshake(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            while self.state.connection.as_rustls().is_some_and(ClientConnection::wants_write) {
                match self.poll_write_tls(context) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(_)) => self.state.io_flags.need_flush = true,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.state.connection.as_rustls().is_none_or(|c| !c.is_handshaking()) {
                match self.poll_flush_tls(context) {
                    Poll::Ready(Ok(())) => {
                        self.try_activate_client_ktls()?;
                        return Poll::Ready(Ok(()));
                    }
                    other => return other,
                }
            }
            match self.poll_read_tls(context) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<C, IO> RustlsAsyncStream<C, IO>
where
    C: RustlsTlsConnection,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(io: IO, connection: C) -> Self {
        Self {
            io,
            state: Box::new(RustlsStreamState {
                connection: ConnectionBackend::Rustls(connection),
                io_flags: StreamIoFlags::default(),
                #[cfg(feature = "transport-xhttp")]
                h2_peer_eof: false,
                #[cfg(feature = "transport-xhttp")]
                explicit_flush: false,
                closure: TlsClosureSnapshot::default(),
                tls_record: TlsRecordBoundary::default(),
                direct_control: None,
                write_framing: WriteFraming::Tls,
                terminal_tls: None,
                handshake_addrs: None,
                ktls_plan: weneed_config_adapter::KtlsPlan::default(),
                vision_flow: false,
                #[cfg(feature = "experimental-vless-raw-async")]
                reality_close_observer: RealityCloseObserverState::Unset,
            }),
            #[cfg(target_os = "linux")]
            tcp_probe: None,
        }
    }

    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn test_ktls_backends(
        &self,
    ) -> Option<(weneed_tls_certs::ktls_stream::KtlsTestBackend, weneed_tls_certs::ktls_stream::KtlsTestBackend)> {
        use weneed_tls_certs::ktls_stream::KtlsTestBackend;
        match &self.state.connection {
            ConnectionBackend::Rustls(_) => Some((KtlsTestBackend::Rustls, KtlsTestBackend::Rustls)),
            ConnectionBackend::Ktls(state) => Some(state.test_ktls_backends()),
            ConnectionBackend::Transitioning => None,
        }
    }

    #[must_use]
    pub fn with_handshake_addrs(
        mut self,
        peer_ip: Option<std::net::IpAddr>,
        local_ip: Option<std::net::IpAddr>,
    ) -> Self {
        self.state.handshake_addrs = Some((peer_ip, local_ip));
        self
    }

    #[must_use]
    pub fn with_ktls_plan(
        mut self,
        ktls_plan: weneed_config_adapter::KtlsPlan,
        vision_flow: bool,
    ) -> Self {
        self.state.ktls_plan = ktls_plan;
        self.state.vision_flow = vision_flow;
        self
    }

    #[must_use]
    pub fn with_vision_flow(mut self, vision_flow: bool) -> Self {
        self.state.vision_flow = self.state.vision_flow || vision_flow;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn vision_flow_enabled(&self) -> bool {
        self.state.vision_flow
    }

    #[must_use]
    pub fn with_client_config_ktls(
        self,
        cfg: &std::sync::Arc<rustls::ClientConfig>,
    ) -> Self {
        let extras = weneed_tls_certs::raw_tls_config::lookup_client_config_extras(cfg);
        self.with_ktls_plan(extras.ktls, extras.vision_flow)
    }

    #[must_use]
    pub fn with_server_config_ktls(
        self,
        cfg: &std::sync::Arc<rustls::ServerConfig>,
    ) -> Self {
        if let Some(extras) = weneed_tls_certs::raw_tls_config::lookup_server_config_extras(cfg) {
            self.with_ktls_plan(extras.ktls, extras.vision_flow)
        } else {
            self
        }
    }

    pub fn map_io<IO2: 'static>(self, f: impl FnOnce(IO) -> IO2) -> RustlsAsyncStream<C, IO2> {
        RustlsAsyncStream {
            io: f(self.io),
            state: self.state,
            #[cfg(target_os = "linux")]
            tcp_probe: Some(crate::hooks::probe_ktls_socket::<IO2>),
        }
    }

    #[cfg(any(feature = "transport-ws", feature = "experimental-vless-raw-async"))]
    #[must_use]
    pub fn closure_snapshot(&self) -> TlsClosureSnapshot {
        self.state.closure
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn direct_write_requested(&self) -> bool {
        self.state.write_framing != WriteFraming::Tls
            || self
                .state
                .direct_control
                .as_ref()
                .is_some_and(RealityDirectControl::write_requested)
    }

    fn observe_tls_failure(&mut self, operation: TlsFailureOperation, error: &io::Error) {
        let source = if error
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>)
        {
            TlsFailureSource::Tls
        } else {
            TlsFailureSource::Io
        };
        self.state.closure.fail(operation, source, error);
    }

    fn plaintext_read_error(&mut self, error: io::Error) -> io::Error {
        let operation = TlsFailureOperation::ReadPlaintext;
        let boundary = match &self.state.connection {
            ConnectionBackend::Rustls(_) if self.state.io_flags.eof => {
                Some(self.state.tls_record.is_at_record_boundary())
            }
            ConnectionBackend::Ktls(state) => state.observed_eof_boundary(),
            ConnectionBackend::Rustls(_) | ConnectionBackend::Transitioning => None,
        };
        if error.kind() == io::ErrorKind::UnexpectedEof
            && let Some(at_boundary) = boundary
            && !error.get_ref().is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>)
        {
            let source = if at_boundary {
                TlsFailureSource::MissingCloseNotify
            } else {
                TlsFailureSource::TruncatedRecord
            };
            let error = self.state.closure.after_local_shutdown(error, at_boundary);
            self.state.closure.fail(operation, source, &error);
            return error;
        }
        self.observe_tls_failure(operation, &error);
        error
    }

    pub fn is_at_tls_record_boundary(&self) -> bool {
        match &self.state.connection {
            ConnectionBackend::Rustls(_) => self.state.tls_record.is_at_record_boundary(),
            ConnectionBackend::Ktls(state) => state.is_at_record_boundary(),
            ConnectionBackend::Transitioning => false,
        }
    }

    /// Reality has no directional close timer. Observe only its actual
    /// completed shutdown; ordinary TLS continues its existing relay counts.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn observe_reality_close<O: crate::hooks::RealityCloseObserver + Clone>(
        &mut self,
        observer: &O,
    ) {
        if !matches!(
            self.state.reality_close_observer,
            RealityCloseObserverState::Reported
        ) {
            self.state.reality_close_observer =
                RealityCloseObserverState::Active(std::sync::Arc::new(observer.clone()));
        }
    }

    fn poll_read_tls_raw(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let state = &mut *self.state;
        let Some(conn) = state.connection.as_rustls_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "poll_read_tls_raw called while kTLS backend is active",
            )));
        };
        let mut adapter = SyncReadAdapter {
            io: &mut self.io,
            cx,
        };
        let result = conn.read_tls(&mut state.tls_record.reader(&mut adapter));
        match result {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(error) => {
                self.observe_tls_failure(TlsFailureOperation::Read, &error);
                Poll::Ready(Err(error))
            }
            result => Poll::Ready(result),
        }
    }

    fn poll_read_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let read = match self.poll_read_tls_raw(cx) {
            Poll::Ready(Ok(read)) => read,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        let addr_guard = self
            .state.handshake_addrs
            .map(|(peer_ip, local_ip)| weneed_tls_certs::raw_tls_config::enter_tls_handshake_addrs(peer_ip, local_ip));
        let state = &mut *self.state;
        let Some(conn) = state.connection.as_rustls_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "poll_read_tls called while kTLS backend is active",
            )));
        };
        let processed = conn.process_new_packets();
        drop(addr_guard);
        match processed {
            Err(error) => {
                let error = io::Error::new(io::ErrorKind::InvalidData, error);
                self.observe_tls_failure(TlsFailureOperation::ProcessPackets, &error);
                if self.state.write_framing == WriteFraming::Tls
                    && !self
                        .state
                        .direct_control
                        .as_ref()
                        .is_some_and(RealityDirectControl::write_requested)
                {
                    let _ = self.poll_write_tls(cx);
                }
                return Poll::Ready(Err(error));
            }
            Ok(true) => {
                self.state.closure
                    .peer_close_notify_at
                    .get_or_insert_with(Instant::now);
            }
            Ok(false) => {}
        }
        Poll::Ready(Ok(read))
    }

    fn poll_write_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let Some(conn) = self.state.connection.as_rustls_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "poll_write_tls called while kTLS backend is active",
            )));
        };
        let mut adapter = SyncWriteAdapter {
            io: &mut self.io,
            cx,
            #[cfg(feature = "transport-xhttp")]
            gather: self.state.explicit_flush && self.state.io_flags.sent_close_notify,
        };
        let result = conn.write_tls(&mut adapter);
        let wants_write_after = conn.wants_write();
        match result {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(error) => {
                self.observe_tls_failure(TlsFailureOperation::Write, &error);
                Poll::Ready(Err(error))
            }
            Ok(count) => {
                if count == 0 {
                    self.observe_tls_failure(
                        TlsFailureOperation::Write,
                        &io::Error::from(io::ErrorKind::WriteZero),
                    );
                }
                if count > 0 && self.state.io_flags.sent_close_notify && !wants_write_after {
                    self.state.closure
                        .local_close_notify_written_at
                        .get_or_insert_with(Instant::now);
                }
                Poll::Ready(Ok(count))
            }
        }
    }

    /// Finish local TLS output without claiming native TCP shutdown success.
    pub fn poll_flush_close_notify(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state.write_framing != WriteFraming::Tls {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS notification phase requires TLS write framing",
            )));
        }
        if !self.state.io_flags.sent_close_notify {
            match &mut self.state.connection {
                ConnectionBackend::Rustls(conn) => conn.send_close_notify(),
                ConnectionBackend::Ktls(state) => {
                    if let Err(err) = state.queue_close_notify() {
                        self.observe_tls_failure(TlsFailureOperation::Write, &err);
                        return Poll::Ready(Err(err));
                    }
                }
                ConnectionBackend::Transitioning => {
                    return Poll::Ready(Err(io::Error::other("TLS backend unavailable")));
                }
            }
            self.state.io_flags.need_flush = true;
            self.state.io_flags.sent_close_notify = true;
            self.state.closure.local_close_notify_queued_at = Some(Instant::now());
        }
        self.poll_flush_tls(cx)
    }

    /// WSS retirement delegates the original carrier result without adding an
    /// error-to-success mapping. The selected carrier keeps its own contract.
    #[cfg(feature = "transport-ws")]
    pub fn poll_wss_carrier_shutdown(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.state.write_framing != WriteFraming::Tls
            || !self.state.io_flags.sent_close_notify
            || self.state.closure.local_close_notify_flushed_at.is_none()
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WSS native retirement preceded TLS notification flush",
            )));
        }
        let result = Pin::new(&mut self.io).poll_shutdown(cx);
        match &result {
            Poll::Ready(Ok(())) => {
                self.state.closure
                    .local_shutdown_at
                    .get_or_insert_with(Instant::now);
            }
            Poll::Ready(Err(error)) => {
                self.observe_tls_failure(TlsFailureOperation::Shutdown, error);
            }
            Poll::Pending => {}
        }
        result
    }

    fn poll_flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let ConnectionBackend::Ktls(_) = &self.state.connection {
            let this = &mut *self;
            let ConnectionBackend::Ktls(state) = &mut this.state.connection else {
                unreachable!("checked Ktls variant above");
            };
            let result = state.poll_flush(
                &mut this.io,
                #[cfg(target_os = "linux")]
                this.tcp_probe,
                cx,
            );
            return match result {
                Poll::Ready(Ok(())) => {
                    this.state.io_flags.need_flush = false;
                    if this.state.io_flags.sent_close_notify {
                        let now = Instant::now();
                        this.state.closure.local_close_notify_written_at.get_or_insert(now);
                        this.state.closure.local_close_notify_flushed_at.get_or_insert(now);
                    }
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(error)) => {
                    this.observe_tls_failure(TlsFailureOperation::Flush, &error);
                    Poll::Ready(Err(error))
                }
                Poll::Pending => Poll::Pending,
            };
        }
        match &mut self.state.connection {
            ConnectionBackend::Rustls(conn) => {
                if let Err(error) = conn.flush_plaintext() {
                    self.observe_tls_failure(TlsFailureOperation::FlushPlaintext, &error);
                    return Poll::Ready(Err(error));
                }
                let mut budget = AdapterPollBudget::new();
                while self.state.connection.as_rustls().is_some_and(RustlsTlsConnection::wants_write) {
                    if budget.exhausted(cx) {
                        return Poll::Pending;
                    }
                    match self.poll_write_tls(cx) {
                        Poll::Ready(Ok(0)) => {
                            let error = io::Error::from(io::ErrorKind::WriteZero);
                            self.observe_tls_failure(TlsFailureOperation::Write, &error);
                            return Poll::Ready(Err(error));
                        }
                        Poll::Ready(Ok(count)) => {
                            self.state.io_flags.need_flush = true;
                            budget.spend(count);
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                if self.state.io_flags.need_flush {
                    match Pin::new(&mut self.io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.state.io_flags.need_flush = false,
                        Poll::Ready(Err(error)) => {
                            self.observe_tls_failure(TlsFailureOperation::Flush, &error);
                            return Poll::Ready(Err(error));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                if self.state.io_flags.sent_close_notify {
                    self.state.closure
                        .local_close_notify_flushed_at
                        .get_or_insert_with(Instant::now);
                }
                Poll::Ready(Ok(()))
            }
            ConnectionBackend::Ktls(_) => unreachable!("handled Ktls variant above"),
            ConnectionBackend::Transitioning => {
                Poll::Ready(Err(io::Error::other("TLS backend unavailable")))
            }
        }
    }

    /// Observes actual raw reads without changing the delegated IO result.
    fn poll_read_direct(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let initial_len = buffer.filled().len();
        if let Some(control) = &self.state.direct_control {
            control.commit_read();
        }
        let result = Pin::new(&mut self.io).poll_read(cx, buffer);
        if matches!(&result, Poll::Ready(Ok(())))
            && let Some(control) = &self.state.direct_control
        {
            control.raw_read_add(buffer.filled().len() - initial_len);
        }
        result
    }

    /// Capture the old writer before any reverse TLS input can add output.
    /// This is pure bounded CPU work; a quota yield always self-wakes.
    fn poll_freeze_terminal_tls(
        &mut self,
        cx: &mut Context<'_>,
        budget: &mut AdapterPollBudget,
    ) -> Poll<io::Result<()>> {
        if self.state.write_framing == WriteFraming::Direct
            || !self
                .state.direct_control
                .as_ref()
                .is_some_and(RealityDirectControl::write_requested)
        {
            return Poll::Ready(Ok(()));
        }
        if self.state.write_framing == WriteFraming::Tls {
            if self.state.io_flags.sent_close_notify {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Reality TLS write direction is already closing",
                )));
            }
            let Some(conn) = self.state.connection.as_rustls_mut() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Reality Direct freeze is unavailable when kTLS is active",
                )));
            };
            conn.flush_plaintext()?;
            self.state.terminal_tls = Some(TerminalTlsDrain::new());
            self.state.write_framing = WriteFraming::TerminalTlsDrain;
        }
        if self
            .state.terminal_tls
            .as_ref()
            .is_some_and(|terminal| terminal.captured)
        {
            return Poll::Ready(Ok(()));
        }
        let state = &mut *self.state;
        let Some(conn) = state.connection.as_rustls_mut() else {
            return Poll::Ready(Ok(()));
        };
        let Some(terminal) = state.terminal_tls.as_mut() else {
            return Poll::Ready(Err(io::Error::other(
                "missing terminal TLS drain owner during freeze",
            )));
        };
        while conn.wants_write() {
            if budget.exhausted(cx) {
                return Poll::Pending;
            }
            let count = conn.write_tls(&mut BoundedTerminalSink(terminal))?;
            if count == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            budget.spend(count);
        }
        terminal.captured = true;
        Poll::Ready(Ok(()))
    }

    /// Public `write_tls` consumes only newly generated control output here.
    /// A deferred peer-KU reply with `wants_write=false` remains coalesced in
    /// rustls; raw writers never call the plaintext writer to materialize it.
    fn poll_discard_terminal_control(
        &mut self,
        cx: &mut Context<'_>,
        budget: &mut AdapterPollBudget,
    ) -> Poll<io::Result<()>> {
        if self.state.write_framing == WriteFraming::Tls {
            return Poll::Ready(Ok(()));
        }
        debug_assert!(
            self.state.write_framing == WriteFraming::Direct
                || self
                    .state.terminal_tls
                    .as_ref()
                    .is_some_and(|terminal| terminal.captured)
        );
        let Some(conn) = self.state.connection.as_rustls_mut() else {
            return Poll::Ready(Ok(()));
        };
        while conn.wants_write() {
            if budget.exhausted(cx) {
                return Poll::Pending;
            }
            let count = conn.write_tls(&mut io::sink())?;
            if count == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            budget.spend(count);
        }
        Poll::Ready(Ok(()))
    }

    /// Socket Pending blocks write commitment, never reverse TLS reads.
    /// The frozen FIFO is the only source, with offsets advanced on Ok(n).
    fn poll_drain_terminal_tls(
        &mut self,
        cx: &mut Context<'_>,
        budget: &mut AdapterPollBudget,
    ) -> Poll<io::Result<()>> {
        if self.state.write_framing != WriteFraming::TerminalTlsDrain {
            return Poll::Ready(Ok(()));
        }
        debug_assert!(
            self.state.terminal_tls
                .as_ref()
                .is_some_and(|terminal| terminal.captured)
        );
        loop {
            let Some(terminal) = self.state.terminal_tls.as_ref() else {
                return Poll::Ready(Err(io::Error::other(
                    "missing terminal TLS drain owner during drain",
                )));
            };
            if terminal.offset == terminal.len {
                break;
            }
            if budget.exhausted(cx) {
                return Poll::Pending;
            }
            let end = terminal.len.min(terminal.offset + budget.bytes);
            let Some(slice) = terminal.bytes.get(terminal.offset..end) else {
                return Poll::Ready(Err(io::Error::other(
                    "terminal TLS drain offset out of bounds",
                )));
            };
            match Pin::new(&mut self.io).poll_write(cx, slice) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(count)) => {
                    if let Some(terminal) = self.state.terminal_tls.as_mut() {
                        terminal.offset += count;
                    }
                    self.state.io_flags.need_flush = true;
                    budget.spend(count);
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if budget.exhausted(cx) {
            return Poll::Pending;
        }
        match Pin::new(&mut self.io).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.state.io_flags.need_flush = false;
                self.state.terminal_tls = None;
                self.state.write_framing = WriteFraming::Direct;
                if let Some(control) = &self.state.direct_control {
                    control.commit_write();
                }
                budget.spend(0);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn poll_prepare_direct_write(
        &mut self,
        cx: &mut Context<'_>,
        budget: &mut AdapterPollBudget,
    ) -> Poll<io::Result<()>> {
        match self.poll_freeze_terminal_tls(cx, budget) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        match self.poll_discard_terminal_control(cx, budget) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        self.poll_drain_terminal_tls(cx, budget)
    }
}

impl<C, IO> RustlsAsyncStream<C, IO>
where
    C: RustlsTlsConnection + Unpin,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    #[allow(
        clippy::too_many_lines,
        reason = "Keep TLS, kTLS, and Vision direct-read boundary transitions in one AsyncRead poll"
    )]
    fn poll_plaintext(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut budget = AdapterPollBudget::new();
        match self.poll_freeze_terminal_tls(cx, &mut budget) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        match self.poll_discard_terminal_control(cx, &mut budget) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        // Freeze precedes reading; draining the physical socket is optional
        // on a read poll. Both last frames may be socket-backpressured.
        if let Poll::Ready(Err(error)) = self.poll_drain_terminal_tls(cx, &mut budget) {
            return Poll::Ready(Err(error));
        }
        let direct_read = self
            .state.direct_control
            .as_ref()
            .is_some_and(RealityDirectControl::read_requested);
        if let ConnectionBackend::Ktls(_) = &self.state.connection {
            if direct_read {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Reality Direct read is incompatible with active kTLS",
                )));
            }
            if self.state.io_flags.eof {
                return Poll::Ready(Ok(()));
            }
            let this = &mut *self;
            let ConnectionBackend::Ktls(state) = &mut this.state.connection else {
                unreachable!("checked Ktls variant above");
            };
            let res = state.poll_read(
                &mut this.io,
                #[cfg(target_os = "linux")]
                this.tcp_probe,
                cx,
                buffer,
            );
            return match res {
                Poll::Ready(Ok(peer_closed)) => {
                    if peer_closed {
                        this.state.closure
                            .peer_close_notify_at
                            .get_or_insert_with(Instant::now);
                    }
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(this.plaintext_read_error(error))),
                Poll::Pending => Poll::Pending,
            };
        }

        if direct_read && !self.is_at_tls_record_boundary() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Reality Direct read requested inside a TLS record",
            )));
        }

        loop {
            let read = match self.state.connection.as_rustls_mut() {
                Some(conn) => conn.read_plaintext(buffer.initialize_unfilled()),
                None => {
                    return Poll::Ready(Err(io::Error::other("TLS backend unavailable")));
                }
            };
            match read {
                Ok(0) => {
                    if direct_read {
                        return self.poll_read_direct(cx, buffer);
                    }
                    return Poll::Ready(Ok(()));
                }
                Ok(read) => {
                    buffer.advance(read);
                    return Poll::Ready(Ok(()));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(self.plaintext_read_error(error))),
            }

            if direct_read {
                return self.poll_read_direct(cx, buffer);
            }

            if self.state.io_flags.eof {
                return Poll::Ready(Ok(()));
            }
            if budget.exhausted(cx) {
                return Poll::Pending;
            }
            match self.poll_freeze_terminal_tls(cx, &mut budget) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            match self.poll_discard_terminal_control(cx, &mut budget) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            match self.poll_read_tls(cx) {
                Poll::Ready(Ok(0)) => self.state.io_flags.eof = true,
                Poll::Ready(Ok(count)) => budget.spend(count),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
            match self.poll_discard_terminal_control(cx, &mut budget) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
    }
}

impl<C, IO> AsyncRead for RustlsAsyncStream<C, IO>
where
    C: RustlsTlsConnection + Unpin,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        #[cfg(feature = "transport-xhttp")]
        if self.state.h2_peer_eof {
            return self.get_mut().poll_read_native_h2(cx, output);
        }
        self.poll_plaintext(cx, output)
    }
}

impl<C, IO> RustlsAsyncStream<C, IO>
where
    C: RustlsTlsConnection,
{
    /// Returns the effective maximum plaintext bytes per outgoing TLS record,
    /// or `None` while in direct bypass or backend transition.
    #[must_use]
    pub fn effective_max_plaintext(&self) -> Option<usize> {
        if self.state.write_framing == WriteFraming::Direct {
            return None;
        }
        match &self.state.connection {
            ConnectionBackend::Rustls(conn) => Some(conn.effective_max_plaintext()),
            ConnectionBackend::Ktls(state) => Some(state.effective_max_plaintext()),
            ConnectionBackend::Transitioning => None,
        }
    }
}

impl<C, IO> weneed_platform_net::RecordPlaintextBudget for RustlsAsyncStream<C, IO>
where
    C: RustlsTlsConnection,
{
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.effective_max_plaintext().filter(|&p| p < 16 * 1024)
    }
}

impl<C, IO> AsyncWrite for RustlsAsyncStream<C, IO>
where
    C: RustlsTlsConnection + Unpin,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut budget = AdapterPollBudget::new();
        match self.poll_prepare_direct_write(cx, &mut budget) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if self.state.write_framing == WriteFraming::Direct {
            let result = Pin::new(&mut self.io).poll_write(cx, buffer);
            if let Poll::Ready(Ok(written)) = &result
                && let Some(control) = &self.state.direct_control
            {
                control.raw_write_accepted_add(*written);
            }
            return result;
        }

        if let ConnectionBackend::Ktls(_) = &self.state.connection {
            let this = &mut *self;
            let ConnectionBackend::Ktls(state) = &mut this.state.connection else {
                unreachable!("checked Ktls variant above");
            };
            return match state.poll_write(&mut this.io, cx, buffer) {
                Poll::Ready(Ok(written)) => {
                    if written > 0 {
                        this.state.io_flags.need_flush = true;
                    }
                    Poll::Ready(Ok(written))
                }
                Poll::Ready(Err(error)) => {
                    this.observe_tls_failure(TlsFailureOperation::WritePlaintext, &error);
                    Poll::Ready(Err(error))
                }
                Poll::Pending => Poll::Pending,
            };
        }

        let result = match self.state.connection.as_rustls_mut() {
            Some(conn) => conn.write_plaintext(buffer),
            None => return Poll::Ready(Err(io::Error::other("TLS backend unavailable"))),
        };
        self.finish_rustls_write_poll(cx, &mut budget, result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if bufs.iter().all(|slice| slice.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        let mut budget = AdapterPollBudget::new();
        match self.poll_prepare_direct_write(cx, &mut budget) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if self.state.write_framing == WriteFraming::Direct {
            let result = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
            if let Poll::Ready(Ok(written)) = &result
                && let Some(control) = &self.state.direct_control
            {
                control.raw_write_accepted_add(*written);
            }
            return result;
        }

        let this = &mut *self;
        if let ConnectionBackend::Ktls(state) = &mut this.state.connection {
            let poll = state.poll_write_vectored(&mut this.io, cx, bufs);
            return match poll {
                Poll::Ready(Ok(written)) => {
                    if written > 0 {
                        this.state.io_flags.need_flush = true;
                    }
                    Poll::Ready(Ok(written))
                }
                Poll::Ready(Err(error)) => {
                    this.observe_tls_failure(TlsFailureOperation::WritePlaintext, &error);
                    Poll::Ready(Err(error))
                }
                Poll::Pending => Poll::Pending,
            };
        }

        let result = match self.state.connection.as_rustls_mut() {
            Some(conn) => conn.write_plaintext_vectored(bufs),
            None => return Poll::Ready(Err(io::Error::other("TLS backend unavailable"))),
        };
        self.finish_rustls_write_poll(cx, &mut budget, result)
    }

    fn is_write_vectored(&self) -> bool {
        if self.state.write_framing == WriteFraming::Direct {
            return self.io.is_write_vectored();
        }
        match &self.state.connection {
            ConnectionBackend::Rustls(_) => true,
            ConnectionBackend::Ktls(state) => state.is_write_vectored(&self.io),
            ConnectionBackend::Transitioning => false,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut budget = AdapterPollBudget::new();
        match self.poll_prepare_direct_write(cx, &mut budget) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        if self.state.write_framing == WriteFraming::Direct {
            Pin::new(&mut self.io).poll_flush(cx)
        } else {
            self.poll_flush_tls(cx)
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut budget = AdapterPollBudget::new();
        match self.poll_prepare_direct_write(cx, &mut budget) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        match self.state.write_framing {
            WriteFraming::Direct => match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            },
            WriteFraming::TerminalTlsDrain => unreachable!("prepare completed the drain"),
            WriteFraming::Tls => match self.poll_flush_close_notify(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            },
        }
        let result = match Pin::new(&mut self.io).poll_shutdown(cx) {
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::NotConnected => {
                Poll::Ready(Ok(()))
            }
            result => result,
        };
        match &result {
            Poll::Ready(Ok(())) => {
                self.state.closure
                    .local_shutdown_at
                    .get_or_insert_with(Instant::now);
            }
            Poll::Ready(Err(error)) => {
                self.observe_tls_failure(TlsFailureOperation::Shutdown, error);
            }
            Poll::Pending => {}
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        if matches!(&result, Poll::Ready(Ok(())))
            && !matches!(
                self.state.reality_close_observer,
                RealityCloseObserverState::Reported
            )
            && let RealityCloseObserverState::Active(observer) = std::mem::replace(
                &mut self.state.reality_close_observer,
                RealityCloseObserverState::Reported,
            )
        {
            if self.state.write_framing == WriteFraming::Tls
                && self.state.io_flags.sent_close_notify
            {
                observer.close_notify_sent();
            }
            observer.tcp_write_shutdown();
        }
        result
    }
}

impl<C, IO> RustlsAsyncStream<C, IO>
where
    C: RustlsTlsConnection + Unpin,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn finish_rustls_write_poll(
        &mut self,
        cx: &mut Context<'_>,
        budget: &mut AdapterPollBudget,
        result: io::Result<usize>,
    ) -> Poll<io::Result<usize>> {
        let written = match result {
            Ok(written) => written,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => 0,
            Err(error) => {
                self.observe_tls_failure(TlsFailureOperation::WritePlaintext, &error);
                return Poll::Ready(Err(error));
            }
        };
        if written > 0 {
            self.state.io_flags.need_flush = true;
            // Only defer bytes already accepted by rustls. When its bounded
            // buffer fills, the zero-progress path still drives the socket.
            #[cfg(feature = "transport-xhttp")]
            if self.state.explicit_flush {
                return Poll::Ready(Ok(written));
            }
        }

        while self
            .state
            .connection
            .as_rustls()
            .is_some_and(RustlsTlsConnection::wants_write)
        {
            if budget.exhausted(cx) {
                return if written == 0 {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(written))
                };
            }
            match self.poll_write_tls(cx) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(count)) => {
                    self.state.io_flags.need_flush = true;
                    budget.spend(count);
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending if written == 0 => return Poll::Pending,
                Poll::Pending => return Poll::Ready(Ok(written)),
            }
        }

        if written == 0 {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(Ok(written))
        }
    }
}

pub trait RustlsTlsConnection {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    fn read_plaintext(&mut self, output: &mut [u8]) -> io::Result<usize>;
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    fn write_plaintext(&mut self, input: &[u8]) -> io::Result<usize>;
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    fn write_plaintext_vectored(&mut self, inputs: &[io::IoSlice<'_>]) -> io::Result<usize>;
    /// Returns the effective maximum plaintext bytes per outgoing TLS record.
    fn effective_max_plaintext(&self) -> usize;
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    fn flush_plaintext(&mut self) -> io::Result<()>;
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    fn read_tls(&mut self, reader: &mut dyn io::Read) -> io::Result<usize>;
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    fn write_tls(&mut self, writer: &mut dyn io::Write) -> io::Result<usize>;
    /// Returns only rustls' authenticated peer close-notify observation.
    ///
    /// # Errors
    ///
    /// Returns `rustls::Error` if validation, state transition, or transport execution fails.
    fn process_new_packets(&mut self) -> Result<bool, rustls::Error>;
    fn wants_write(&self) -> bool;
    fn send_close_notify(&mut self);
}

impl RustlsTlsConnection for PhysicalRealityClientConnection {
    fn read_plaintext(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.connection_mut().reader().read(output)
    }

    fn write_plaintext(&mut self, input: &[u8]) -> io::Result<usize> {
        self.connection_mut().writer().write(input)
    }

    fn write_plaintext_vectored(&mut self, inputs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.connection_mut().writer().write_vectored(inputs)
    }

    fn effective_max_plaintext(&self) -> usize {
        self.connection().effective_max_plaintext()
    }

    fn flush_plaintext(&mut self) -> io::Result<()> {
        self.connection_mut().writer().flush()
    }

    fn read_tls(&mut self, reader: &mut dyn io::Read) -> io::Result<usize> {
        self.connection_mut().read_tls(reader)
    }

    fn write_tls(&mut self, writer: &mut dyn io::Write) -> io::Result<usize> {
        self.connection_mut().write_tls(writer)
    }

    fn process_new_packets(&mut self) -> Result<bool, rustls::Error> {
        <ClientConnection as RustlsTlsConnection>::process_new_packets(self.connection_mut())
    }

    fn wants_write(&self) -> bool {
        self.connection().wants_write()
    }

    fn send_close_notify(&mut self) {
        self.connection_mut().send_close_notify();
    }
}

impl RustlsTlsConnection for ServerConnection {
    fn read_plaintext(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.reader().read(output)
    }

    fn write_plaintext(&mut self, input: &[u8]) -> io::Result<usize> {
        self.writer().write(input)
    }

    fn write_plaintext_vectored(&mut self, inputs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.writer().write_vectored(inputs)
    }

    fn effective_max_plaintext(&self) -> usize {
        let connection: &rustls::ConnectionCommon<rustls::server::ServerConnectionData> = self;
        connection.effective_max_plaintext()
    }

    fn flush_plaintext(&mut self) -> io::Result<()> {
        self.writer().flush()
    }

    fn read_tls(&mut self, reader: &mut dyn io::Read) -> io::Result<usize> {
        let connection: &mut rustls::ConnectionCommon<rustls::server::ServerConnectionData> = self;
        connection.read_tls(reader)
    }

    fn write_tls(&mut self, writer: &mut dyn io::Write) -> io::Result<usize> {
        let connection: &mut rustls::ConnectionCommon<rustls::server::ServerConnectionData> = self;
        connection.write_tls(writer)
    }

    fn process_new_packets(&mut self) -> Result<bool, rustls::Error> {
        let connection: &mut rustls::ConnectionCommon<rustls::server::ServerConnectionData> = self;
        connection
            .process_new_packets()
            .map(|state| state.peer_has_closed())
    }

    fn wants_write(&self) -> bool {
        let connection: &rustls::ConnectionCommon<rustls::server::ServerConnectionData> = self;
        connection.wants_write()
    }

    fn send_close_notify(&mut self) {
        let connection: &mut rustls::ConnectionCommon<rustls::server::ServerConnectionData> = self;
        connection.send_close_notify();
    }
}

impl RustlsTlsConnection for ClientConnection {
    fn read_plaintext(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.reader().read(output)
    }

    fn write_plaintext(&mut self, input: &[u8]) -> io::Result<usize> {
        self.writer().write(input)
    }

    fn write_plaintext_vectored(&mut self, inputs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.writer().write_vectored(inputs)
    }

    fn effective_max_plaintext(&self) -> usize {
        let connection: &rustls::ConnectionCommon<rustls::client::ClientConnectionData> = self;
        connection.effective_max_plaintext()
    }

    fn flush_plaintext(&mut self) -> io::Result<()> {
        self.writer().flush()
    }

    fn read_tls(&mut self, reader: &mut dyn io::Read) -> io::Result<usize> {
        let connection: &mut rustls::ConnectionCommon<rustls::client::ClientConnectionData> = self;
        connection.read_tls(reader)
    }

    fn write_tls(&mut self, writer: &mut dyn io::Write) -> io::Result<usize> {
        let connection: &mut rustls::ConnectionCommon<rustls::client::ClientConnectionData> = self;
        connection.write_tls(writer)
    }

    fn process_new_packets(&mut self) -> Result<bool, rustls::Error> {
        let connection: &mut rustls::ConnectionCommon<rustls::client::ClientConnectionData> = self;
        {
            connection
                .process_new_packets()
                .map(|state| state.peer_has_closed())
        }
    }

    fn wants_write(&self) -> bool {
        let connection: &rustls::ConnectionCommon<rustls::client::ClientConnectionData> = self;
        connection.wants_write()
    }

    fn send_close_notify(&mut self) {
        let connection: &mut rustls::ConnectionCommon<rustls::client::ClientConnectionData> = self;
        connection.send_close_notify();
    }
}

struct SyncReadAdapter<'a, 'b, IO> {
    io: &'a mut IO,
    cx: &'a mut Context<'b>,
}

#[cfg(any(test, feature = "test-support"))]
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Test fixtures inside direct_tests are invoked by unit tests when test-support is built as a lib"
    )
)]
#[path = "unit_tests/reality_direct_tests.rs"]
pub mod direct_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/reality_terminal_flush_tests.rs"]
mod terminal_flush_tests;

impl<IO: AsyncRead + Unpin> io::Read for SyncReadAdapter<'_, '_, IO> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut read_buffer = ReadBuf::new(buffer);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut read_buffer) {
            Poll::Ready(Ok(())) => Ok(read_buffer.filled().len()),
            Poll::Ready(Err(error)) => Err(error),
            Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }
}

struct SyncWriteAdapter<'a, 'b, IO> {
    io: &'a mut IO,
    cx: &'a mut Context<'b>,
    #[cfg(feature = "transport-xhttp")]
    gather: bool,
}

impl<IO: AsyncWrite + Unpin> io::Write for SyncWriteAdapter<'_, '_, IO> {
    #[cfg(feature = "transport-xhttp")]
    fn write_vectored(&mut self, slices: &[io::IoSlice<'_>]) -> io::Result<usize> {
        if self.gather && slices.len() > 1 && self.io.is_write_vectored() {
            return match Pin::new(&mut *self.io).poll_write_vectored(self.cx, slices) {
                Poll::Ready(result) => result,
                Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
            };
        }
        match slices.iter().find(|slice| !slice.is_empty()) {
            Some(slice) => self.write(slice),
            None => Ok(0),
        }
    }

    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buffer) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }
}


#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/reality_terminal_pending_tests.rs"]
mod terminal_pending_tests;
