// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure-`rustls` async TLS stream adapter for `DoH`, `DoT`, and systemd-resolved
//! clients, with Linux kTLS offload support via `weneed-tls-certs`.

use std::any::Any;
use std::io::{self, Read as _, Write as _};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::{ClientConfig, ClientConnection, ProtocolVersion};
#[cfg(test)]
use rustls::ServerConnection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use weneed_config_adapter::KtlsPlan;
use weneed_tls_certs::ktls_stream::{
    ActiveKtlsState, KtlsActivation, probe_ktls_platform_socket, try_activate_client_ktls_with_probe,
};

#[cfg(target_os = "linux")]
use weneed_tls_certs::ktls_stream::TcpProbeFn;

const ADAPTER_POLL_OPERATIONS: usize = 16;
const ADAPTER_POLL_BYTES: usize = 64 * 1024;

struct AdapterPollBudget {
    operations: usize,
    bytes: usize,
}

impl AdapterPollBudget {
    const fn new() -> Self {
        Self {
            operations: ADAPTER_POLL_OPERATIONS,
            bytes: ADAPTER_POLL_BYTES,
        }
    }

    fn spend(&mut self, bytes: usize) {
        self.operations = self.operations.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(bytes);
    }

    fn exhausted(&self, cx: &mut Context<'_>) -> bool {
        if self.operations == 0 || self.bytes == 0 {
            cx.waker().wake_by_ref();
            true
        } else {
            false
        }
    }
}

/// Probes an underlying TCP socket for Linux kTLS activation on DNS streams.
pub fn probe_dns_ktls_socket<IO: 'static>(io: &IO) -> Option<(&TcpStream, bool)> {
    if let Some(found) = probe_ktls_platform_socket(io) {
        return Some(found);
    }
    let any: &dyn Any = io;
    if let Some(dns_stream) = any.downcast_ref::<crate::config_driven_dns::DnsTcpTransportStream>()
    {
        return match dns_stream {
            crate::config_driven_dns::DnsTcpTransportStream::Tcp(tcp) => tcp
                .connected_tcp_stream()
                .map(|stream| (stream, tcp.blocks_post_handshake_ktls())),
            #[cfg(unix)]
            crate::config_driven_dns::DnsTcpTransportStream::Unix(_) => None,
            crate::config_driven_dns::DnsTcpTransportStream::Detour(stream) => {
                #[cfg(target_os = "linux")]
                {
                    stream.ktls_tcp_socket()
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = stream;
                    None
                }
            }
        };
    }
    None
}

pub trait DnsTlsConnection {
    /// Reads TLS ciphertext bytes from `rd` into the connection state machine.
    ///
    /// # Errors
    ///
    /// Propagates any I/O error returned by `rd`.
    fn read_tls(&mut self, rd: &mut dyn io::Read) -> io::Result<usize>;

    /// Writes pending TLS ciphertext bytes from the connection state machine into `wr`.
    ///
    /// # Errors
    ///
    /// Propagates any I/O error returned by `wr`.
    fn write_tls(&mut self, wr: &mut dyn io::Write) -> io::Result<usize>;

    /// Processes buffered TLS packets and reports whether the peer has closed cleanly.
    ///
    /// # Errors
    ///
    /// Returns a [`rustls::Error`] if TLS record decryption, verification, or framing fails.
    fn process_new_packets(&mut self) -> Result<bool, rustls::Error>;

    /// Reads decrypted plaintext bytes into `buf`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if no plaintext is available (`WouldBlock`) or decryption failed.
    fn read_plaintext(&mut self, buf: &mut [u8]) -> io::Result<usize>;

    /// Buffers plaintext bytes from `buf` for TLS encryption.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the connection writer cannot accept plaintext bytes.
    fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize>;

    /// Flushes any buffered plaintext into outgoing TLS records.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if flushing the connection writer fails.
    fn flush_plaintext(&mut self) -> io::Result<()>;

    fn wants_write(&self) -> bool;
    fn send_close_notify(&mut self);
}

impl DnsTlsConnection for ClientConnection {
    fn read_tls(&mut self, rd: &mut dyn io::Read) -> io::Result<usize> {
        rustls::ConnectionCommon::read_tls(self, rd)
    }

    fn write_tls(&mut self, wr: &mut dyn io::Write) -> io::Result<usize> {
        rustls::ConnectionCommon::write_tls(self, wr)
    }

    fn process_new_packets(&mut self) -> Result<bool, rustls::Error> {
        rustls::ConnectionCommon::process_new_packets(self).map(|state| state.peer_has_closed())
    }

    fn read_plaintext(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader().read(buf)
    }

    fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer().write(buf)
    }

    fn flush_plaintext(&mut self) -> io::Result<()> {
        self.writer().flush()
    }

    fn wants_write(&self) -> bool {
        rustls::CommonState::wants_write(self)
    }

    fn send_close_notify(&mut self) {
        rustls::CommonState::send_close_notify(self);
    }
}

#[cfg(test)]
impl DnsTlsConnection for ServerConnection {
    fn read_tls(&mut self, rd: &mut dyn io::Read) -> io::Result<usize> {
        rustls::ConnectionCommon::read_tls(self, rd)
    }

    fn write_tls(&mut self, wr: &mut dyn io::Write) -> io::Result<usize> {
        rustls::ConnectionCommon::write_tls(self, wr)
    }

    fn process_new_packets(&mut self) -> Result<bool, rustls::Error> {
        rustls::ConnectionCommon::process_new_packets(self).map(|state| state.peer_has_closed())
    }

    fn read_plaintext(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader().read(buf)
    }

    fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer().write(buf)
    }

    fn flush_plaintext(&mut self) -> io::Result<()> {
        self.writer().flush()
    }

    fn wants_write(&self) -> bool {
        rustls::CommonState::wants_write(self)
    }

    fn send_close_notify(&mut self) {
        rustls::CommonState::send_close_notify(self);
    }
}

enum ConnectionBackend<C> {
    Rustls(C),
    Ktls(Box<ActiveKtlsState>),
    Transitioning,
}

impl<C> ConnectionBackend<C> {
    const fn as_rustls(&self) -> Option<&C> {
        match self {
            Self::Rustls(c) => Some(c),
            Self::Ktls(_) | Self::Transitioning => None,
        }
    }

    const fn as_rustls_mut(&mut self) -> Option<&mut C> {
        match self {
            Self::Rustls(c) => Some(c),
            Self::Ktls(_) | Self::Transitioning => None,
        }
    }
}

#[derive(Default)]
struct StreamIoFlags {
    eof: bool,
    need_flush: bool,
    sent_close_notify: bool,
}

/// Async TLS stream over Tokio I/O for DNS transports.
pub struct DnsTlsStream<C, IO = TcpStream> {
    io: IO,
    connection: ConnectionBackend<C>,
    flags: StreamIoFlags,
    ktls_plan: KtlsPlan,
    vision_flow: bool,
    #[cfg(target_os = "linux")]
    tcp_probe: Option<TcpProbeFn<IO>>,
}

impl<C, IO> DnsTlsStream<C, IO> {
    #[must_use]
    pub const fn inner_ref(&self) -> &IO {
        &self.io
    }
}

impl<C, IO> DnsTlsStream<C, IO>
where
    C: DnsTlsConnection,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(io: IO, connection: C) -> Self {
        Self {
            io,
            connection: ConnectionBackend::Rustls(connection),
            flags: StreamIoFlags::default(),
            ktls_plan: KtlsPlan::default(),
            vision_flow: false,
            #[cfg(target_os = "linux")]
            tcp_probe: None,
        }
    }

    #[must_use]
    pub fn with_client_config_ktls(mut self, cfg: &Arc<ClientConfig>) -> Self {
        let extras = crate::raw_tls_config::lookup_client_config_extras(cfg);
        self.ktls_plan = extras.ktls;
        self.vision_flow = extras.vision_flow;
        self
    }

    fn poll_read_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let Some(conn) = self.connection.as_rustls_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "poll_read_tls called while kTLS backend is active",
            )));
        };
        let mut adapter = SyncReadAdapter {
            io: &mut self.io,
            cx,
        };
        let read = match conn.read_tls(&mut adapter) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
            Err(err) => return Poll::Ready(Err(err)),
            Ok(n) => n,
        };
        if let Err(err) = conn.process_new_packets() {
            let err = io::Error::new(io::ErrorKind::InvalidData, err);
            let _ = self.poll_write_tls(cx);
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(read))
    }

    fn poll_write_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let Some(conn) = self.connection.as_rustls_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "poll_write_tls called while kTLS backend is active",
            )));
        };
        let mut adapter = SyncWriteAdapter {
            io: &mut self.io,
            cx,
        };
        match conn.write_tls(&mut adapter) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            other => Poll::Ready(other),
        }
    }

    fn poll_flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.connection {
            ConnectionBackend::Ktls(state) => {
                match state.poll_flush(
                    &mut self.io,
                    #[cfg(target_os = "linux")]
                    self.tcp_probe,
                    cx,
                ) {
                    Poll::Ready(Ok(())) => {
                        self.flags.need_flush = false;
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                }
            }
            ConnectionBackend::Rustls(conn) => {
                conn.flush_plaintext()?;
                let mut budget = AdapterPollBudget::new();
                while self.connection.as_rustls().is_some_and(DnsTlsConnection::wants_write) {
                    if budget.exhausted(cx) {
                        return Poll::Pending;
                    }
                    match self.poll_write_tls(cx) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                        }
                        Poll::Ready(Ok(count)) => {
                            self.flags.need_flush = true;
                            budget.spend(count);
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                if self.flags.need_flush {
                    match Pin::new(&mut self.io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.flags.need_flush = false,
                        other => return other,
                    }
                }
                Poll::Ready(Ok(()))
            }
            ConnectionBackend::Transitioning => {
                Poll::Ready(Err(io::Error::other("TLS backend unavailable")))
            }
        }
    }
}

impl DnsTlsStream<ClientConnection> {
    pub fn from_client(io: TcpStream, connection: ClientConnection) -> Self {
        Self::new(io, connection)
    }
}

#[cfg(test)]
impl DnsTlsStream<ServerConnection> {
    pub fn from_server(io: TcpStream, connection: ServerConnection) -> Self {
        Self::new(io, connection)
    }
}

#[cfg(test)]
impl<IO> DnsTlsStream<ServerConnection, IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    pub fn requested_server_name(&self) -> Option<&str> {
        match &self.connection {
            ConnectionBackend::Rustls(c) => c.server_name(),
            ConnectionBackend::Ktls(state) => state.metadata().server_name.as_deref(),
            ConnectionBackend::Transitioning => None,
        }
    }

    pub fn negotiated_server_alpn(&self) -> Option<&[u8]> {
        match &self.connection {
            ConnectionBackend::Rustls(c) => c.alpn_protocol(),
            ConnectionBackend::Ktls(state) => state.metadata().alpn_protocol.as_deref(),
            ConnectionBackend::Transitioning => None,
        }
    }

    /// Completes the TLS server handshake and flushes outgoing handshake flights.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the peer closes early, handshake negotiation fails, or
    /// the underlying transport returns an error.
    pub async fn complete_server_handshake(&mut self) -> io::Result<()> {
        let is_peer_closed = |err: &io::Error| {
            #[cfg(target_vendor = "apple")]
            let apple_closing_write = err.raw_os_error() == Some(41); // EPROTOTYPE on Darwin/XNU
            #[cfg(not(target_vendor = "apple"))]
            let apple_closing_write = false;

            matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::NotConnected
            ) || apple_closing_write
        };
        std::future::poll_fn(|cx| loop {
            let tls13_post_handshake = self.connection.as_rustls().is_some_and(|c| {
                !c.is_handshaking() && c.protocol_version() == Some(ProtocolVersion::TLSv1_3)
            });
            while self.connection.as_rustls().is_some_and(ServerConnection::wants_write) {
                match self.poll_write_tls(cx) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(_)) => self.flags.need_flush = true,
                    Poll::Ready(Err(err)) if tls13_post_handshake && is_peer_closed(&err) => {
                        self.flags.need_flush = false;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.connection.as_rustls().is_none_or(|c| !c.is_handshaking()) {
                return match self.poll_flush_tls(cx) {
                    Poll::Ready(Err(err)) if tls13_post_handshake && is_peer_closed(&err) => {
                        self.flags.need_flush = false;
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                };
            }
            match self.poll_read_tls(cx) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        })
        .await
    }
}

impl<IO> DnsTlsStream<ClientConnection, IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        match &self.connection {
            ConnectionBackend::Rustls(c) => c.alpn_protocol(),
            ConnectionBackend::Ktls(state) => state.metadata().alpn_protocol.as_deref(),
            ConnectionBackend::Transitioning => None,
        }
    }

    pub fn negotiated_protocol_version(&self) -> Option<ProtocolVersion> {
        match &self.connection {
            ConnectionBackend::Rustls(c) => c.protocol_version(),
            ConnectionBackend::Ktls(state) => state.metadata().protocol_version,
            ConnectionBackend::Transitioning => None,
        }
    }

    pub fn peer_certificates(&self) -> Option<&[rustls::pki_types::CertificateDer<'static>]> {
        match &self.connection {
            ConnectionBackend::Rustls(c) => c.peer_certificates(),
            ConnectionBackend::Ktls(state) => state.metadata().peer_certificates.as_deref(),
            ConnectionBackend::Transitioning => None,
        }
    }
}

impl<IO> DnsTlsStream<ClientConnection, IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    /// Completes the TLS client handshake, flushes handshake flights, and activates kTLS when configured.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the peer closes early, TLS verification or handshake fails,
    /// kTLS activation fails in strict mode, or the underlying transport returns an error.
    pub async fn complete_client_handshake(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_complete_client_handshake(cx)).await
    }

    fn try_activate_client_ktls(&mut self) -> io::Result<()> {
        if !matches!(self.connection, ConnectionBackend::Rustls(_)) {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            self.tcp_probe = Some(probe_dns_ktls_socket::<IO>);
        }
        let ConnectionBackend::Rustls(conn) =
            std::mem::replace(&mut self.connection, ConnectionBackend::Transitioning)
        else {
            return Ok(());
        };
        match try_activate_client_ktls_with_probe(
            &self.io,
            probe_dns_ktls_socket::<IO>,
            conn,
            self.ktls_plan,
            self.vision_flow,
            true,
        ) {
            Ok(KtlsActivation::Activated(active)) => {
                self.connection = ConnectionBackend::Ktls(active);
                Ok(())
            }
            Ok(KtlsActivation::LeaveInRustls(conn)) => {
                self.connection = ConnectionBackend::Rustls(conn);
                Ok(())
            }
            Err(err) => {
                self.connection = ConnectionBackend::Transitioning;
                Err(err)
            }
        }
    }

    fn poll_complete_client_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.connection.as_rustls().is_some_and(ClientConnection::wants_write) {
                match self.poll_write_tls(cx) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(_)) => self.flags.need_flush = true,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.connection.as_rustls().is_none_or(|c| !c.is_handshaking()) {
                return match self.poll_flush_tls(cx) {
                    Poll::Ready(Ok(())) => {
                        self.try_activate_client_ktls()?;
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                };
            }
            match self.poll_read_tls(cx) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<C, IO> AsyncRead for DnsTlsStream<C, IO>
where
    C: DnsTlsConnection + Unpin,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        {
            let this = &mut *self;
            if let ConnectionBackend::Ktls(state) = &mut this.connection {
                if this.flags.eof {
                    return Poll::Ready(Ok(()));
                }
                return match state.poll_read(
                    &mut this.io,
                    #[cfg(target_os = "linux")]
                    this.tcp_probe,
                    cx,
                    buffer,
                ) {
                    Poll::Ready(Ok(_)) => Poll::Ready(Ok(())),
                    Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                    Poll::Pending => Poll::Pending,
                };
            }
        }

        let mut budget = AdapterPollBudget::new();
        loop {
            let read = match self.connection.as_rustls_mut() {
                Some(conn) => conn.read_plaintext(buffer.initialize_unfilled()),
                None => return Poll::Ready(Err(io::Error::other("TLS backend unavailable"))),
            };
            match read {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(n) => {
                    buffer.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }
            if self.flags.eof {
                return Poll::Ready(Ok(()));
            }
            if budget.exhausted(cx) {
                return Poll::Pending;
            }
            match self.poll_read_tls(cx) {
                Poll::Ready(Ok(0)) => self.flags.eof = true,
                Poll::Ready(Ok(count)) => budget.spend(count),
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<C, IO> AsyncWrite for DnsTlsStream<C, IO>
where
    C: DnsTlsConnection + Unpin,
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
        {
            let this = &mut *self;
            if let ConnectionBackend::Ktls(state) = &mut this.connection {
                return match state.poll_write(&mut this.io, cx, buffer) {
                    Poll::Ready(Ok(written)) => {
                        if written > 0 {
                            this.flags.need_flush = true;
                        }
                        Poll::Ready(Ok(written))
                    }
                    other => other,
                };
            }
        }
        let mut budget = AdapterPollBudget::new();
        while self.connection.as_rustls().is_some_and(DnsTlsConnection::wants_write) {
            if budget.exhausted(cx) {
                return Poll::Pending;
            }
            match self.poll_write_tls(cx) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(count)) => {
                    self.flags.need_flush = true;
                    budget.spend(count);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let written = match self.connection.as_rustls_mut() {
            Some(conn) => conn.write_plaintext(buffer)?,
            None => return Poll::Ready(Err(io::Error::other("TLS backend unavailable"))),
        };
        if written > 0 {
            self.flags.need_flush = true;
        }
        while self.connection.as_rustls().is_some_and(DnsTlsConnection::wants_write) {
            if budget.exhausted(cx) {
                break;
            }
            match self.poll_write_tls(cx) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(count)) => {
                    self.flags.need_flush = true;
                    budget.spend(count);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_tls(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.flags.sent_close_notify {
            match &mut self.connection {
                ConnectionBackend::Rustls(conn) => conn.send_close_notify(),
                ConnectionBackend::Ktls(state) => {
                    if let Err(err) = state.queue_close_notify() {
                        return Poll::Ready(Err(err));
                    }
                }
                ConnectionBackend::Transitioning => {
                    return Poll::Ready(Err(io::Error::other("TLS backend unavailable")));
                }
            }
            self.flags.need_flush = true;
            self.flags.sent_close_notify = true;
        }
        match self.poll_flush_tls(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.io).poll_shutdown(cx),
            other => other,
        }
    }
}

struct SyncReadAdapter<'a, 'b, IO> {
    io: &'a mut IO,
    cx: &'a mut Context<'b>,
}

impl<IO: AsyncRead + Unpin> io::Read for SyncReadAdapter<'_, '_, IO> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Ok(read_buf.filled().len()),
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

struct SyncWriteAdapter<'a, 'b, IO> {
    io: &'a mut IO,
    cx: &'a mut Context<'b>,
}

impl<IO: AsyncWrite + Unpin> io::Write for SyncWriteAdapter<'_, '_, IO> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
            Poll::Ready(Ok(n)) => Ok(n),
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(Ok(())) => Ok(()),
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}
