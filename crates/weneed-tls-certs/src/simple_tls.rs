// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Minimal pure-`rustls` async stream helpers and transport traits for
//! certificate HTTP/ACME clients and standalone TLS-ALPN-01 listeners.

use std::future::Future;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ServerConnection};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::DnsResolverId;

use crate::raw_tls_config::{
    ServerTlsEndpoint, enter_tls_handshake_addrs, refresh_server_config_ech_for_hello,
};

/// Object-safe async byte stream used by [`CertUrlTransport`].
pub trait CertAsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> CertAsyncStream for T {}

/// Boxed future returning a connected or TLS-wrapped [`CertAsyncStream`].
pub type CertStreamFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn CertAsyncStream>, String>> + Send + 'a>>;

/// Runtime network transport bridge plugged into [`crate::cert_http::CertHttpClient`]
/// and [`crate::cert_manager::PreparedCertificateManager`] by `weneed-runtime`.
pub trait CertUrlTransport: Send + Sync {
    fn dial_url<'a>(
        &'a self,
        url: &'a str,
        domain_resolver: Option<DnsResolverId>,
        detour_index: Option<usize>,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> CertStreamFuture<'a>;

    fn wrap_client_tls<'a>(
        &'a self,
        stream: Box<dyn CertAsyncStream>,
        tls_cfg: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> CertStreamFuture<'a>;

    /// Retire any dial owners before dropping the certificate worker's runtime.
    fn shutdown(&self, _deadline: Instant) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async { true })
    }
}

/// Minimal async `rustls::ClientConnection` wrapper used when `CertHttpClient`
/// runs directly without an injected runtime transport (e.g. unit tests).
pub struct SimpleClientTlsStream<IO> {
    io: IO,
    conn: ClientConnection,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_eof: bool,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> SimpleClientTlsStream<IO> {
    pub fn new(io: IO, conn: ClientConnection) -> Self {
        Self {
            io,
            conn,
            write_buf: Vec::new(),
            write_pos: 0,
            read_eof: false,
        }
    }

    /// Drives the client TLS handshake to completion over the underlying stream.
    ///
    /// # Errors
    ///
    /// Returns an I/O or TLS protocol error if the peer closes early or rejects
    /// the handshake.
    pub async fn complete_handshake(&mut self) -> io::Result<()> {
        let mut net_buf = [0u8; 4096];
        loop {
            while self.conn.wants_write() {
                self.write_buf.clear();
                self.write_pos = 0;
                self.conn.write_tls(&mut self.write_buf)?;
                if !self.write_buf.is_empty() {
                    self.io.write_all(&self.write_buf).await?;
                }
            }
            self.write_buf.clear();
            self.write_pos = 0;
            self.io.flush().await?;
            if !self.conn.is_handshaking() {
                return Ok(());
            }
            let n = self.io.read(&mut net_buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during TLS client handshake",
                ));
            }
            let Some(chunk) = net_buf.get(..n) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "read length exceeded TLS handshake buffer",
                ));
            };
            let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
            let mut cursor = io::Cursor::new(chunk);
            while cursor.position() < n_u64 {
                self.conn.read_tls(&mut cursor)?;
                self.conn
                    .process_new_packets()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            }
        }
    }

    /// Returns the effective maximum plaintext bytes per outgoing TLS record.
    #[must_use]
    pub fn effective_max_plaintext(&self) -> usize {
        self.conn.effective_max_plaintext()
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while let Some(remaining) = self
                .write_buf
                .get(self.write_pos..)
                .filter(|slice| !slice.is_empty())
            {
                match Pin::new(&mut self.io).poll_write(cx, remaining) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "TLS underlying write returned 0",
                        )));
                    }
                    Poll::Ready(Ok(n)) => self.write_pos += n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.write_buf.clear();
            self.write_pos = 0;
            if !self.conn.wants_write() {
                return Poll::Ready(Ok(()));
            }
            self.conn.write_tls(&mut self.write_buf)?;
            if self.write_buf.is_empty() {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for SimpleClientTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            let unfilled = buf.initialize_unfilled();
            match this.conn.reader().read(unfilled) {
                Ok(n) if n > 0 => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(_) => return Poll::Ready(Ok(())),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Poll::Ready(Ok(()));
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            if this.conn.wants_write() {
                let _ = this.poll_drain_write(cx)?;
            }
            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    let filled_len = u64::try_from(filled.len()).unwrap_or(u64::MAX);
                    let mut cursor = io::Cursor::new(filled);
                    while cursor.position() < filled_len {
                        this.conn.read_tls(&mut cursor)?;
                        this.conn
                            .process_new_packets()
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    }
                }
            }
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SimpleClientTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = this.conn.writer().write(buf)?;
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bufs.iter().all(|slice| slice.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = this.conn.writer().write_vectored(bufs)?;
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.conn.writer().flush()?;
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.conn.send_close_notify();
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_shutdown(cx),
            other => other,
        }
    }
}

impl<IO> weneed_platform_net::RecordPlaintextBudget for SimpleClientTlsStream<IO> {
    fn effective_max_plaintext(&self) -> Option<usize> {
        Some(self.conn.effective_max_plaintext())
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        let limit = self.conn.effective_max_plaintext();
        (limit < 16 * 1024).then_some(limit)
    }
}

async fn drive_server_handshake_and_close<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    mut conn: ServerConnection,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
) -> io::Result<()> {
    let mut out = Vec::new();
    let mut net_buf = [0u8; 4096];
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
    loop {
        let tls13_post_handshake = !conn.is_handshaking()
            && conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        let mut peer_closed_post_handshake = false;
        while conn.wants_write() {
            out.clear();
            conn.write_tls(&mut out)?;
            if !out.is_empty()
                && let Err(err) = io.write_all(&out).await
            {
                if tls13_post_handshake && is_peer_closed(&err) {
                    peer_closed_post_handshake = true;
                    break;
                }
                return Err(err);
            }
        }
        if peer_closed_post_handshake {
            break;
        }
        if let Err(err) = io.flush().await {
            if tls13_post_handshake && is_peer_closed(&err) {
                break;
            }
            return Err(err);
        }
        if !conn.is_handshaking() {
            break;
        }
        let n = io.read(&mut net_buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF during standalone TLS-ALPN-01 server handshake",
            ));
        }
        let Some(chunk) = net_buf.get(..n) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "read length exceeded TLS server buffer",
            ));
        };
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        let mut cursor = io::Cursor::new(chunk);
        while cursor.position() < n_u64 {
            conn.read_tls(&mut cursor)?;
            let res = {
                let _addr_guard = enter_tls_handshake_addrs(peer_ip, local_ip);
                conn.process_new_packets()
            };
            if let Err(err) = res {
                out.clear();
                while conn.wants_write() {
                    if conn.write_tls(&mut out).unwrap_or(0) == 0 {
                        break;
                    }
                }
                if !out.is_empty() {
                    let _ = io.write_all(&out).await;
                    let _ = io.flush().await;
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        }
    }
    conn.send_close_notify();
    out.clear();
    while conn.wants_write() {
        if conn.write_tls(&mut out).unwrap_or(0) == 0 {
            break;
        }
    }
    if !out.is_empty() {
        let _ = io.write_all(&out).await;
        let _ = io.flush().await;
    }
    let _ = io.shutdown().await;
    Ok(())
}

async fn write_tls_alert<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    mut alert: rustls::server::AcceptedAlert,
    err: rustls::Error,
) -> io::Error {
    let mut alert_bytes = Vec::new();
    let _ = alert.write_all(&mut alert_bytes);
    if !alert_bytes.is_empty() {
        let _ = io.write_all(&alert_bytes).await;
        let _ = io.flush().await;
    }
    io::Error::new(io::ErrorKind::InvalidData, err)
}

async fn read_accepted_client_hello<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    record_ech_hello: bool,
) -> io::Result<(rustls::server::Accepted, Option<Vec<u8>>)> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut recorded_hello = record_ech_hello.then(|| Vec::with_capacity(2048));
    let mut buf = [0u8; 4096];
    loop {
        let n = io.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF reading TLS ClientHello",
            ));
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "read length exceeded ClientHello buffer",
            ));
        };
        if let Some(ref mut raw) = recorded_hello {
            if raw.len().saturating_add(n) > 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS ClientHello exceeds 64 KiB",
                ));
            }
            raw.extend_from_slice(chunk);
        }
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        let mut cursor = io::Cursor::new(chunk);
        while cursor.position() < n_u64 {
            acceptor
                .read_tls(&mut cursor)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => return Ok((accepted, recorded_hello)),
            Ok(None) => {}
            Err((err, alert)) => return Err(write_tls_alert(io, alert, err).await),
        }
    }
}

fn resolve_alpn01_challenge_config(
    endpoint: &ServerTlsEndpoint,
    ch: &rustls::server::ClientHello<'_>,
    local_ip: Option<IpAddr>,
    listener_addr: Option<SocketAddr>,
) -> Option<(Arc<rustls::ServerConfig>, Box<dyn std::any::Any + Send + Sync>)> {
    let is_acme_alpn = ch
        .alpn()
        .is_some_and(|mut protocols| protocols.any(|proto| proto == b"acme-tls/1"));
    if !is_acme_alpn {
        return None;
    }
    let sni = ch.server_name();
    let looked_up = if endpoint.inplace_acme_tags.is_empty() && endpoint.registry.is_none() {
        crate::live_reload::LiveReloadRegistry::lookup_acme_for_server_config(&endpoint.config)
    } else {
        None
    };
    let (effective_reg, effective_tags): (
        Option<&crate::live_reload::LiveReloadRegistry>,
        &[Box<str>],
    ) = match &looked_up {
        Some((reg, tags)) => (Some(reg.as_ref()), tags.as_ref()),
        None => (
            endpoint.registry.as_deref(),
            endpoint.inplace_acme_tags.as_ref(),
        ),
    };
    let backend = (!effective_tags.is_empty())
        .then(|| {
            effective_reg
                .and_then(|r| r.cert_backend().cloned())
                .or_else(|| {
                    crate::live_reload::current_registry()
                        .and_then(|r| r.cert_backend().cloned())
                })
        })
        .flatten()?;
    backend.resolve_alpn01_challenge(effective_tags, sni, local_ip, listener_addr)
}

/// Serves a standalone TLS-ALPN-01 challenge connection (used by
/// `cert_manager`'s standalone ALPN-01 listener) using pure `rustls`.
///
/// # Errors
///
/// Returns an I/O or TLS protocol error if reading the `ClientHello`, resolving
/// the challenge/ECH server config, or completing the TLS handshake fails.
pub async fn serve_standalone_alpn01_connection<IO>(
    mut io: IO,
    endpoint: &ServerTlsEndpoint,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    listener_addr: Option<SocketAddr>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let (accepted, recorded_hello) =
        read_accepted_client_hello(&mut io, endpoint.config.ech_config.is_some()).await?;

    let ch = accepted.client_hello();
    if let Some((chal_cfg, _l06_guard)) =
        resolve_alpn01_challenge_config(endpoint, &ch, local_ip, listener_addr)
    {
        let mut conn = match accepted.into_connection(chal_cfg) {
            Ok(conn) => conn,
            Err((err, alert)) => return Err(write_tls_alert(&mut io, alert, err).await),
        };
        conn.set_buffer_limit(Some(64 * 1024));
        return drive_server_handshake_and_close(io, conn, peer_ip, local_ip).await;
    }

    let active_cfg =
        refresh_server_config_ech_for_hello(&endpoint.config, recorded_hello.as_deref());
    let mut conn = if let Some(raw_hello) = recorded_hello {
        drop(accepted);
        let mut conn = rustls::ServerConnection::new(active_cfg)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let raw_len = u64::try_from(raw_hello.len()).unwrap_or(u64::MAX);
        let mut cursor = io::Cursor::new(raw_hello.as_slice());
        while cursor.position() < raw_len {
            let read_n = conn
                .read_tls(&mut cursor)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            let proc_res = {
                let _addr_guard = enter_tls_handshake_addrs(peer_ip, local_ip);
                conn.process_new_packets()
            };
            if let Err(err) = proc_res {
                let mut alert_bytes = Vec::new();
                while conn.wants_write() {
                    if conn.write_tls(&mut alert_bytes).unwrap_or(0) == 0 {
                        break;
                    }
                }
                if !alert_bytes.is_empty() {
                    let _ = io.write_all(&alert_bytes).await;
                    let _ = io.flush().await;
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
            if read_n == 0 {
                break;
            }
        }
        conn
    } else {
        let conn_res = {
            let _addr_guard = enter_tls_handshake_addrs(peer_ip, local_ip);
            accepted.into_connection(active_cfg)
        };
        match conn_res {
            Ok(conn) => conn,
            Err((err, alert)) => return Err(write_tls_alert(&mut io, alert, err).await),
        }
    };
    conn.set_buffer_limit(Some(64 * 1024));
    drive_server_handshake_and_close(io, conn, peer_ip, local_ip).await
}
