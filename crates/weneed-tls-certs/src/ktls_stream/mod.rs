// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod userspace;

use std::any::Any;
use std::collections::HashSet;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};

use rustls::client::ClientConnectionData;
use rustls::kernel::KernelConnection;
use rustls::pki_types::CertificateDer;
#[cfg(target_os = "linux")]
use rustls::ConnectionTrafficSecrets;
use rustls::{
    ClientConnection, ExtractedSecrets, ProtocolVersion, ServerConnection, SupportedCipherSuite,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use weneed_config_adapter::KtlsPlan;
use weneed_reality_wire::RealityCertificateVerification;
use weneed_transport_core::PhysicalRealityClientConnection;
use zeroize::Zeroize;

#[cfg(target_os = "linux")]
use std::os::fd::AsFd as _;
#[cfg(target_os = "linux")]
use tokio::io::Interest;
#[cfg(target_os = "linux")]
use weneed_network_source::linux::{
    enable_tcp_ulp_tls, ktls_recv_record, ktls_send_record, linux_kernel_major_minor,
    set_ktls_crypto_info, KtlsCipherInfo, TLS_1_2_VERSION, TLS_1_3_VERSION,
};

pub use userspace::{
    TlsAeadKind, TlsProtoVersion, UserspaceTlsRecordReader, UserspaceTlsRecordWriter,
};

use userspace::{MAX_TLS_PLAINTEXT_LEN, aead_kind_for_secret, classify_protocol_cipher};
#[cfg(target_os = "linux")]
use userspace::{
    ALERT_DESC_CLOSE_NOTIFY, ALERT_LEVEL_FATAL, ALERT_LEVEL_WARNING, CONTENT_ALERT,
    CONTENT_APPLICATION_DATA, CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE,
    HANDSHAKE_NEW_SESSION_TICKET, MAX_TLS13_NST_BUFFER,
    validate_tls13_new_session_ticket_body,
};

static KTLS_WARNED_REASONS: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
static KTLS_FALLBACK_WARN_COUNT: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "test-support")]
std::thread_local! {
    static TEST_FALLBACK_ATTEMPTS: std::cell::RefCell<Option<Vec<&'static str>>> =
        const { std::cell::RefCell::new(None) };
}

/// Enables or drains fallback-attempt observation on the current test thread.
#[cfg(feature = "test-support")]
#[must_use]
pub fn test_take_ktls_fallback_attempts() -> Vec<&'static str> {
    TEST_FALLBACK_ATTEMPTS.with(|attempts| attempts.replace(Some(Vec::new())).unwrap_or_default())
}

#[cfg(feature = "test-support")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtlsTestBackend {
    Rustls,
    Userspace,
    Kernel,
}

pub type TcpProbeFn<IO> = for<'a> fn(&'a IO) -> Option<(&'a TcpStream, bool)>;

pub fn warn_ktls_fallback_once(reason_key: &'static str, detail: &str) {
    #[cfg(feature = "test-support")]
    TEST_FALLBACK_ATTEMPTS.with(|attempts| {
        if let Some(attempts) = attempts.borrow_mut().as_mut() {
            attempts.push(reason_key);
        }
    });
    let set = KTLS_WARNED_REASONS.get_or_init(|| Mutex::new(HashSet::new()));
    let newly_inserted = set
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(reason_key);
    if newly_inserted {
        KTLS_FALLBACK_WARN_COUNT.fetch_add(1, Ordering::SeqCst);
        weneed_platform_net::log_runtime::emit_global_runtime_warn(
            "security.tls",
            &format!("ktls fallback to userspace TLS ({reason_key}): {detail}"),
        );
    }
}

/// Returns the deduplicated process-wide count of one-time kTLS fallback warnings emitted.
#[must_use]
pub fn ktls_fallback_warning_count() -> usize {
    KTLS_FALLBACK_WARN_COUNT.load(Ordering::SeqCst)
}

#[allow(
    clippy::large_enum_variant,
    reason = "Userspace variant is kept inline to avoid per-connection heap indirection when kTLS is unavailable"
)]
pub enum RxBackend {
    #[cfg(target_os = "linux")]
    Kernel {
        plain_buf: Vec<u8>,
        plain_pos: usize,
        scratch: Vec<u8>,
        hs_frag_buf: Vec<u8>,
        peer_close_notify: bool,
    },
    Userspace(UserspaceTlsRecordReader),
}

impl Drop for RxBackend {
    fn drop(&mut self) {
        match self {
            #[cfg(target_os = "linux")]
            Self::Kernel {
                plain_buf,
                scratch,
                hs_frag_buf,
                ..
            } => {
                plain_buf.zeroize();
                scratch.zeroize();
                hs_frag_buf.zeroize();
            }
            Self::Userspace(_) => {}
        }
    }
}

pub enum TxBackend {
    #[cfg(target_os = "linux")]
    Kernel {
        pending_close_notify: bool,
        close_notify_sent: bool,
    },
    Userspace(UserspaceTlsRecordWriter),
}

#[derive(Clone)]
pub struct KtlsSessionMetadata {
    pub alpn_protocol: Option<Vec<u8>>,
    pub protocol_version: Option<ProtocolVersion>,
    pub peer_certificates: Option<Vec<CertificateDer<'static>>>,
    pub server_name: Option<String>,
    pub reality_verification: Option<RealityCertificateVerification>,
    pub effective_max_plaintext: usize,
}

/// Active post-handshake TLS session (kernel kTLS offload and/or userspace AEAD fallback).
pub struct ActiveKtlsState {
    rx: RxBackend,
    tx: TxBackend,
    pending_plaintext: Vec<u8>,
    pending_plaintext_pos: usize,
    meta: KtlsSessionMetadata,
}

impl Drop for ActiveKtlsState {
    fn drop(&mut self) {
        self.pending_plaintext.zeroize();
    }
}

impl ActiveKtlsState {
    #[must_use]
    pub fn metadata(&self) -> &KtlsSessionMetadata {
        &self.meta
    }

    #[must_use]
    pub const fn effective_max_plaintext(&self) -> usize {
        self.meta.effective_max_plaintext
    }

    /// Reports the actual TX and RX record backends, in that order.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn test_ktls_backends(&self) -> (KtlsTestBackend, KtlsTestBackend) {
        (
            match &self.tx {
                #[cfg(target_os = "linux")]
                TxBackend::Kernel { .. } => KtlsTestBackend::Kernel,
                TxBackend::Userspace(_) => KtlsTestBackend::Userspace,
            },
            match &self.rx {
                #[cfg(target_os = "linux")]
                RxBackend::Kernel { .. } => KtlsTestBackend::Kernel,
                RxBackend::Userspace(_) => KtlsTestBackend::Userspace,
            },
        )
    }

    /// True only for an observed record boundary. Kernel RX does not
    /// expose the amount of any incomplete ciphertext it still holds.
    #[must_use]
    pub fn is_at_record_boundary(&self) -> bool {
        match &self.rx {
            #[cfg(target_os = "linux")]
            RxBackend::Kernel { .. } => false,
            RxBackend::Userspace(reader) => reader.is_at_record_boundary(),
        }
    }

    /// The last read ended at a complete record (true), inside a record
    /// (false), or with no conclusive wire EOF observation (None).
    #[must_use]
    pub fn observed_eof_boundary(&self) -> Option<bool> {
        match &self.rx {
            #[cfg(target_os = "linux")]
            RxBackend::Kernel { .. } => None,
            RxBackend::Userspace(reader) => reader.observed_eof_boundary(),
        }
    }

    /// Initializes a pure-userspace post-handshake TLS session from extracted `rustls` secrets.
    ///
    /// Takes ownership of [`ExtractedSecrets`] and drops/zeroizes each direction's traffic secret
    /// immediately after constructing its userspace record cipher so callers cannot retain raw TLS
    /// traffic keys after handoff.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the extracted cipher suite or key material is unsupported.
    pub fn from_extracted_userspace(
        version: TlsProtoVersion,
        secrets: ExtractedSecrets,
        meta: KtlsSessionMetadata,
        pending_plaintext: Vec<u8>,
        kernel_conn: Option<KernelConnection<ClientConnectionData>>,
    ) -> io::Result<Self> {
        let ExtractedSecrets {
            tx: (tx_seq, tx_secret),
            rx: (rx_seq, rx_secret),
        } = secrets;
        let tx_result = UserspaceTlsRecordWriter::new(version, tx_seq, &tx_secret);
        drop(tx_secret);
        let tx = tx_result?;
        let rx_result = UserspaceTlsRecordReader::new(version, rx_seq, &rx_secret, kernel_conn);
        drop(rx_secret);
        let rx = rx_result?;
        Ok(Self {
            rx: RxBackend::Userspace(rx),
            tx: TxBackend::Userspace(tx),
            pending_plaintext,
            pending_plaintext_pos: 0,
            meta,
        })
    }

    pub fn poll_read<IO: AsyncRead + Unpin>(
        &mut self,
        io: &mut IO,
        #[cfg(target_os = "linux")] tcp_probe: Option<TcpProbeFn<IO>>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<bool>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(false));
        }
        if self.pending_plaintext_pos < self.pending_plaintext.len() {
            let avail = self.pending_plaintext.len() - self.pending_plaintext_pos;
            let n = avail.min(out.remaining());
            if let Some(slice) = self
                .pending_plaintext
                .get(self.pending_plaintext_pos..self.pending_plaintext_pos + n)
            {
                out.put_slice(slice);
            }
            self.pending_plaintext_pos += n;
            if self.pending_plaintext_pos == self.pending_plaintext.len() {
                self.pending_plaintext.zeroize();
                self.pending_plaintext.clear();
                self.pending_plaintext_pos = 0;
            }
            return Poll::Ready(Ok(false));
        }
        match &mut self.rx {
            RxBackend::Userspace(reader) => {
                match reader.poll_read_plaintext(io, cx, out) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(reader.peer_close_notify())),
                    Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                    Poll::Pending => Poll::Pending,
                }
            }
            #[cfg(target_os = "linux")]
            RxBackend::Kernel {
                plain_buf,
                plain_pos,
                scratch,
                hs_frag_buf,
                peer_close_notify,
            } => poll_kernel_rx_read(
                io,
                tcp_probe,
                KernelRxBuffers {
                    plain_buf,
                    plain_pos,
                    scratch,
                    hs_frag_buf,
                    peer_close_notify,
                },
                cx,
                out,
            ),
        }
    }

    pub fn poll_write<IO: AsyncWrite + Unpin>(
        &mut self,
        io: &mut IO,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let max_plaintext = self.meta.effective_max_plaintext;
        match &mut self.tx {
            TxBackend::Userspace(writer) => {
                writer.poll_write_plaintext(io, cx, buf, max_plaintext)
            }
            #[cfg(target_os = "linux")]
            TxBackend::Kernel { .. } => Pin::new(io).poll_write(cx, buf),
        }
    }

    pub fn poll_write_vectored<IO: AsyncWrite + Unpin>(
        &mut self,
        io: &mut IO,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let max_plaintext = self.meta.effective_max_plaintext;
        match &mut self.tx {
            TxBackend::Userspace(writer) => {
                writer.poll_write_plaintext_vectored(io, cx, bufs, max_plaintext)
            }
            #[cfg(target_os = "linux")]
            TxBackend::Kernel { .. } => Pin::new(io).poll_write_vectored(cx, bufs),
        }
    }

    #[must_use]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(unused_variables, reason = "Kernel backend only consults io on Linux")
    )]
    pub fn is_write_vectored<IO: AsyncWrite>(&self, io: &IO) -> bool {
        match &self.tx {
            TxBackend::Userspace(_) => true,
            #[cfg(target_os = "linux")]
            TxBackend::Kernel { .. } => io.is_write_vectored(),
        }
    }

    /// Queues a TLS `close_notify` alert for transmission on the next flush.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if encrypting the alert record in userspace fails.
    pub fn queue_close_notify(&mut self) -> io::Result<()> {
        match &mut self.tx {
            TxBackend::Userspace(writer) => writer.queue_close_notify(),
            #[cfg(target_os = "linux")]
            TxBackend::Kernel {
                pending_close_notify,
                close_notify_sent,
            } => {
                if !*close_notify_sent {
                    *pending_close_notify = true;
                }
                Ok(())
            }
        }
    }

    pub fn poll_flush<IO: AsyncWrite + Unpin>(
        &mut self,
        io: &mut IO,
        #[cfg(target_os = "linux")] tcp_probe: Option<TcpProbeFn<IO>>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.tx {
            TxBackend::Userspace(writer) => match writer.poll_flush_pending(io, cx) {
                Poll::Ready(Ok(())) => Pin::new(io).poll_flush(cx),
                other => other,
            },
            #[cfg(target_os = "linux")]
            TxBackend::Kernel {
                pending_close_notify,
                close_notify_sent,
            } => {
                if *pending_close_notify && !*close_notify_sent {
                    let tcp = tcp_probe
                        .and_then(|f| f(&*io))
                        .map(|(t, _)| t)
                        .ok_or_else(|| {
                            io::Error::other("kTLS close_notify requires an underlying TcpStream")
                        })?;
                    loop {
                        match tcp.poll_write_ready(cx) {
                            Poll::Ready(Ok(())) => {}
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Pending => return Poll::Pending,
                        }
                        match tcp.try_io(Interest::WRITABLE, || {
                            ktls_send_record(
                                tcp.as_fd(),
                                CONTENT_ALERT,
                                &[ALERT_LEVEL_WARNING, ALERT_DESC_CLOSE_NOTIFY],
                            )
                        }) {
                            Ok(_) => {
                                *pending_close_notify = false;
                                *close_notify_sent = true;
                                break;
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                            Err(err) => return Poll::Ready(Err(err)),
                        }
                    }
                }
                Pin::new(io).poll_flush(cx)
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct KernelRxBuffers<'a> {
    plain_buf: &'a mut Vec<u8>,
    plain_pos: &'a mut usize,
    scratch: &'a mut [u8],
    hs_frag_buf: &'a mut Vec<u8>,
    peer_close_notify: &'a mut bool,
}

#[cfg(target_os = "linux")]
fn poll_kernel_rx_read<IO: AsyncRead + Unpin>(
    io: &IO,
    tcp_probe: Option<TcpProbeFn<IO>>,
    bufs: KernelRxBuffers<'_>,
    cx: &mut Context<'_>,
    out: &mut ReadBuf<'_>,
) -> Poll<io::Result<bool>> {
    let KernelRxBuffers {
        plain_buf,
        plain_pos,
        scratch,
        hs_frag_buf,
        peer_close_notify,
    } = bufs;
    let tcp = tcp_probe
        .and_then(|f| f(io))
        .map(|(t, _)| t)
        .ok_or_else(|| io::Error::other("kTLS kernel RX requires an underlying TcpStream"))?;
    loop {
        if *plain_pos < plain_buf.len() {
            let avail = plain_buf.len() - *plain_pos;
            let n = avail.min(out.remaining());
            if let Some(slice) = plain_buf.get(*plain_pos..*plain_pos + n) {
                out.put_slice(slice);
            }
            *plain_pos += n;
            if *plain_pos == plain_buf.len() {
                plain_buf.zeroize();
                plain_buf.clear();
                *plain_pos = 0;
            }
            return Poll::Ready(Ok(false));
        }
        if *peer_close_notify {
            return Poll::Ready(Ok(true));
        }
        match tcp.poll_read_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }
        match tcp.try_io(Interest::READABLE, || {
            ktls_recv_record(tcp.as_fd(), scratch)
        }) {
            Ok((0, _)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "kTLS receive EOF without close_notify, record boundary unknown",
                )));
            }
            Ok((n, record_type)) => {
                let rtype = record_type.unwrap_or(CONTENT_APPLICATION_DATA);
                if let Some(done) = handle_kernel_rx_record(
                    rtype,
                    n,
                    plain_buf,
                    scratch,
                    hs_frag_buf,
                    peer_close_notify,
                    out,
                )? {
                    return Poll::Ready(Ok(done));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => return Poll::Ready(Err(err)),
        }
    }
}

#[cfg(target_os = "linux")]
fn handle_kernel_rx_record(
    rtype: u8,
    n: usize,
    plain_buf: &mut Vec<u8>,
    scratch: &mut [u8],
    hs_frag_buf: &mut Vec<u8>,
    peer_close_notify: &mut bool,
    out: &mut ReadBuf<'_>,
) -> io::Result<Option<bool>> {
    let payload = scratch
        .get_mut(..n)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "kTLS record length out of range"))?;
    match rtype {
        CONTENT_APPLICATION_DATA => {
            let direct_n = n.min(out.remaining());
            if let Some((direct, spill)) = payload.split_at_checked(direct_n) {
                out.put_slice(direct);
                if !spill.is_empty() {
                    plain_buf.extend_from_slice(spill);
                }
            }
            payload.zeroize();
            Ok(Some(false))
        }
        CONTENT_ALERT => {
            let alert = match payload {
                [level, desc] => Ok((*level, *desc)),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed kTLS alert record",
                )),
            };
            payload.zeroize();
            let (level, desc) = alert?;
            if level == ALERT_LEVEL_WARNING && desc == ALERT_DESC_CLOSE_NOTIFY {
                *peer_close_notify = true;
                return Ok(Some(true));
            }
            if level == ALERT_LEVEL_FATAL || level != ALERT_LEVEL_WARNING {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("received kTLS fatal alert ({level}, {desc})"),
                ));
            }
            Ok(None)
        }
        CONTENT_HANDSHAKE => {
            if hs_frag_buf.len().saturating_add(n) > MAX_TLS13_NST_BUFFER {
                payload.zeroize();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "kTLS post-handshake buffer overflow",
                ));
            }
            hs_frag_buf.extend_from_slice(payload);
            payload.zeroize();
            process_kernel_handshake_fragments(hs_frag_buf)?;
            Ok(None)
        }
        CONTENT_CHANGE_CIPHER_SPEC => {
            payload.zeroize();
            Ok(None)
        }
        other => {
            payload.zeroize();
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected kTLS record content type {other}"),
            ))
        }
    }
}

#[cfg(target_os = "linux")]
fn process_kernel_handshake_fragments(hs_frag_buf: &mut Vec<u8>) -> io::Result<()> {
    let mut consumed = 0_usize;
    while let Some(rem) = hs_frag_buf.get(consumed..) {
        let Some((&[msg_type, b1, b2, b3], after_hdr)) = rem.split_first_chunk::<4>() else {
            break;
        };
        let body_len = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
        let Some(body) = after_hdr.get(..body_len) else {
            break;
        };
        if msg_type != HANDSHAKE_NEW_SESSION_TICKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected kTLS post-handshake message type {msg_type}"),
            ));
        }
        validate_tls13_new_session_ticket_body(body)?;
        consumed += 4 + body_len;
    }
    if consumed > 0 {
        let rem = hs_frag_buf.len().saturating_sub(consumed);
        hs_frag_buf.copy_within(consumed.., 0);
        if let Some(tail) = hs_frag_buf.get_mut(rem..) {
            tail.zeroize();
        }
        hs_frag_buf.truncate(rem);
    }
    Ok(())
}

/// Probes an erased platform-layer async I/O handle to resolve its underlying `TcpStream`
/// and whether an active anti-DPI wrapper blocks post-handshake kTLS.
pub fn probe_ktls_platform_socket<IO: 'static>(io: &IO) -> Option<(&TcpStream, bool)> {
    let any: &dyn Any = io;
    if let Some(tcp) = any.downcast_ref::<TcpStream>() {
        return Some((tcp, false));
    }
    if let Some(sock) =
        any.downcast_ref::<weneed_platform_net::platform_network::OutboundSocket<TcpStream>>()
    {
        return Some((sock, false));
    }
    if let Some(tfo) = any.downcast_ref::<weneed_platform_net::DeferredTfoTcpStream>() {
        return tfo.as_tcp_stream().map(|tcp| (tcp, false));
    }
    if let Some(platform_tcp) = any.downcast_ref::<weneed_platform_net::PlatformTcpStream>() {
        return platform_tcp.as_tcp_stream().map(|tcp| (tcp, false));
    }
    if let Some(sock) = any.downcast_ref::<weneed_platform_net::platform_network::OutboundSocket<
        weneed_platform_net::DeferredTfoTcpStream,
    >>() {
        return sock.as_tcp_stream().map(|tcp| (tcp, false));
    }
    if let Some(sock) = any.downcast_ref::<weneed_platform_net::platform_network::OutboundSocket<
        weneed_platform_net::PlatformTcpStream,
    >>() {
        return sock.as_tcp_stream().map(|tcp| (tcp, false));
    }
    if let Some(anti) = any.downcast_ref::<weneed_platform_net::anti_dpi::AntiDpiTcpStream>() {
        return Some((anti.as_tcp_stream(), anti.blocks_post_handshake_ktls()));
    }
    if let Some(maybe_anti) =
        any.downcast_ref::<weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream>()
    {
        return maybe_anti
            .connected_tcp_stream()
            .map(|tcp| (tcp, maybe_anti.blocks_post_handshake_ktls()));
    }
    if let Some(prefixed) =
        any.downcast_ref::<weneed_platform_net::prefixed_io::PrefixedIo<TcpStream>>()
    {
        return prefixed.prefix.is_empty().then_some((&prefixed.io, false));
    }
    if let Some(inbound) =
        any.downcast_ref::<weneed_platform_net::listener_socket::InboundStreamIo>()
    {
        return if let weneed_platform_net::listener_socket::InboundStreamIo::Tcp(tcp) = inbound {
            Some((tcp, false))
        } else {
            None
        };
    }
    if let Some(prefixed) = any.downcast_ref::<weneed_platform_net::prefixed_io::PrefixedIo<
        weneed_platform_net::listener_socket::InboundStreamIo,
    >>() {
        if !prefixed.prefix.is_empty() {
            return None;
        }
        return if let weneed_platform_net::listener_socket::InboundStreamIo::Tcp(tcp) =
            &prefixed.io
        {
            Some((tcp, false))
        } else {
            None
        };
    }
    None
}

#[cfg(target_os = "linux")]
fn build_kernel_cipher_info(
    version: TlsProtoVersion,
    seq: u64,
    secret: &ConnectionTrafficSecrets,
    tx: bool,
) -> io::Result<KtlsCipherInfo> {
    let raw_version = match version {
        TlsProtoVersion::Tls12 => TLS_1_2_VERSION,
        TlsProtoVersion::Tls13 => TLS_1_3_VERSION,
    };
    let rec_seq = seq.to_be_bytes();
    match secret {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            let key_arr: [u8; 16] = key
                .as_ref()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid AES-128 key length"))?;
            let raw_iv: [u8; 12] = iv
                .as_ref()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid AES-128 IV length"))?;
            let salt = [raw_iv[0], raw_iv[1], raw_iv[2], raw_iv[3]];
            let mut iv_arr = [
                raw_iv[4], raw_iv[5], raw_iv[6], raw_iv[7], raw_iv[8], raw_iv[9], raw_iv[10],
                raw_iv[11],
            ];
            if version == TlsProtoVersion::Tls12 && tx {
                iv_arr = u64::from_be_bytes(iv_arr).wrapping_add(seq).to_be_bytes();
            }
            Ok(KtlsCipherInfo::Aes128Gcm {
                version: raw_version,
                key: key_arr,
                salt,
                iv: iv_arr,
                rec_seq,
            })
        }
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let key_arr: [u8; 32] = key
                .as_ref()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid AES-256 key length"))?;
            let raw_iv: [u8; 12] = iv
                .as_ref()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid AES-256 IV length"))?;
            let salt = [raw_iv[0], raw_iv[1], raw_iv[2], raw_iv[3]];
            let mut iv_arr = [
                raw_iv[4], raw_iv[5], raw_iv[6], raw_iv[7], raw_iv[8], raw_iv[9], raw_iv[10],
                raw_iv[11],
            ];
            if version == TlsProtoVersion::Tls12 && tx {
                iv_arr = u64::from_be_bytes(iv_arr).wrapping_add(seq).to_be_bytes();
            }
            Ok(KtlsCipherInfo::Aes256Gcm {
                version: raw_version,
                key: key_arr,
                salt,
                iv: iv_arr,
                rec_seq,
            })
        }
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            let key_arr: [u8; 32] = key.as_ref().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid ChaCha20 key length")
            })?;
            let iv_arr: [u8; 12] = iv.as_ref().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid ChaCha20 IV length")
            })?;
            Ok(KtlsCipherInfo::Chacha20Poly1305 {
                version: raw_version,
                key: key_arr,
                iv: iv_arr,
                rec_seq,
            })
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported kTLS traffic secret variant",
        )),
    }
}

pub enum KtlsActivation<C> {
    Activated(Box<ActiveKtlsState>),
    LeaveInRustls(C),
}

struct ActivationPrecheck {
    proto: TlsProtoVersion,
    #[cfg(target_os = "linux")]
    can_tx: bool,
    #[cfg(target_os = "linux")]
    can_rx: bool,
}

struct KtlsPrecheckState {
    ktls: KtlsPlan,
    eligible: bool,
    ready: bool,
    version: Option<ProtocolVersion>,
    suite: Option<SupportedCipherSuite>,
    effective_max_plaintext: usize,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LinuxKtlsDirections {
    can_tx: bool,
    can_rx: bool,
}

/// Decides which kTLS directions are safe to offload on Linux before attaching
/// `TCP_ULP` or consuming the `rustls` connection via secret extraction.
///
/// Linux kernel TX offload does not honor reduced negotiated RFC 8449 record
/// limits unless `TLS_TX_MAX_PAYLOAD_LEN` is programmed after an irreversible
/// `TLS_TX` install. When `effective_max_plaintext < MAX_TLS_PLAINTEXT_LEN`,
/// kernel TX is declined up front: TX-only plans remain in `rustls` untouched,
/// while RX-capable plans offload RX only and keep TX on the userspace writer
/// that strictly enforces `effective_max_plaintext`.
#[cfg(any(target_os = "linux", test))]
fn select_linux_ktls_directions(
    ktls: KtlsPlan,
    proto: TlsProtoVersion,
    aead: TlsAeadKind,
    kernel: (u32, u32),
    effective_max_plaintext: usize,
) -> Option<LinuxKtlsDirections> {
    let min_tx = match (proto, aead) {
        (_, TlsAeadKind::Chacha20Poly1305) => (5, 11),
        (TlsProtoVersion::Tls13, _) => (4, 17),
        (TlsProtoVersion::Tls12, _) => (4, 13),
    };
    let mut can_tx = ktls.tx && kernel >= min_tx;
    if ktls.tx && !can_tx {
        warn_ktls_fallback_once(
            "kernel_tx_too_old",
            &format!(
                "Linux kernel {}.{} is below TX kTLS minimum {}.{}",
                kernel.0, kernel.1, min_tx.0, min_tx.1
            ),
        );
    }
    if can_tx && effective_max_plaintext < MAX_TLS_PLAINTEXT_LEN {
        warn_ktls_fallback_once(
            "reduced_record_size_limit",
            &format!(
                "negotiated TLS record plaintext limit {effective_max_plaintext} is below {MAX_TLS_PLAINTEXT_LEN}; declining kernel TX offload"
            ),
        );
        can_tx = false;
    }
    let can_rx = ktls.rx && kernel >= (6, 0);
    if ktls.rx && !can_rx {
        warn_ktls_fallback_once(
            "kernel_rx_too_old",
            &format!(
                "Linux kernel {}.{} is below RX kTLS minimum 6.0",
                kernel.0, kernel.1
            ),
        );
    }
    if !can_tx && !can_rx {
        return None;
    }
    Some(LinuxKtlsDirections { can_tx, can_rx })
}

fn precheck_ktls<IO: 'static>(
    io: &IO,
    probe: TcpProbeFn<IO>,
    state: &KtlsPrecheckState,
) -> Option<ActivationPrecheck> {
    if !state.ktls.is_enabled() || !state.eligible {
        return None;
    }
    if !state.ready {
        warn_ktls_fallback_once(
            "handshake_not_ready",
            "TLS connection still has pending handshake or partial record state",
        );
        return None;
    }
    let (Some(ver), Some(cipher)) = (state.version, state.suite) else {
        warn_ktls_fallback_once("missing_cipher_state", "missing negotiated TLS version or cipher suite");
        return None;
    };
    let Some((proto, aead)) = classify_protocol_cipher(ver, cipher) else {
        warn_ktls_fallback_once(
            "unsupported_cipher_or_version",
            "negotiated TLS version/cipher is ineligible for kTLS",
        );
        return None;
    };
    let Some((tcp, blocks_ktls)) = probe(io) else {
        warn_ktls_fallback_once(
            "non_tcp_transport",
            "underlying stream is not a direct TCP socket",
        );
        return None;
    };
    if blocks_ktls {
        warn_ktls_fallback_once(
            "anti_dpi_incompatible",
            "active anti-DPI socket wrapper is incompatible with post-handshake kTLS",
        );
        return None;
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (tcp, aead, proto, state.effective_max_plaintext);
        warn_ktls_fallback_once(
            "unsupported_platform",
            &format!("kernel TLS offload is unsupported on {}", std::env::consts::OS),
        );
        None
    }

    #[cfg(target_os = "linux")]
    {
        let kernel = match linux_kernel_major_minor() {
            Ok(v) => v,
            Err(err) => {
                warn_ktls_fallback_once(
                    "kernel_version_unknown",
                    &format!("failed to determine Linux kernel version: {err}"),
                );
                return None;
            }
        };
        let directions = select_linux_ktls_directions(
            state.ktls,
            proto,
            aead,
            kernel,
            state.effective_max_plaintext,
        )?;
        if let Err(err) = enable_tcp_ulp_tls(tcp.as_fd()) {
            warn_ktls_fallback_once(
                "tcp_ulp_tls_unavailable",
                &format!("setsockopt(TCP_ULP, tls) failed: {err}"),
            );
            return None;
        }
        Some(ActivationPrecheck {
            proto,
            can_tx: directions.can_tx,
            can_rx: directions.can_rx,
        })
    }
}

fn drain_rustls_plaintext<R: io::Read>(mut reader: R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(slice) = chunk.get(..n) {
                    out.extend_from_slice(slice);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
            Err(err) => {
                chunk.zeroize();
                out.zeroize();
                return Err(err);
            }
        }
    }
    chunk.zeroize();
    Ok(out)
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "ExtractedSecrets is moved into userspace state on non-Linux and owned/zeroized on Linux"
)]
fn finish_activation<IO: 'static>(
    io: &IO,
    probe: TcpProbeFn<IO>,
    precheck: &ActivationPrecheck,
    secrets: ExtractedSecrets,
    meta: KtlsSessionMetadata,
    pending_plaintext: Vec<u8>,
) -> io::Result<ActiveKtlsState> {
    let (tx_kind, rx_kind) = (
        aead_kind_for_secret(&secrets.tx.1),
        aead_kind_for_secret(&secrets.rx.1),
    );
    if tx_kind.is_none() || rx_kind.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "extracted TLS secrets use unsupported cipher",
        ));
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (io, probe);
        ActiveKtlsState::from_extracted_userspace(
            precheck.proto,
            secrets,
            meta,
            pending_plaintext,
            None,
        )
    }

    #[cfg(target_os = "linux")]
    {
        let tcp = probe(io)
            .map(|(tcp, _)| tcp)
            .ok_or_else(|| io::Error::other("probed TcpStream disappeared during kTLS setup"))?;
        let mut kernel_tx = false;
        if precheck.can_tx && meta.effective_max_plaintext >= MAX_TLS_PLAINTEXT_LEN {
            let tx_info =
                build_kernel_cipher_info(precheck.proto, secrets.tx.0, &secrets.tx.1, true)?;
            match set_ktls_crypto_info(tcp.as_fd(), true, &tx_info) {
                Ok(()) => kernel_tx = true,
                Err(err) => warn_ktls_fallback_once(
                    "setsockopt_tls_tx_failed",
                    &format!("setsockopt(SOL_TLS, TLS_TX) failed: {err}"),
                ),
            }
        }
        let mut kernel_rx = false;
        if precheck.can_rx {
            let rx_info =
                build_kernel_cipher_info(precheck.proto, secrets.rx.0, &secrets.rx.1, false)?;
            match set_ktls_crypto_info(tcp.as_fd(), false, &rx_info) {
                Ok(()) => kernel_rx = true,
                Err(err) => warn_ktls_fallback_once(
                    "setsockopt_tls_rx_failed",
                    &format!("setsockopt(SOL_TLS, TLS_RX) failed: {err}"),
                ),
            }
        }
        let tx = if kernel_tx {
            TxBackend::Kernel {
                pending_close_notify: false,
                close_notify_sent: false,
            }
        } else {
            TxBackend::Userspace(UserspaceTlsRecordWriter::new(
                precheck.proto,
                secrets.tx.0,
                &secrets.tx.1,
            )?)
        };
        let rx = if kernel_rx {
            RxBackend::Kernel {
                plain_buf: Vec::new(),
                plain_pos: 0,
                scratch: vec![0_u8; MAX_TLS_PLAINTEXT_LEN + 256],
                hs_frag_buf: Vec::new(),
                peer_close_notify: false,
            }
        } else {
            RxBackend::Userspace(UserspaceTlsRecordReader::new(
                precheck.proto,
                secrets.rx.0,
                &secrets.rx.1,
                None,
            )?)
        };
        Ok(ActiveKtlsState {
            rx,
            tx,
            pending_plaintext,
            pending_plaintext_pos: 0,
            meta,
        })
    }
}

/// Attempts to transition a post-handshake `ClientConnection` to kTLS using the platform socket probe.
///
/// # Errors
///
/// Returns an `io::Error` if draining buffered plaintext, extracting TLS secrets, or
/// initializing the kTLS/userspace record backend fails.
pub fn try_activate_client_ktls<IO: 'static>(
    io: &IO,
    conn: ClientConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<ClientConnection>> {
    try_activate_client_ktls_with_probe(
        io,
        probe_ktls_platform_socket::<IO>,
        conn,
        ktls,
        vision_flow,
        at_record_boundary,
    )
}

/// Attempts to transition a post-handshake `ClientConnection` to kTLS using a custom socket probe.
///
/// # Errors
///
/// Returns an `io::Error` if draining buffered plaintext, extracting TLS secrets, or
/// initializing the kTLS/userspace record backend fails.
pub fn try_activate_client_ktls_with_probe<IO: 'static>(
    io: &IO,
    probe: TcpProbeFn<IO>,
    mut conn: ClientConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<ClientConnection>> {
    let effective_max_plaintext = conn.effective_max_plaintext();
    let precheck_state = KtlsPrecheckState {
        ktls,
        eligible: !vision_flow,
        ready: !conn.is_handshaking() && !conn.wants_write() && at_record_boundary,
        version: conn.protocol_version(),
        suite: conn.negotiated_cipher_suite(),
        effective_max_plaintext,
    };
    let Some(precheck) = precheck_ktls(io, probe, &precheck_state) else {
        return Ok(KtlsActivation::LeaveInRustls(conn));
    };
    let meta = KtlsSessionMetadata {
        alpn_protocol: conn.alpn_protocol().map(<[u8]>::to_vec),
        protocol_version: conn.protocol_version(),
        peer_certificates: conn.peer_certificates().map(<[CertificateDer<'static>]>::to_vec),
        server_name: None,
        reality_verification: None,
        effective_max_plaintext,
    };
    let pending_plaintext = drain_rustls_plaintext(conn.reader())?;
    let secrets = conn.dangerous_extract_secrets().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("client dangerous_extract_secrets failed: {err}"),
        )
    })?;
    let active = finish_activation(io, probe, &precheck, secrets, meta, pending_plaintext)?;
    Ok(KtlsActivation::Activated(Box::new(active)))
}

/// Attempts to transition a post-handshake `ServerConnection` to kTLS using the platform socket probe.
///
/// # Errors
///
/// Returns an `io::Error` if draining buffered plaintext, extracting TLS secrets, or
/// initializing the kTLS/userspace record backend fails.
pub fn try_activate_server_ktls<IO: 'static>(
    io: &IO,
    conn: ServerConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    has_direct_control: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<ServerConnection>> {
    try_activate_server_ktls_with_probe(
        io,
        probe_ktls_platform_socket::<IO>,
        conn,
        ktls,
        vision_flow,
        has_direct_control,
        at_record_boundary,
    )
}

/// Attempts to transition a post-handshake `ServerConnection` to kTLS using a custom socket probe.
///
/// # Errors
///
/// Returns an `io::Error` if draining buffered plaintext, extracting TLS secrets, or
/// initializing the kTLS/userspace record backend fails.
pub fn try_activate_server_ktls_with_probe<IO: 'static>(
    io: &IO,
    probe: TcpProbeFn<IO>,
    mut conn: ServerConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    has_direct_control: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<ServerConnection>> {
    let effective_max_plaintext = conn.effective_max_plaintext();
    let precheck_state = KtlsPrecheckState {
        ktls,
        eligible: !vision_flow && !has_direct_control,
        ready: !conn.is_handshaking() && !conn.wants_write() && at_record_boundary,
        version: conn.protocol_version(),
        suite: conn.negotiated_cipher_suite(),
        effective_max_plaintext,
    };
    let Some(precheck) = precheck_ktls(io, probe, &precheck_state) else {
        return Ok(KtlsActivation::LeaveInRustls(conn));
    };
    let meta = KtlsSessionMetadata {
        alpn_protocol: conn.alpn_protocol().map(<[u8]>::to_vec),
        protocol_version: conn.protocol_version(),
        peer_certificates: conn.peer_certificates().map(<[CertificateDer<'static>]>::to_vec),
        server_name: conn.server_name().map(str::to_owned),
        reality_verification: None,
        effective_max_plaintext,
    };
    let pending_plaintext = drain_rustls_plaintext(conn.reader())?;
    let secrets = conn.dangerous_extract_secrets().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("server dangerous_extract_secrets failed: {err}"),
        )
    })?;
    let active = finish_activation(io, probe, &precheck, secrets, meta, pending_plaintext)?;
    Ok(KtlsActivation::Activated(Box::new(active)))
}

/// Attempts to transition a post-handshake REALITY client connection to kTLS using the platform probe.
///
/// # Errors
///
/// Returns an `io::Error` if draining buffered plaintext, extracting TLS secrets, or
/// initializing the kTLS/userspace record backend fails.
pub fn try_activate_reality_client_ktls<IO: 'static>(
    io: &IO,
    conn: PhysicalRealityClientConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    has_direct_control: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<PhysicalRealityClientConnection>> {
    try_activate_reality_client_ktls_with_probe(
        io,
        probe_ktls_platform_socket::<IO>,
        conn,
        ktls,
        vision_flow,
        has_direct_control,
        at_record_boundary,
    )
}

/// Attempts to transition a post-handshake REALITY client connection to kTLS using a custom probe.
///
/// # Errors
///
/// Returns an `io::Error` if draining buffered plaintext, extracting TLS secrets, or
/// initializing the kTLS/userspace record backend fails.
pub fn try_activate_reality_client_ktls_with_probe<IO: 'static>(
    io: &IO,
    probe: TcpProbeFn<IO>,
    mut conn: PhysicalRealityClientConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    has_direct_control: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<PhysicalRealityClientConnection>> {
    if conn.verification_outcome() != RealityCertificateVerification::RealityAuthenticated {
        return Ok(KtlsActivation::LeaveInRustls(conn));
    }
    let effective_max_plaintext = conn.connection().effective_max_plaintext();
    let precheck_state = KtlsPrecheckState {
        ktls,
        eligible: !vision_flow && !has_direct_control,
        ready: !conn.connection().is_handshaking()
            && !conn.connection().wants_write()
            && at_record_boundary,
        version: conn.connection().protocol_version(),
        suite: conn.connection().negotiated_cipher_suite(),
        effective_max_plaintext,
    };
    let Some(precheck) = precheck_ktls(io, probe, &precheck_state) else {
        return Ok(KtlsActivation::LeaveInRustls(conn));
    };
    let meta = KtlsSessionMetadata {
        alpn_protocol: conn.connection().alpn_protocol().map(<[u8]>::to_vec),
        protocol_version: conn.connection().protocol_version(),
        peer_certificates: conn
            .connection()
            .peer_certificates()
            .map(<[CertificateDer<'static>]>::to_vec),
        server_name: None,
        reality_verification: Some(conn.verification_outcome()),
        effective_max_plaintext,
    };
    let pending_plaintext = drain_rustls_plaintext(conn.connection_mut().reader())?;
    let inner = conn.into_inner();
    let secrets = inner.dangerous_extract_secrets().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("REALITY client dangerous_extract_secrets failed: {err}"),
        )
    })?;
    let active = finish_activation(io, probe, &precheck, secrets, meta, pending_plaintext)?;
    Ok(KtlsActivation::Activated(Box::new(active)))
}

/// Standalone async stream wrapper over [`ActiveKtlsState`], used directly in unit tests and
/// non-`RustlsAsyncStream` harnesses.
pub struct KtlsStream<IO> {
    io: IO,
    active: ActiveKtlsState,
    sent_close_notify: bool,
    #[cfg(target_os = "linux")]
    tcp_probe: Option<TcpProbeFn<IO>>,
}

impl<IO> KtlsStream<IO> {
    /// Creates a userspace-backed [`KtlsStream`] from extracted `rustls` secrets
    /// using the standard 16 KiB maximum TLS record plaintext size.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if `version` or the extracted traffic secrets are unsupported.
    pub fn from_extracted_userspace(
        io: IO,
        version: ProtocolVersion,
        secrets: ExtractedSecrets,
        kernel_conn: Option<KernelConnection<ClientConnectionData>>,
    ) -> io::Result<Self> {
        Self::from_extracted_userspace_with_max_plaintext(
            io,
            version,
            secrets,
            kernel_conn,
            MAX_TLS_PLAINTEXT_LEN,
        )
    }

    /// Creates a userspace-backed [`KtlsStream`] from extracted `rustls` secrets
    /// with an explicit negotiated `effective_max_plaintext` upper bound.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if `version` or the extracted traffic secrets are unsupported.
    pub fn from_extracted_userspace_with_max_plaintext(
        io: IO,
        version: ProtocolVersion,
        secrets: ExtractedSecrets,
        kernel_conn: Option<KernelConnection<ClientConnectionData>>,
        effective_max_plaintext: usize,
    ) -> io::Result<Self> {
        let proto = match version {
            ProtocolVersion::TLSv1_2 => TlsProtoVersion::Tls12,
            ProtocolVersion::TLSv1_3 => TlsProtoVersion::Tls13,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unsupported TLS protocol version",
                ));
            }
        };
        let meta = KtlsSessionMetadata {
            alpn_protocol: None,
            protocol_version: Some(version),
            peer_certificates: None,
            server_name: None,
            reality_verification: None,
            effective_max_plaintext: effective_max_plaintext.clamp(1, MAX_TLS_PLAINTEXT_LEN),
        };
        let active = ActiveKtlsState::from_extracted_userspace(
            proto,
            secrets,
            meta,
            Vec::new(),
            kernel_conn,
        )?;
        Ok(Self {
            io,
            active,
            sent_close_notify: false,
            #[cfg(target_os = "linux")]
            tcp_probe: None,
        })
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for KtlsStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.active.poll_read(
            &mut this.io,
            #[cfg(target_os = "linux")]
            this.tcp_probe,
            cx,
            buf,
        ) {
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for KtlsStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.active.poll_write(&mut this.io, cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.active.poll_write_vectored(&mut this.io, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.active.is_write_vectored(&self.io)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.active.poll_flush(
            &mut this.io,
            #[cfg(target_os = "linux")]
            this.tcp_probe,
            cx,
        )
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.sent_close_notify {
            this.active.queue_close_notify()?;
            this.sent_close_notify = true;
        }
        match this.active.poll_flush(
            &mut this.io,
            #[cfg(target_os = "linux")]
            this.tcp_probe,
            cx,
        ) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_shutdown(cx),
            other => other,
        }
    }
}

impl<IO> weneed_platform_net::RecordPlaintextBudget for KtlsStream<IO> {
    fn effective_max_plaintext(&self) -> Option<usize> {
        Some(self.active.effective_max_plaintext())
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        let limit = self.active.effective_max_plaintext();
        (limit < 16 * 1024).then_some(limit)
    }
}

#[cfg(test)]
#[path = "../unit_tests/inline/ktls_stream_tests.rs"]
mod tests;
