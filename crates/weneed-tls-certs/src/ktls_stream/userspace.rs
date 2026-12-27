// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aws_lc_rs::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use rustls::client::ClientConnectionData;
use rustls::kernel::KernelConnection;
use rustls::{CipherSuite, ConnectionTrafficSecrets, ProtocolVersion, SupportedCipherSuite};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroize;

pub(super) const MAX_TLS_PLAINTEXT_LEN: usize = 16 * 1024;
const MAX_TLS_CIPHERTEXT_EXPANSION: usize = 2048;
const MAX_TLS13_CIPHERTEXT_LEN: usize = MAX_TLS_PLAINTEXT_LEN + 256;
const MAX_TLS13_INNER_PLAINTEXT_LEN: usize = MAX_TLS_PLAINTEXT_LEN + 1;
pub(super) const MAX_TLS13_NST_BUFFER: usize = 64 * 1024;
const AEAD_TAG_LEN: usize = 16;
const TLS12_EXPLICIT_NONCE_LEN: usize = 8;

pub(super) const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
pub(super) const CONTENT_ALERT: u8 = 21;
pub(super) const CONTENT_HANDSHAKE: u8 = 22;
pub(super) const CONTENT_APPLICATION_DATA: u8 = 23;
pub(super) const ALERT_LEVEL_WARNING: u8 = 1;
#[cfg(test)]
pub(super) const ALERT_LEVEL_FATAL: u8 = 2;
const ALERT_DESC_USER_CANCELED: u8 = 90;
pub(super) const ALERT_DESC_CLOSE_NOTIFY: u8 = 0;
pub(super) const HANDSHAKE_NEW_SESSION_TICKET: u8 = 4;


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsProtoVersion {
    Tls12,
    Tls13,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsAeadKind {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

/// Returns true only for an orderly end of application data.
pub(super) fn alert_closes_stream(
    version: TlsProtoVersion,
    bytes: &[u8],
    label: &str,
) -> io::Result<bool> {
    let &[level, description] = bytes else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed {label} alert record"),
        ));
    };
    // RFC 8446 section 6 classifies alerts by description alone. In TLS
    // 1.2 the level still determines whether a warning can be ignored.
    match (version, level, description) {
        (TlsProtoVersion::Tls13, _, ALERT_DESC_CLOSE_NOTIFY)
        | (TlsProtoVersion::Tls12, ALERT_LEVEL_WARNING, ALERT_DESC_CLOSE_NOTIFY) => Ok(true),
        (TlsProtoVersion::Tls13, _, ALERT_DESC_USER_CANCELED)
        | (TlsProtoVersion::Tls12, ALERT_LEVEL_WARNING, _) => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("received {label} fatal alert ({level}, {description})"),
        )),
    }
}

pub(super) fn classify_protocol_cipher(
    version: ProtocolVersion,
    suite: SupportedCipherSuite,
) -> Option<(TlsProtoVersion, TlsAeadKind)> {
    match (version, suite.suite()) {
        (ProtocolVersion::TLSv1_3, CipherSuite::TLS13_AES_128_GCM_SHA256) => {
            Some((TlsProtoVersion::Tls13, TlsAeadKind::Aes128Gcm))
        }
        (ProtocolVersion::TLSv1_3, CipherSuite::TLS13_AES_256_GCM_SHA384) => {
            Some((TlsProtoVersion::Tls13, TlsAeadKind::Aes256Gcm))
        }
        (ProtocolVersion::TLSv1_3, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256) => {
            Some((TlsProtoVersion::Tls13, TlsAeadKind::Chacha20Poly1305))
        }
        (
            ProtocolVersion::TLSv1_2,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ) => Some((TlsProtoVersion::Tls12, TlsAeadKind::Aes128Gcm)),
        (
            ProtocolVersion::TLSv1_2,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        ) => Some((TlsProtoVersion::Tls12, TlsAeadKind::Aes256Gcm)),
        (
            ProtocolVersion::TLSv1_2,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ) => Some((TlsProtoVersion::Tls12, TlsAeadKind::Chacha20Poly1305)),
        _ => None,
    }
}

pub(super) fn aead_kind_for_secret(secret: &ConnectionTrafficSecrets) -> Option<TlsAeadKind> {
    match secret {
        ConnectionTrafficSecrets::Aes128Gcm { .. } => Some(TlsAeadKind::Aes128Gcm),
        ConnectionTrafficSecrets::Aes256Gcm { .. } => Some(TlsAeadKind::Aes256Gcm),
        ConnectionTrafficSecrets::Chacha20Poly1305 { .. } => Some(TlsAeadKind::Chacha20Poly1305),
        _ => None,
    }
}

fn build_less_safe_key(secret: &ConnectionTrafficSecrets) -> io::Result<(TlsAeadKind, LessSafeKey, [u8; 12])> {
    let (kind, alg, key_bytes, iv_bytes): (TlsAeadKind, &'static aws_lc_rs::aead::Algorithm, &[u8], &[u8]) =
        match secret {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                (TlsAeadKind::Aes128Gcm, &AES_128_GCM, key.as_ref(), iv.as_ref())
            }
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                (TlsAeadKind::Aes256Gcm, &AES_256_GCM, key.as_ref(), iv.as_ref())
            }
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => (
                TlsAeadKind::Chacha20Poly1305,
                &CHACHA20_POLY1305,
                key.as_ref(),
                iv.as_ref(),
            ),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unsupported extracted TLS traffic secret algorithm",
                ));
            }
        };
    if iv_bytes.len() != 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid extracted TLS IV length",
        ));
    }
    let unbound = UnboundKey::new(alg, key_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid AEAD key material"))?;
    let mut iv = [0_u8; 12];
    iv.copy_from_slice(iv_bytes);
    Ok((kind, LessSafeKey::new(unbound), iv))
}

fn xor_iv_seq(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    for (dst, b) in nonce.iter_mut().skip(4).zip(seq.to_be_bytes()) {
        *dst ^= b;
    }
    nonce
}

fn make_tls12_aad(seq: u64, content_type: u8, ver_hi: u8, ver_lo: u8, plain_len: u16) -> [u8; 13] {
    let mut aad = [0_u8; 13];
    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8] = content_type;
    aad[9] = ver_hi;
    aad[10] = ver_lo;
    aad[11..13].copy_from_slice(&plain_len.to_be_bytes());
    aad
}

pub(super) fn validate_tls13_new_session_ticket_body(body: &[u8]) -> io::Result<()> {
    // RFC 8446 §4.6.1: lifetime(4) + age_add(4) + nonce_len(1) + nonce + ticket_len(2 >= 1) + ticket + ext_len(2) + exts
    let Some(rest) = body.get(8..) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated TLS 1.3 NewSessionTicket body",
        ));
    };
    let Some((&nonce_len_b, rest)) = rest.split_first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated TLS 1.3 NewSessionTicket body",
        ));
    };
    let nonce_len = usize::from(nonce_len_b);
    let Some((_, rest)) = rest.split_at_checked(nonce_len) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TLS 1.3 NewSessionTicket nonce length",
        ));
    };
    let Some((&[t_hi, t_lo], rest)) = rest.split_first_chunk::<2>() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TLS 1.3 NewSessionTicket nonce length",
        ));
    };
    let ticket_len = usize::from(u16::from_be_bytes([t_hi, t_lo]));
    if ticket_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TLS 1.3 NewSessionTicket ticket length",
        ));
    }
    let Some((_, rest)) = rest.split_at_checked(ticket_len) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TLS 1.3 NewSessionTicket ticket length",
        ));
    };
    let Some((&[e_hi, e_lo], exts)) = rest.split_first_chunk::<2>() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TLS 1.3 NewSessionTicket ticket length",
        ));
    };
    let ext_len = usize::from(u16::from_be_bytes([e_hi, e_lo]));
    if exts.len() != ext_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TLS 1.3 NewSessionTicket extensions length",
        ));
    }
    Ok(())
}

/// Pure-Rust post-handshake TLS record writer (TLS 1.2 & TLS 1.3 AEAD).
pub struct UserspaceTlsRecordWriter {
    version: TlsProtoVersion,
    aead: TlsAeadKind,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
    pending_wire: Vec<u8>,
    pending_offset: usize,
}

impl Drop for UserspaceTlsRecordWriter {
    fn drop(&mut self) {
        self.iv.zeroize();
        self.pending_wire.zeroize();
    }
}

impl UserspaceTlsRecordWriter {
    /// Creates a userspace TLS record writer from extracted `rustls` TX traffic secrets.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the cipher suite or key/IV length is unsupported.
    pub fn new(
        version: TlsProtoVersion,
        seq: u64,
        secret: &ConnectionTrafficSecrets,
    ) -> io::Result<Self> {
        let (aead, key, iv) = build_less_safe_key(secret)?;
        Ok(Self {
            version,
            aead,
            key,
            iv,
            seq,
            pending_wire: Vec::new(),
            pending_offset: 0,
        })
    }

    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.pending_offset < self.pending_wire.len()
    }

    fn next_seq(&mut self) -> io::Result<u64> {
        let cur = self.seq;
        self.seq = cur.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "TLS write sequence number overflow")
        })?;
        Ok(cur)
    }

    fn encrypt_into_pending(&mut self, content_type: u8, plaintext: &[u8]) -> io::Result<()> {
        if plaintext.len() > MAX_TLS_PLAINTEXT_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS plaintext fragment exceeds maximum record size",
            ));
        }
        let plain_len_u16 = u16::try_from(plaintext.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS plaintext fragment exceeds u16 length",
            )
        })?;
        let seq = self.next_seq()?;
        let mut nonce_bytes = xor_iv_seq(&self.iv, seq);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        match (self.version, self.aead) {
            (TlsProtoVersion::Tls13, _) => {
                let cipher_len = u16::try_from(plaintext.len() + 1 + AEAD_TAG_LEN).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "TLS 1.3 ciphertext length overflow")
                })?;
                let [len_hi, len_lo] = cipher_len.to_be_bytes();
                let header = [CONTENT_APPLICATION_DATA, 0x03, 0x03, len_hi, len_lo];
                self.pending_wire.extend_from_slice(&header);
                let body_start = self.pending_wire.len();
                self.pending_wire.extend_from_slice(plaintext);
                self.pending_wire.push(content_type);
                let mut payload = self.pending_wire.split_off(body_start);
                self.key
                    .seal_in_place_append_tag(nonce, Aad::from(header), &mut payload)
                    .map_err(|_| io::Error::other("TLS 1.3 AEAD seal failed"))?;
                self.pending_wire.extend_from_slice(&payload);
                payload.zeroize();
            }
            (TlsProtoVersion::Tls12, TlsAeadKind::Aes128Gcm | TlsAeadKind::Aes256Gcm) => {
                let wire_len =
                    u16::try_from(TLS12_EXPLICIT_NONCE_LEN + plaintext.len() + AEAD_TAG_LEN)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "TLS 1.2 GCM ciphertext length overflow",
                            )
                        })?;
                let [len_hi, len_lo] = wire_len.to_be_bytes();
                let header = [content_type, 0x03, 0x03, len_hi, len_lo];
                let aad = make_tls12_aad(seq, content_type, 0x03, 0x03, plain_len_u16);
                self.pending_wire.extend_from_slice(&header);
                self.pending_wire.extend_from_slice(&nonce_bytes[4..12]);
                let mut payload = plaintext.to_vec();
                self.key
                    .seal_in_place_append_tag(nonce, Aad::from(aad), &mut payload)
                    .map_err(|_| io::Error::other("TLS 1.2 GCM AEAD seal failed"))?;
                self.pending_wire.extend_from_slice(&payload);
                payload.zeroize();
            }
            (TlsProtoVersion::Tls12, TlsAeadKind::Chacha20Poly1305) => {
                let wire_len = u16::try_from(plaintext.len() + AEAD_TAG_LEN).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "TLS 1.2 ChaCha20 ciphertext length overflow",
                    )
                })?;
                let [len_hi, len_lo] = wire_len.to_be_bytes();
                let header = [content_type, 0x03, 0x03, len_hi, len_lo];
                let aad = make_tls12_aad(seq, content_type, 0x03, 0x03, plain_len_u16);
                self.pending_wire.extend_from_slice(&header);
                let mut payload = plaintext.to_vec();
                self.key
                    .seal_in_place_append_tag(nonce, Aad::from(aad), &mut payload)
                    .map_err(|_| io::Error::other("TLS 1.2 ChaCha20 AEAD seal failed"))?;
                self.pending_wire.extend_from_slice(&payload);
                payload.zeroize();
            }
        }
        nonce_bytes.zeroize();
        Ok(())
    }

    fn flush_pending<IO: AsyncWrite + Unpin>(
        &mut self,
        io: &mut IO,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while let Some(pending) = self.pending_wire.get(self.pending_offset..) {
            if pending.is_empty() {
                break;
            }
            match Pin::new(&mut *io).poll_write(cx, pending) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_offset += n;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.pending_offset > 0 {
            self.pending_wire.zeroize();
            self.pending_wire.clear();
            self.pending_offset = 0;
        }
        Poll::Ready(Ok(()))
    }

    pub fn poll_write_plaintext_vectored<IO: AsyncWrite + Unpin>(
        &mut self,
        io: &mut IO,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
        max_plaintext: usize,
    ) -> Poll<io::Result<usize>> {
        if self.has_pending() {
            match self.flush_pending(io, cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let limit = max_plaintext.clamp(1, MAX_TLS_PLAINTEXT_LEN);
        let mut gathered = Vec::new();
        for slice in bufs {
            if slice.is_empty() {
                continue;
            }
            let remaining = limit.saturating_sub(gathered.len());
            if remaining == 0 {
                break;
            }
            let take = slice.len().min(remaining);
            if let Some(prefix) = slice.get(..take) {
                gathered.extend_from_slice(prefix);
            }
        }
        if gathered.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let written = gathered.len();
        let res = self.encrypt_into_pending(CONTENT_APPLICATION_DATA, &gathered);
        gathered.zeroize();
        res?;
        match self.flush_pending(io, cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(written)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    pub fn poll_write_plaintext<IO: AsyncWrite + Unpin>(
        &mut self,
        io: &mut IO,
        cx: &mut Context<'_>,
        buf: &[u8],
        max_plaintext: usize,
    ) -> Poll<io::Result<usize>> {
        if self.has_pending() {
            match self.flush_pending(io, cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let limit = max_plaintext.clamp(1, MAX_TLS_PLAINTEXT_LEN);
        let chunk_len = buf.len().min(limit);
        let chunk = buf.get(..chunk_len).unwrap_or(buf);
        self.encrypt_into_pending(CONTENT_APPLICATION_DATA, chunk)?;
        match self.flush_pending(io, cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(chunk.len())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    /// Encrypts and buffers a TLS `close_notify` alert record.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if sequence numbers overflow or AEAD encryption fails.
    pub fn queue_close_notify(&mut self) -> io::Result<()> {
        self.encrypt_into_pending(CONTENT_ALERT, &[ALERT_LEVEL_WARNING, ALERT_DESC_CLOSE_NOTIFY])
    }

    pub fn poll_flush_pending<IO: AsyncWrite + Unpin>(
        &mut self,
        io: &mut IO,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.flush_pending(io, cx)
    }
}

/// Pure-Rust post-handshake TLS record reader (TLS 1.2 & TLS 1.3 AEAD, handling
/// `NewSessionTicket` and `close_notify`).
pub struct UserspaceTlsRecordReader {
    version: TlsProtoVersion,
    aead: TlsAeadKind,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
    wire_buf: Vec<u8>,
    wire_pos: usize,
    read_scratch: Vec<u8>,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    hs_frag_buf: Vec<u8>,
    peer_close_notify: bool,
    // Only the reader that actually observed a zero-length wire read can
    // attribute it. A nested carrier may return its own UnexpectedEof.
    observed_eof_boundary: Option<bool>,
    kernel_conn: Option<KernelConnection<ClientConnectionData>>,
}

impl Drop for UserspaceTlsRecordReader {
    fn drop(&mut self) {
        self.iv.zeroize();
        self.wire_buf.zeroize();
        self.read_scratch.zeroize();
        self.plain_buf.zeroize();
        self.hs_frag_buf.zeroize();
    }
}

impl UserspaceTlsRecordReader {
    /// Creates a userspace TLS record reader from extracted `rustls` RX traffic secrets.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the cipher suite or key/IV length is unsupported.
    pub fn new(
        version: TlsProtoVersion,
        seq: u64,
        secret: &ConnectionTrafficSecrets,
        kernel_conn: Option<KernelConnection<ClientConnectionData>>,
    ) -> io::Result<Self> {
        let (aead, key, iv) = build_less_safe_key(secret)?;
        Ok(Self {
            version,
            aead,
            key,
            iv,
            seq,
            wire_buf: Vec::new(),
            wire_pos: 0,
            read_scratch: Vec::new(),
            plain_buf: Vec::new(),
            plain_pos: 0,
            hs_frag_buf: Vec::new(),
            peer_close_notify: false,
            observed_eof_boundary: None,
            kernel_conn,
        })
    }

    #[must_use]
    pub fn is_at_record_boundary(&self) -> bool {
        self.wire_pos >= self.wire_buf.len()
    }

    pub(super) fn observed_eof_boundary(&self) -> Option<bool> {
        self.observed_eof_boundary
    }

    #[must_use]
    pub fn peer_close_notify(&self) -> bool {
        self.peer_close_notify
    }

    fn next_seq(&mut self) -> io::Result<u64> {
        let cur = self.seq;
        self.seq = cur.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "TLS read sequence number overflow")
        })?;
        Ok(cur)
    }

    fn compact_wire_buf(&mut self) {
        if self.wire_pos == 0 {
            return;
        }
        let rem = self.wire_buf.len().saturating_sub(self.wire_pos);
        if rem == 0 {
            self.wire_buf.zeroize();
            self.wire_buf.clear();
            self.wire_pos = 0;
        } else if self.wire_pos >= 4096 {
            self.wire_buf.copy_within(self.wire_pos.., 0);
            if let Some(tail) = self.wire_buf.get_mut(rem..) {
                tail.zeroize();
            }
            self.wire_buf.truncate(rem);
            self.wire_pos = 0;
        }
    }

    fn copy_plain_to(&mut self, out: &mut ReadBuf<'_>) -> usize {
        let Some(avail_slice) = self.plain_buf.get(self.plain_pos..) else {
            return 0;
        };
        if avail_slice.is_empty() {
            return 0;
        }
        let to_copy = avail_slice.len().min(out.remaining());
        if let Some(slice) = avail_slice.get(..to_copy) {
            out.put_slice(slice);
        }
        self.plain_pos += to_copy;
        if self.plain_pos == self.plain_buf.len() {
            self.plain_buf.zeroize();
            self.plain_buf.clear();
            self.plain_pos = 0;
        }
        to_copy
    }

    fn process_tls13_handshake_fragment(&mut self, data: &[u8]) -> io::Result<()> {
        if self.hs_frag_buf.len().saturating_add(data.len()) > MAX_TLS13_NST_BUFFER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "post-handshake TLS 1.3 handshake buffer overflow",
            ));
        }
        self.hs_frag_buf.extend_from_slice(data);
        let mut consumed = 0_usize;
        while let Some(rem) = self.hs_frag_buf.get(consumed..) {
            let Some((&[msg_type, b1, b2, b3], after_hdr)) = rem.split_first_chunk::<4>() else {
                break;
            };
            let body_len = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
            if body_len > MAX_TLS13_NST_BUFFER {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "post-handshake TLS 1.3 message too large",
                ));
            }
            let Some(body) = after_hdr.get(..body_len) else {
                break;
            };
            if msg_type != HANDSHAKE_NEW_SESSION_TICKET {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected post-handshake TLS 1.3 message type {msg_type}"),
                ));
            }
            validate_tls13_new_session_ticket_body(body)?;
            if let Some(kc) = self.kernel_conn.as_mut() {
                kc.handle_new_session_ticket(body).map_err(|err| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("NewSessionTicket rejected: {err}"),
                    )
                })?;
            }
            consumed += 4 + body_len;
        }
        if consumed > 0 {
            let rem = self.hs_frag_buf.len().saturating_sub(consumed);
            self.hs_frag_buf.copy_within(consumed.., 0);
            if let Some(tail) = self.hs_frag_buf.get_mut(rem..) {
                tail.zeroize();
            }
            self.hs_frag_buf.truncate(rem);
        }
        Ok(())
    }

    fn handle_decrypted_alert(&mut self, alert_bytes: &[u8], proto_label: &str) -> io::Result<()> {
        self.peer_close_notify |= alert_closes_stream(self.version, alert_bytes, proto_label)?;
        Ok(())
    }

    fn process_tls13_record(
        &mut self,
        header: [u8; 5],
        rec_start: usize,
        rec_end: usize,
        record_len: usize,
    ) -> io::Result<()> {
        if header[0] == CONTENT_CHANGE_CIPHER_SPEC
            && record_len == 1
            && self.wire_buf.get(rec_start).copied() == Some(1)
        {
            return Ok(());
        }
        if header[0] != CONTENT_APPLICATION_DATA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected TLS 1.3 post-handshake record type {}", header[0]),
            ));
        }
        if record_len < 1 + AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 record shorter than AEAD overhead",
            ));
        }
        if record_len > MAX_TLS13_CIPHERTEXT_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 ciphertext length exceeds RFC 8446 maximum",
            ));
        }
        let seq = self.next_seq()?;
        let mut nonce_bytes = xor_iv_seq(&self.iv, seq);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let record_slice = self.wire_buf.get_mut(rec_start..rec_end).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 record slice out of range")
        })?;
        let res = self.key.open_in_place(nonce, Aad::from(header), record_slice);
        nonce_bytes.zeroize();
        let decrypted = res.map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 AEAD authentication failed")
        })?;
        if decrypted.len() > MAX_TLS13_INNER_PLAINTEXT_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 inner plaintext exceeds 16,385-byte RFC 8446 maximum",
            ));
        }
        let inner_pos = decrypted
            .iter()
            .rposition(|&b| b != 0)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.3 inner plaintext missing content type",
                )
            })?;
        let inner_type = decrypted.get(inner_pos).copied().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 inner plaintext missing content type",
            )
        })?;
        let inner_len = inner_pos;
        if inner_len > MAX_TLS_PLAINTEXT_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 decrypted fragment exceeds 16 KiB",
            ));
        }
        let inner_payload = self
            .wire_buf
            .get(rec_start..rec_start + inner_len)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 inner payload out of range")
            })?;
        match inner_type {
            CONTENT_APPLICATION_DATA => {
                self.plain_buf.extend_from_slice(inner_payload);
                Ok(())
            }
            CONTENT_ALERT => {
                let alert = inner_payload.to_vec();
                self.handle_decrypted_alert(&alert, "TLS 1.3")
            }
            CONTENT_HANDSHAKE => {
                let frag = inner_payload.to_vec();
                self.process_tls13_handshake_fragment(&frag)
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected TLS 1.3 inner content type {other}"),
            )),
        }
    }

    fn process_tls12_gcm_record(
        &mut self,
        header: [u8; 5],
        rec_start: usize,
        rec_end: usize,
        record_len: usize,
    ) -> io::Result<()> {
        if header[0] != CONTENT_APPLICATION_DATA && header[0] != CONTENT_ALERT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected TLS 1.2 post-handshake record type {}", header[0]),
            ));
        }
        let overhead = TLS12_EXPLICIT_NONCE_LEN + AEAD_TAG_LEN;
        if record_len < overhead {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.2 AES-GCM record shorter than overhead",
            ));
        }
        let plain_len = record_len - overhead;
        if plain_len > MAX_TLS_PLAINTEXT_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.2 decrypted fragment exceeds 16 KiB",
            ));
        }
        let plain_len_u16 = u16::try_from(plain_len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "TLS 1.2 plaintext length overflow")
        })?;
        let seq = self.next_seq()?;
        let explicit_nonce = self
            .wire_buf
            .get(rec_start..rec_start + TLS12_EXPLICIT_NONCE_LEN)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "TLS 1.2 explicit nonce out of range")
            })?;
        let mut nonce_bytes = [0_u8; 12];
        nonce_bytes[..4].copy_from_slice(&self.iv[..4]);
        nonce_bytes[4..12].copy_from_slice(explicit_nonce);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let aad = make_tls12_aad(seq, header[0], header[1], header[2], plain_len_u16);
        let p_start = rec_start + TLS12_EXPLICIT_NONCE_LEN;
        let cipher_slice = self.wire_buf.get_mut(p_start..rec_end).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "TLS 1.2 GCM slice out of range")
        })?;
        let res = self.key.open_in_place(nonce, Aad::from(aad), cipher_slice);
        nonce_bytes.zeroize();
        let dec_len = res
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "TLS 1.2 GCM AEAD authentication failed")
            })?
            .len();
        let plain = self.wire_buf.get(p_start..p_start + dec_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "TLS 1.2 GCM plaintext out of range")
        })?;
        if header[0] == CONTENT_APPLICATION_DATA {
            self.plain_buf.extend_from_slice(plain);
            Ok(())
        } else {
            let alert = plain.to_vec();
            self.handle_decrypted_alert(&alert, "TLS 1.2")
        }
    }

    fn process_tls12_chacha_record(
        &mut self,
        header: [u8; 5],
        rec_start: usize,
        rec_end: usize,
        record_len: usize,
    ) -> io::Result<()> {
        if header[0] != CONTENT_APPLICATION_DATA && header[0] != CONTENT_ALERT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected TLS 1.2 post-handshake record type {}", header[0]),
            ));
        }
        if record_len < AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.2 ChaCha20 record shorter than AEAD tag",
            ));
        }
        let plain_len = record_len - AEAD_TAG_LEN;
        if plain_len > MAX_TLS_PLAINTEXT_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.2 decrypted fragment exceeds 16 KiB",
            ));
        }
        let plain_len_u16 = u16::try_from(plain_len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "TLS 1.2 plaintext length overflow")
        })?;
        let seq = self.next_seq()?;
        let mut nonce_bytes = xor_iv_seq(&self.iv, seq);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let aad = make_tls12_aad(seq, header[0], header[1], header[2], plain_len_u16);
        let cipher_slice = self.wire_buf.get_mut(rec_start..rec_end).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "TLS 1.2 ChaCha20 slice out of range")
        })?;
        let res = self.key.open_in_place(nonce, Aad::from(aad), cipher_slice);
        nonce_bytes.zeroize();
        let dec_len = res
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.2 ChaCha20 AEAD authentication failed",
                )
            })?
            .len();
        let plain = self
            .wire_buf
            .get(rec_start..rec_start + dec_len)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.2 ChaCha20 plaintext out of range",
                )
            })?;
        if header[0] == CONTENT_APPLICATION_DATA {
            self.plain_buf.extend_from_slice(plain);
            Ok(())
        } else {
            let alert = plain.to_vec();
            self.handle_decrypted_alert(&alert, "TLS 1.2")
        }
    }

    fn process_one_wire_record(&mut self) -> io::Result<bool> {
        let Some(avail_slice) = self.wire_buf.get(self.wire_pos..) else {
            return Ok(false);
        };
        let Some((&header, after_hdr)) = avail_slice.split_first_chunk::<5>() else {
            return Ok(false);
        };
        if header[1] != 0x03 || header[2] > 0x04 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid TLS record legacy version",
            ));
        }
        let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let max_record_len = match self.version {
            TlsProtoVersion::Tls13 => MAX_TLS13_CIPHERTEXT_LEN,
            TlsProtoVersion::Tls12 => MAX_TLS_PLAINTEXT_LEN + MAX_TLS_CIPHERTEXT_EXPANSION,
        };
        if record_len > max_record_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS record length exceeds protocol maximum",
            ));
        }
        if after_hdr.len() < record_len {
            return Ok(false);
        }
        let rec_start = self.wire_pos + 5;
        let rec_end = rec_start + record_len;

        match (self.version, self.aead) {
            (TlsProtoVersion::Tls13, _) => {
                self.process_tls13_record(header, rec_start, rec_end, record_len)?;
            }
            (TlsProtoVersion::Tls12, TlsAeadKind::Aes128Gcm | TlsAeadKind::Aes256Gcm) => {
                self.process_tls12_gcm_record(header, rec_start, rec_end, record_len)?;
            }
            (TlsProtoVersion::Tls12, TlsAeadKind::Chacha20Poly1305) => {
                self.process_tls12_chacha_record(header, rec_start, rec_end, record_len)?;
            }
        }

        self.wire_pos = rec_end;
        self.compact_wire_buf();
        Ok(true)
    }

    pub fn poll_read_plaintext<IO: AsyncRead + Unpin>(
        &mut self,
        io: &mut IO,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        const READ_SCRATCH_LEN: usize =
            MAX_TLS_PLAINTEXT_LEN + MAX_TLS_CIPHERTEXT_EXPANSION + 5;
        self.observed_eof_boundary = None;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.copy_plain_to(out) > 0 {
                return Poll::Ready(Ok(()));
            }
            if self.peer_close_notify {
                return Poll::Ready(Ok(()));
            }
            while self.process_one_wire_record()? {
                if self.copy_plain_to(out) > 0 {
                    return Poll::Ready(Ok(()));
                }
                if self.peer_close_notify {
                    return Poll::Ready(Ok(()));
                }
            }
            if self.read_scratch.len() < READ_SCRATCH_LEN {
                self.read_scratch.resize(READ_SCRATCH_LEN, 0);
            }
            let mut read_buf = ReadBuf::new(&mut self.read_scratch);
            match Pin::new(&mut *io).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled_len = read_buf.filled().len();
                    if filled_len == 0 {
                        if self.peer_close_notify {
                            return Poll::Ready(Ok(()));
                        }
                        let boundary = self.is_at_record_boundary();
                        // A fragmented post-handshake message is not evidence
                        // of a clean boundary even after a complete record.
                        if !boundary || self.hs_frag_buf.is_empty() {
                            self.observed_eof_boundary = Some(boundary);
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            if boundary {
                                "TLS peer closed TCP connection without close_notify"
                            } else {
                                "TLS peer closed TCP connection mid-record"
                            },
                        )));
                    }
                    if let Some(filled) = self.read_scratch.get(..filled_len) {
                        self.wire_buf.extend_from_slice(filled);
                    }
                }
                Poll::Ready(Err(err)) => {
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[cfg(test)]
mod vectored_record_tests {
    use super::*;
    use std::task::Waker;

    struct CaptureWire {
        bytes: Vec<u8>,
        max_write: usize,
        yield_after_first: bool,
        writes_completed: usize,
    }

    impl AsyncWrite for CaptureWire {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.yield_after_first && self.writes_completed == 1 {
                self.yield_after_first = false;
                return Poll::Pending;
            }
            let take = buf.len().min(self.max_write);
            if let Some(chunk) = buf.get(..take) {
                self.bytes.extend_from_slice(chunk);
            }
            self.writes_completed += 1;
            Poll::Ready(Ok(take))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn userspace_tls_writer_vectored_emits_single_record_for_header_and_payload() {
        let key_bytes = [0x11_u8; 16];
        let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes).expect("aes-128-gcm key");
        let mut writer = UserspaceTlsRecordWriter {
            version: TlsProtoVersion::Tls13,
            aead: TlsAeadKind::Aes128Gcm,
            key: LessSafeKey::new(unbound),
            iv: [0x22_u8; 12],
            seq: 0,
            pending_wire: Vec::new(),
            pending_offset: 0,
        };
        let mut wire = CaptureWire {
            bytes: Vec::new(),
            max_write: 4_096,
            yield_after_first: true,
            writes_completed: 0,
        };
        let header = [0xaa_u8; 9];
        let payload = vec![0xbb_u8; 16_375];
        let empty: [u8; 0] = [];
        let slices = [
            io::IoSlice::new(&empty),
            io::IoSlice::new(&header),
            io::IoSlice::new(&empty),
            io::IoSlice::new(&payload),
        ];
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let first = writer.poll_write_plaintext_vectored(&mut wire, &mut cx, &slices, 16_384);
        assert!(matches!(first, Poll::Ready(Ok(16_384))));
        // Partial socket writes leave encrypted bytes buffered; subsequent poll drains them.
        assert!(writer.has_pending());
        while writer.has_pending() {
            let drained = writer.flush_pending(&mut wire, &mut cx);
            assert!(matches!(drained, Poll::Ready(Ok(()))));
        }
        assert_eq!(wire.bytes.len(), 5 + 16_401);
        assert_eq!(wire.bytes[0], 0x17);
        assert_eq!(wire.bytes[1..3], [0x03, 0x03]);
        assert_eq!(u16::from_be_bytes([wire.bytes[3], wire.bytes[4]]), 16_401);
    }

    fn encrypt_raw_tls13_inner_plaintext(
        key_bytes: &[u8; 16],
        iv: [u8; 12],
        seq: u64,
        inner_plaintext: &[u8],
    ) -> Vec<u8> {
        let unbound = UnboundKey::new(&AES_128_GCM, key_bytes).expect("aes-128-gcm key");
        let key = LessSafeKey::new(unbound);
        let record_len = u16::try_from(inner_plaintext.len() + AEAD_TAG_LEN)
            .expect("record length fits u16");
        let header = [
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (record_len >> 8) as u8,
            (record_len & 0xff) as u8,
        ];
        let mut buf = inner_plaintext.to_vec();
        let nonce = Nonce::assume_unique_for_key(xor_iv_seq(&iv, seq));
        key.seal_in_place_append_tag(nonce, Aad::from(header), &mut buf)
            .expect("seal raw TLS 1.3 record");
        let mut record = Vec::with_capacity(5 + buf.len());
        record.extend_from_slice(&header);
        record.extend_from_slice(&buf);
        record
    }

    #[test]
    fn userspace_tls_writer_plain_and_vectored_enforce_reduced_max_plaintext() {
        let key_bytes = [0x33_u8; 16];
        let make_writer = || UserspaceTlsRecordWriter {
            version: TlsProtoVersion::Tls13,
            aead: TlsAeadKind::Aes128Gcm,
            key: LessSafeKey::new(
                UnboundKey::new(&AES_128_GCM, &key_bytes).expect("aes-128-gcm key"),
            ),
            iv: [0x44_u8; 12],
            seq: 0,
            pending_wire: Vec::new(),
            pending_offset: 0,
        };
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let payload = vec![0x7c_u8; 16_384];
        for limit in [4_096_usize, 16_383_usize] {
            let mut plain_writer = make_writer();
            let mut plain_wire = CaptureWire {
                bytes: Vec::new(),
                max_write: 64 * 1024,
                yield_after_first: false,
                writes_completed: 0,
            };
            let plain_written =
                plain_writer.poll_write_plaintext(&mut plain_wire, &mut cx, &payload, limit);
            assert!(
                matches!(plain_written, Poll::Ready(Ok(n)) if n == limit),
                "plain write must clamp to effective_max_plaintext={limit}"
            );
            assert_eq!(plain_wire.bytes.len(), 5 + limit + 1 + AEAD_TAG_LEN);
            assert_eq!(
                usize::from(u16::from_be_bytes([plain_wire.bytes[3], plain_wire.bytes[4]])),
                limit + 1 + AEAD_TAG_LEN
            );

            let mut vec_writer = make_writer();
            let mut vec_wire = CaptureWire {
                bytes: Vec::new(),
                max_write: 64 * 1024,
                yield_after_first: false,
                writes_completed: 0,
            };
            let slices = [
                io::IoSlice::new(&payload[..1_000]),
                io::IoSlice::new(&payload[1_000..]),
            ];
            let vec_written =
                vec_writer.poll_write_plaintext_vectored(&mut vec_wire, &mut cx, &slices, limit);
            assert!(
                matches!(vec_written, Poll::Ready(Ok(n)) if n == limit),
                "vectored write must clamp to effective_max_plaintext={limit}"
            );
            assert_eq!(vec_wire.bytes, plain_wire.bytes);
        }
    }

    #[test]
    fn userspace_tls13_reader_enforces_pre_unpadding_inner_plaintext_bound() {
        let key_bytes = [0x55_u8; 16];
        let iv = [0x66_u8; 12];
        let make_reader = || UserspaceTlsRecordReader {
            version: TlsProtoVersion::Tls13,
            aead: TlsAeadKind::Aes128Gcm,
            key: LessSafeKey::new(
                UnboundKey::new(&AES_128_GCM, &key_bytes).expect("aes-128-gcm key"),
            ),
            iv,
            seq: 0,
            wire_buf: Vec::new(),
            wire_pos: 0,
            read_scratch: Vec::new(),
            plain_buf: Vec::new(),
            plain_pos: 0,
            hs_frag_buf: Vec::new(),
            peer_close_notify: false,
            observed_eof_boundary: None,
            kernel_conn: None,
        };

        // 16,300 payload + 1 content_type + 84 zero-padding = 16,385 B (exact RFC 8446 max).
        let mut max_valid_inner = vec![0xab_u8; 16_300];
        max_valid_inner.push(CONTENT_APPLICATION_DATA);
        max_valid_inner.resize(MAX_TLS13_INNER_PLAINTEXT_LEN, 0);
        let valid_rec = encrypt_raw_tls13_inner_plaintext(&key_bytes, iv, 0, &max_valid_inner);

        let mut reader = make_reader();
        reader.wire_buf.extend_from_slice(&valid_rec);
        assert!(
            reader
                .process_one_wire_record()
                .expect("16,385-byte TLSInnerPlaintext must be accepted")
        );
        assert_eq!(reader.plain_buf.len(), 16_300);
        assert!(reader.plain_buf.iter().all(|&b| b == 0xab));

        // 16,300 payload + 1 content_type + 85 zero-padding = 16,386 B (> 16,385 B pre-unpadding).
        let mut oversized_inner = vec![0xcd_u8; 16_300];
        oversized_inner.push(CONTENT_APPLICATION_DATA);
        oversized_inner.resize(MAX_TLS13_INNER_PLAINTEXT_LEN + 1, 0);
        let invalid_rec = encrypt_raw_tls13_inner_plaintext(&key_bytes, iv, 0, &oversized_inner);

        let mut strict_reader = make_reader();
        strict_reader.wire_buf.extend_from_slice(&invalid_rec);
        let err = strict_reader
            .process_one_wire_record()
            .expect_err("16,386-byte padded TLSInnerPlaintext must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // TLS 1.3 ciphertext length above RFC 8446 16,640 B must fail immediately upon
        // reading the 5-byte record header, without waiting for the oversized body.
        let bad_len = u16::try_from(MAX_TLS13_CIPHERTEXT_LEN + 1).expect("len fits u16");
        let bad_len_bytes = bad_len.to_be_bytes();
        let mut header_only_reader = make_reader();
        header_only_reader.wire_buf.extend_from_slice(&[
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            bad_len_bytes[0],
            bad_len_bytes[1],
        ]);
        let header_err = header_only_reader
            .process_one_wire_record()
            .expect_err("TLS 1.3 header advertising > 16,640 B must fail immediately");
        assert_eq!(header_err.kind(), io::ErrorKind::InvalidData);

        // With the full oversized body also buffered, TLS 1.3 still rejects before decryption.
        let mut too_long_cipher = make_reader();
        too_long_cipher.wire_buf.extend_from_slice(&[
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            bad_len_bytes[0],
            bad_len_bytes[1],
        ]);
        too_long_cipher
            .wire_buf
            .resize(5 + usize::from(bad_len), 0);
        let cipher_err = too_long_cipher
            .process_one_wire_record()
            .expect_err("TLS 1.3 ciphertext above 16,640 B must be rejected");
        assert_eq!(cipher_err.kind(), io::ErrorKind::InvalidData);

        // TLS 1.2 keeps the RFC 5246 18,432 B header ceiling (so 16,641 B waits for body,
        // while 18,433 B fails immediately on header alone).
        let mut tls12_reader = make_reader();
        tls12_reader.version = TlsProtoVersion::Tls12;
        tls12_reader.wire_buf.extend_from_slice(&[
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            bad_len_bytes[0],
            bad_len_bytes[1],
        ]);
        assert!(
            !tls12_reader
                .process_one_wire_record()
                .expect("TLS 1.2 16,641 B header must wait for body"),
            "incomplete TLS 1.2 record within 18,432 B should return Ok(false)"
        );
        let tls12_over =
            u16::try_from(MAX_TLS_PLAINTEXT_LEN + MAX_TLS_CIPHERTEXT_EXPANSION + 1)
                .expect("tls12 over fits u16")
                .to_be_bytes();
        tls12_reader.wire_buf.clear();
        tls12_reader.wire_buf.extend_from_slice(&[
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            tls12_over[0],
            tls12_over[1],
        ]);
        let tls12_err = tls12_reader
            .process_one_wire_record()
            .expect_err("TLS 1.2 header advertising > 18,432 B must fail immediately");
        assert_eq!(tls12_err.kind(), io::ErrorKind::InvalidData);
    }
}

#[cfg(test)]
#[path = "../unit_tests/tls13_alert_error_classification_tests.rs"]
mod tls13_alert_error_classification_tests;
