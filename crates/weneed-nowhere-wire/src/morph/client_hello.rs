// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Incremental RFC 8446 / RFC 5246 initial `ClientHello` syntax inspector used
//! to gate Portal Morph TCP replay commits without emitting parser alerts.

use std::fmt;

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 22;
const TLS_HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 1;
const TLS_MAX_PLAINTEXT_RECORD_LEN: usize = 16_384;
const TLS_MAX_CLIENT_HELLO_BODY_LEN: usize = 65_535;
const TLS_MIN_CLIENT_HELLO_BODY_LEN: usize = 38; // 2 + 32 + 1 + 2 + 1
const TLS_EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const TLS_VERSION_1_3: u16 = 0x0304;

/// Validation errors encountered while inspecting initial TLS `ClientHello` records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientHelloError {
    /// Initial TLS plaintext record content type is not `Handshake` (`22`).
    InvalidContentType(u8),
    /// TLS record legacy version is not `0x03XX`.
    InvalidRecordVersion(u16),
    /// Handshake plaintext record declared zero length.
    EmptyHandshakeRecord,
    /// Handshake plaintext record exceeded 16,384 bytes (RFC 8446 section 5.1).
    RecordTooLarge(u16),
    /// Initial handshake message type is not `ClientHello` (`1`).
    UnexpectedHandshakeType(u8),
    /// `ClientHello` handshake length is outside `38..=65_535`.
    InvalidHandshakeLength(u32),
    /// `ClientHello` record contained trailing bytes after the declared message.
    TrailingHandshakeBytes,
    /// `ClientHello` internal vector lengths, version, compression, or extensions are malformed.
    MalformedClientHello,
    /// Duplicate TLS extension type inside `ClientHello` (RFC 8446 section 4.2).
    DuplicateExtension(u16),
    /// `ClientHello` did not offer TLS 1.3 (`0x0304`) in `supported_versions`.
    MissingTls13Support,
}

impl fmt::Display for ClientHelloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidContentType(ct) => {
                write!(f, "unexpected initial TLS content type 0x{ct:02x}")
            }
            Self::InvalidRecordVersion(ver) => {
                write!(f, "invalid initial TLS record version 0x{ver:04x}")
            }
            Self::EmptyHandshakeRecord => f.write_str("empty TLS Handshake record"),
            Self::RecordTooLarge(len) => write!(f, "oversized TLS plaintext record ({len} B)"),
            Self::UnexpectedHandshakeType(ty) => {
                write!(f, "unexpected initial TLS handshake type 0x{ty:02x}")
            }
            Self::InvalidHandshakeLength(len) => {
                write!(f, "invalid ClientHello handshake length {len}")
            }
            Self::TrailingHandshakeBytes => {
                f.write_str("unexpected trailing bytes after ClientHello")
            }
            Self::MalformedClientHello => f.write_str("malformed TLS ClientHello"),
            Self::DuplicateExtension(ext) => {
                write!(f, "duplicate TLS extension 0x{ext:04x} in ClientHello")
            }
            Self::MissingTls13Support => {
                f.write_str("TLS ClientHello does not offer TLS 1.3 in supported_versions")
            }
        }
    }
}

impl std::error::Error for ClientHelloError {}

/// Incremental inspection outcome after feeding recovered clear TLS bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientHelloStatus {
    /// Prefix so far is valid, but additional bytes are required to complete `ClientHello`.
    NeedMoreBytes,
    /// Complete syntactically valid `ClientHello` parsed across initial record(s).
    Valid {
        /// Whether `supported_versions` (`0x002b`) explicitly includes TLS 1.3 (`0x0304`).
        offers_tls13: bool,
        /// Total wire TLS record bytes (including 5-byte headers) consumed by the `ClientHello` flight.
        record_bytes: usize,
    },
}

/// Bounded streaming parser that validates initial recovered TLS record bytes for
/// a syntactically valid `ClientHello` before committing a Morph TCP replay counter.
#[derive(Clone, Debug, Default)]
pub struct ClientHelloInspector {
    record_header: [u8; 5],
    record_header_len: usize,
    record_body_remaining: usize,
    total_record_bytes: usize,
    handshake_buf: Vec<u8>,
    done: Option<Result<ClientHelloStatus, ClientHelloError>>,
}

impl ClientHelloInspector {
    /// Creates an empty `ClientHello` inspector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds recovered clear TLS bytes and returns whether more bytes are needed
    /// or a complete syntactically valid `ClientHello` has been verified.
    ///
    /// # Errors
    /// Returns [`ClientHelloError`] immediately on any record or `ClientHello`
    /// syntax violation without unbounded buffering.
    pub fn feed(&mut self, mut clear_bytes: &[u8]) -> Result<ClientHelloStatus, ClientHelloError> {
        if let Some(outcome) = self.done {
            return outcome;
        }
        while !clear_bytes.is_empty() {
            let result = if self.record_body_remaining == 0 {
                self.consume_record_header(&mut clear_bytes)
            } else {
                self.consume_record_body(&mut clear_bytes)
            };
            if let Err(err) = result {
                self.done = Some(Err(err));
                return Err(err);
            }
            if let Some(status) = self.try_finalize_at_record_boundary()? {
                if !clear_bytes.is_empty() {
                    let err = ClientHelloError::TrailingHandshakeBytes;
                    self.done = Some(Err(err));
                    return Err(err);
                }
                self.done = Some(Ok(status));
                return Ok(status);
            }
        }
        Ok(ClientHelloStatus::NeedMoreBytes)
    }

    /// Feeds recovered clear TLS bytes and additionally requires `ClientHello`
    /// to offer TLS 1.3 (`0x0304`) in `supported_versions`.
    ///
    /// # Errors
    /// Returns [`ClientHelloError::MissingTls13Support`] when a complete
    /// `ClientHello` lacks TLS 1.3 support, or any syntax [`ClientHelloError`].
    pub fn feed_tls13(
        &mut self,
        clear_bytes: &[u8],
    ) -> Result<ClientHelloStatus, ClientHelloError> {
        match self.feed(clear_bytes)? {
            ClientHelloStatus::NeedMoreBytes => Ok(ClientHelloStatus::NeedMoreBytes),
            status @ ClientHelloStatus::Valid {
                offers_tls13: true, ..
            } => Ok(status),
            ClientHelloStatus::Valid {
                offers_tls13: false,
                ..
            } => {
                let err = ClientHelloError::MissingTls13Support;
                self.done = Some(Err(err));
                Err(err)
            }
        }
    }

    fn consume_record_header(&mut self, input: &mut &[u8]) -> Result<(), ClientHelloError> {
        let needed = 5 - self.record_header_len;
        let take = needed.min(input.len());
        self.record_header[self.record_header_len..self.record_header_len + take]
            .copy_from_slice(&input[..take]);
        self.record_header_len += take;
        self.total_record_bytes += take;
        *input = &input[take..];

        if self.record_header_len >= 1 && self.record_header[0] != TLS_CONTENT_TYPE_HANDSHAKE {
            return Err(ClientHelloError::InvalidContentType(self.record_header[0]));
        }
        if self.record_header_len < 5 {
            return Ok(());
        }

        let content_type = self.record_header[0];
        if content_type != TLS_CONTENT_TYPE_HANDSHAKE {
            return Err(ClientHelloError::InvalidContentType(content_type));
        }
        let record_version = u16::from_be_bytes([self.record_header[1], self.record_header[2]]);
        if (record_version & 0xff00) != 0x0300 {
            return Err(ClientHelloError::InvalidRecordVersion(record_version));
        }
        let record_len = u16::from_be_bytes([self.record_header[3], self.record_header[4]]);
        if record_len == 0 {
            return Err(ClientHelloError::EmptyHandshakeRecord);
        }
        if usize::from(record_len) > TLS_MAX_PLAINTEXT_RECORD_LEN {
            return Err(ClientHelloError::RecordTooLarge(record_len));
        }

        let record_len_usize = usize::from(record_len);
        if self.handshake_buf.len() + record_len_usize > 4 + TLS_MAX_CLIENT_HELLO_BODY_LEN {
            return Err(ClientHelloError::InvalidHandshakeLength(u32::MAX));
        }
        self.record_header_len = 0;
        self.record_body_remaining = record_len_usize;
        Ok(())
    }

    fn consume_record_body(&mut self, input: &mut &[u8]) -> Result<(), ClientHelloError> {
        let take = self.record_body_remaining.min(input.len());
        self.handshake_buf.extend_from_slice(&input[..take]);
        self.record_body_remaining -= take;
        self.total_record_bytes += take;
        *input = &input[take..];

        if let Some(&msg_type) = self.handshake_buf.first()
            && msg_type != TLS_HANDSHAKE_TYPE_CLIENT_HELLO
        {
            return Err(ClientHelloError::UnexpectedHandshakeType(msg_type));
        }
        if self.handshake_buf.len() >= 4 {
            let body_len = u32::from_be_bytes([
                0,
                self.handshake_buf[1],
                self.handshake_buf[2],
                self.handshake_buf[3],
            ]);
            let body_len_usize = usize::try_from(body_len).unwrap_or(usize::MAX);
            if !(TLS_MIN_CLIENT_HELLO_BODY_LEN..=TLS_MAX_CLIENT_HELLO_BODY_LEN)
                .contains(&body_len_usize)
            {
                return Err(ClientHelloError::InvalidHandshakeLength(body_len));
            }
            if self.handshake_buf.len() + self.record_body_remaining > 4 + body_len_usize {
                return Err(ClientHelloError::TrailingHandshakeBytes);
            }
        }
        Ok(())
    }

    fn try_finalize_at_record_boundary(
        &mut self,
    ) -> Result<Option<ClientHelloStatus>, ClientHelloError> {
        if self.record_body_remaining != 0 || self.handshake_buf.len() < 4 {
            return Ok(None);
        }
        let body_len = usize::try_from(u32::from_be_bytes([
            0,
            self.handshake_buf[1],
            self.handshake_buf[2],
            self.handshake_buf[3],
        ]))
        .unwrap_or(usize::MAX);
        if self.handshake_buf.len() < 4 + body_len {
            return Ok(None);
        }
        if self.handshake_buf.len() != 4 + body_len {
            let err = ClientHelloError::TrailingHandshakeBytes;
            self.done = Some(Err(err));
            return Err(err);
        }
        match parse_client_hello_body(&self.handshake_buf[4..]) {
            Ok(offers_tls13) => Ok(Some(ClientHelloStatus::Valid {
                offers_tls13,
                record_bytes: self.total_record_bytes,
            })),
            Err(err) => {
                self.done = Some(Err(err));
                Err(err)
            }
        }
    }
}

fn parse_client_hello_body(body: &[u8]) -> Result<bool, ClientHelloError> {
    if body.len() < TLS_MIN_CLIENT_HELLO_BODY_LEN {
        return Err(ClientHelloError::MalformedClientHello);
    }
    let client_version = u16::from_be_bytes([body[0], body[1]]);
    if (client_version & 0xff00) != 0x0300 {
        return Err(ClientHelloError::MalformedClientHello);
    }
    // Skip 2B client_version + 32B random = 34 bytes.
    let mut cursor = 34;

    let sid_len = usize::from(*body.get(cursor).ok_or(ClientHelloError::MalformedClientHello)?);
    cursor += 1;
    if sid_len > 32 || body.len() < cursor + sid_len + 2 {
        return Err(ClientHelloError::MalformedClientHello);
    }
    cursor += sid_len;

    let suites_len = usize::from(u16::from_be_bytes([body[cursor], body[cursor + 1]]));
    cursor += 2;
    if suites_len < 2 || suites_len % 2 != 0 || body.len() < cursor + suites_len + 1 {
        return Err(ClientHelloError::MalformedClientHello);
    }
    cursor += suites_len;

    let comp_len = usize::from(body[cursor]);
    cursor += 1;
    if comp_len == 0 || body.len() < cursor + comp_len {
        return Err(ClientHelloError::MalformedClientHello);
    }
    let comp_methods = &body[cursor..cursor + comp_len];
    if !comp_methods.contains(&0x00) {
        return Err(ClientHelloError::MalformedClientHello);
    }
    cursor += comp_len;

    if cursor == body.len() {
        return Ok(false);
    }
    if body.len() < cursor + 2 {
        return Err(ClientHelloError::MalformedClientHello);
    }
    let ext_total_len = usize::from(u16::from_be_bytes([body[cursor], body[cursor + 1]]));
    cursor += 2;
    if cursor + ext_total_len != body.len() {
        return Err(ClientHelloError::MalformedClientHello);
    }

    parse_extensions(&body[cursor..])
}

fn parse_extensions(mut exts: &[u8]) -> Result<bool, ClientHelloError> {
    let mut seen_types: Vec<u16> = Vec::new();
    let mut offers_tls13 = false;

    while !exts.is_empty() {
        if exts.len() < 4 {
            return Err(ClientHelloError::MalformedClientHello);
        }
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let ext_len = usize::from(u16::from_be_bytes([exts[2], exts[3]]));
        exts = &exts[4..];
        if exts.len() < ext_len {
            return Err(ClientHelloError::MalformedClientHello);
        }
        if seen_types.contains(&ext_type) {
            return Err(ClientHelloError::DuplicateExtension(ext_type));
        }
        seen_types.push(ext_type);

        let ext_body = &exts[..ext_len];
        exts = &exts[ext_len..];

        if ext_type == TLS_EXT_SUPPORTED_VERSIONS {
            if ext_body.len() < 3 {
                return Err(ClientHelloError::MalformedClientHello);
            }
            let list_len = usize::from(ext_body[0]);
            if list_len < 2 || list_len % 2 != 0 || 1 + list_len != ext_body.len() {
                return Err(ClientHelloError::MalformedClientHello);
            }
            for &pair in ext_body[1..].as_chunks::<2>().0 {
                if u16::from_be_bytes(pair) == TLS_VERSION_1_3 {
                    offers_tls13 = true;
                }
            }
        }
    }
    Ok(offers_tls13)
}
