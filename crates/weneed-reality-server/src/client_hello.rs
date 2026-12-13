// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_HANDSHAKE_CONTENT_TYPE: u8 = 22;
const CLIENT_HELLO_HANDSHAKE_TYPE: u8 = 1;
const MAX_PLAINTEXT_RECORD_LEN: usize = 1 << 14;
const SESSION_ID_LEN: usize = 32;
const X25519_GROUP: u16 = 29;
const X25519_MLKEM768_GROUP: u16 = 4588;
const X25519_MLKEM768_CLIENT_SHARE_LEN: usize = 1184 + 32;
const EXT_SERVER_NAME: u16 = 0;
const EXT_KEY_SHARE: u16 = 51;

/// Incremental first-ClientHello parsing failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientHelloError {
    LimitExceeded { limit: usize },
    InvalidRecord(&'static str),
    InvalidClientHello(&'static str),
    MissingServerName,
    MissingX25519Share,
    AlreadyComplete,
}

impl fmt::Display for ClientHelloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LimitExceeded { limit } => {
                write!(f, "ClientHello observation exceeded {limit} bytes")
            }
            Self::InvalidRecord(reason) => write!(f, "invalid ClientHello TLS record: {reason}"),
            Self::InvalidClientHello(reason) => write!(f, "invalid ClientHello: {reason}"),
            Self::MissingServerName => f.write_str("ClientHello has no DNS server name"),
            Self::MissingX25519Share => {
                f.write_str("ClientHello has no usable X25519 key-share component")
            }
            Self::AlreadyComplete => f.write_str("ClientHello accumulator is already complete"),
        }
    }
}

impl std::error::Error for ClientHelloError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientHelloProgress {
    NeedMore,
    Complete,
}

/// Parsed authentication inputs from the exact first `ClientHello`.
#[derive(Clone)]
pub struct ParsedClientHello {
    encoded: Vec<u8>,
    canonical_aad: Vec<u8>,
    random: [u8; 32],
    encrypted_session_id: [u8; SESSION_ID_LEN],
    x25519_public_key: [u8; 32],
    has_x25519_mlkem768_share: bool,
    server_name: String,
}

impl fmt::Debug for ParsedClientHello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedClientHello")
            .field("encoded_len", &self.encoded.len())
            .field("server_name", &self.server_name)
            .field("has_x25519_mlkem768_share", &self.has_x25519_mlkem768_share)
            .field("authentication_material", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl ParsedClientHello {
    #[must_use]
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    #[must_use]
    pub fn canonical_aad(&self) -> &[u8] {
        &self.canonical_aad
    }

    #[must_use]
    pub fn random(&self) -> &[u8; 32] {
        &self.random
    }

    #[must_use]
    pub fn encrypted_session_id(&self) -> &[u8; SESSION_ID_LEN] {
        &self.encrypted_session_id
    }

    #[must_use]
    pub fn x25519_public_key(&self) -> &[u8; 32] {
        &self.x25519_public_key
    }

    /// Returns whether the first `ClientHello` offered an `X25519MLKEM768`
    /// (`0x11ec`) `key_share` entry.
    #[must_use]
    pub const fn has_x25519_mlkem768_share(&self) -> bool {
        self.has_x25519_mlkem768_share
    }

    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }
}

/// Bounded exact-wire accumulator for the first TLS `ClientHello`.
pub struct ClientHelloAccumulator {
    wire: Vec<u8>,
    max_wire_bytes: usize,
    max_client_hello_bytes: usize,
    complete: bool,
}

impl ClientHelloAccumulator {
    /// Creates explicit per-connection limits.
    ///
    /// # Errors
    ///
    /// Returns an error when either limit is zero or the `ClientHello` limit is
    /// larger than the exact-wire budget.
    pub fn new(
        max_wire_bytes: usize,
        max_client_hello_bytes: usize,
    ) -> Result<Self, ClientHelloError> {
        if max_wire_bytes == 0
            || max_client_hello_bytes == 0
            || max_client_hello_bytes > max_wire_bytes
        {
            return Err(ClientHelloError::InvalidClientHello(
                "invalid ClientHello accumulator limits",
            ));
        }
        Ok(Self {
            wire: Vec::new(),
            max_wire_bytes,
            max_client_hello_bytes,
            complete: false,
        })
    }

    /// Adds exact client wire bytes and reports whether the first `ClientHello`
    /// is complete. Input after completion is rejected rather than silently
    /// changing the authenticated AAD.
    ///
    /// # Errors
    ///
    /// Returns a limit, TLS framing, or `ClientHello` validation error.
    pub fn push(&mut self, bytes: &[u8]) -> Result<ClientHelloProgress, ClientHelloError> {
        if self.complete {
            return Err(ClientHelloError::AlreadyComplete);
        }
        let new_len =
            self.wire
                .len()
                .checked_add(bytes.len())
                .ok_or(ClientHelloError::LimitExceeded {
                    limit: self.max_wire_bytes,
                })?;
        if new_len > self.max_wire_bytes {
            return Err(ClientHelloError::LimitExceeded {
                limit: self.max_wire_bytes,
            });
        }
        self.wire
            .try_reserve(bytes.len())
            .map_err(|_| ClientHelloError::LimitExceeded {
                limit: self.max_wire_bytes,
            })?;
        self.wire.extend_from_slice(bytes);

        match deframe_client_hello(&self.wire, self.max_client_hello_bytes)? {
            Some(_) => {
                self.complete = true;
                Ok(ClientHelloProgress::Complete)
            }
            None => Ok(ClientHelloProgress::NeedMore),
        }
    }

    /// Consumes a complete accumulator into parsed authentication inputs and
    /// the exact TLS bytes that must be replayed to Rustls or the target.
    ///
    /// # Errors
    ///
    /// Returns an error if the first `ClientHello` is incomplete or invalid.
    pub fn into_parts(self) -> Result<(ParsedClientHello, Vec<u8>), ClientHelloError> {
        let encoded = deframe_client_hello(&self.wire, self.max_client_hello_bytes)?.ok_or(
            ClientHelloError::InvalidClientHello("ClientHello is incomplete"),
        )?;
        let parsed = parse_client_hello(encoded)?;
        Ok((parsed, self.wire))
    }

    #[must_use]
    pub fn retained_wire_bytes(&self) -> usize {
        self.wire.len()
    }
}

fn deframe_client_hello(
    wire: &[u8],
    max_client_hello_bytes: usize,
) -> Result<Option<Vec<u8>>, ClientHelloError> {
    let mut offset = 0usize;
    let mut handshake = Vec::new();
    let mut expected = None;

    loop {
        let Some(remaining) = wire.get(offset..) else {
            return Ok(None);
        };
        let Some(&[content_type, ver_hi, ver_lo, len_hi, len_lo]) =
            remaining.first_chunk::<TLS_RECORD_HEADER_LEN>()
        else {
            return Ok(None);
        };
        if content_type != TLS_HANDSHAKE_CONTENT_TYPE {
            return Err(ClientHelloError::InvalidRecord(
                "non-handshake record before ClientHello completion",
            ));
        }
        let legacy_version = u16::from_be_bytes([ver_hi, ver_lo]);
        if !(0x0301..=0x0303).contains(&legacy_version) {
            return Err(ClientHelloError::InvalidRecord(
                "legacy record version is outside TLS 1.0 through TLS 1.2",
            ));
        }
        let payload_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if payload_len == 0 || payload_len > MAX_PLAINTEXT_RECORD_LEN {
            return Err(ClientHelloError::InvalidRecord(
                "record payload length is outside plaintext TLS bounds",
            ));
        }
        let record_end = offset
            .checked_add(TLS_RECORD_HEADER_LEN + payload_len)
            .ok_or(ClientHelloError::InvalidRecord("record length overflow"))?;
        let Some(payload) = wire.get(offset + TLS_RECORD_HEADER_LEN..record_end) else {
            return Ok(None);
        };

        if handshake.len() < expected.unwrap_or(usize::MAX) {
            let needed =
                expected.map_or(payload.len(), |total| total.saturating_sub(handshake.len()));
            let take = needed.min(payload.len());
            handshake
                .try_reserve(take)
                .map_err(|_| ClientHelloError::LimitExceeded {
                    limit: max_client_hello_bytes,
                })?;
            if let Some(chunk) = payload.get(..take) {
                handshake.extend_from_slice(chunk);
            }
        }

        if expected.is_none()
            && let Some(&[hs_type, b1, b2, b3]) = handshake.first_chunk::<4>()
        {
            if hs_type != CLIENT_HELLO_HANDSHAKE_TYPE {
                return Err(ClientHelloError::InvalidClientHello(
                    "first handshake message is not ClientHello",
                ));
            }
            let body_len = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
            let total =
                4usize
                    .checked_add(body_len)
                    .ok_or(ClientHelloError::InvalidClientHello(
                        "handshake length overflow",
                    ))?;
            if total > max_client_hello_bytes {
                return Err(ClientHelloError::LimitExceeded {
                    limit: max_client_hello_bytes,
                });
            }
            expected = Some(total);
            if handshake.len() > total {
                handshake.truncate(total);
            }
        }

        if let Some(total) = expected {
            if handshake.len() == total {
                return Ok(Some(handshake));
            }
        } else if handshake.len() > max_client_hello_bytes {
            return Err(ClientHelloError::LimitExceeded {
                limit: max_client_hello_bytes,
            });
        }

        offset = record_end;
    }
}

fn validate_client_hello_header(encoded: &[u8]) -> Result<(), ClientHelloError> {
    let Some(&[hs_type, b1, b2, b3]) = encoded.first_chunk::<4>() else {
        return Err(ClientHelloError::InvalidClientHello(
            "message is too short or has the wrong type",
        ));
    };
    if encoded.len() < 71 || hs_type != CLIENT_HELLO_HANDSHAKE_TYPE {
        return Err(ClientHelloError::InvalidClientHello(
            "message is too short or has the wrong type",
        ));
    }
    let declared = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
    if declared + 4 != encoded.len() {
        return Err(ClientHelloError::InvalidClientHello(
            "handshake length does not match message",
        ));
    }
    Ok(())
}

fn build_canonical_aad(encoded: &[u8], session_offset: usize) -> Result<Vec<u8>, ClientHelloError> {
    let mut canonical_aad = encoded.to_vec();
    let session_slot = canonical_aad
        .get_mut(session_offset..session_offset + SESSION_ID_LEN)
        .ok_or(ClientHelloError::InvalidClientHello(
            "invalid session ID offset",
        ))?;
    session_slot.fill(0);
    Ok(canonical_aad)
}

fn parse_client_hello(encoded: Vec<u8>) -> Result<ParsedClientHello, ClientHelloError> {
    validate_client_hello_header(&encoded)?;

    let mut cursor = 4usize;
    let _legacy_version = read_u16(&encoded, &mut cursor, "missing legacy version")?;
    let random: [u8; 32] = take(&encoded, &mut cursor, 32, "missing random")?
        .try_into()
        .map_err(|_| ClientHelloError::InvalidClientHello("invalid random length"))?;
    let session_id_len = usize::from(read_u8(&encoded, &mut cursor, "missing session ID length")?);
    if session_id_len != SESSION_ID_LEN {
        return Err(ClientHelloError::InvalidClientHello(
            "legacy session ID is not 32 bytes",
        ));
    }
    let session_offset = cursor;
    let encrypted_session_id: [u8; SESSION_ID_LEN] = take(
        &encoded,
        &mut cursor,
        SESSION_ID_LEN,
        "truncated session ID",
    )?
    .try_into()
    .map_err(|_| ClientHelloError::InvalidClientHello("invalid session ID length"))?;

    let cipher_suites_len = usize::from(read_u16(
        &encoded,
        &mut cursor,
        "missing cipher suites length",
    )?);
    if cipher_suites_len == 0 || cipher_suites_len % 2 != 0 {
        return Err(ClientHelloError::InvalidClientHello(
            "cipher suites vector has invalid length",
        ));
    }
    let _cipher_suites = take(
        &encoded,
        &mut cursor,
        cipher_suites_len,
        "truncated cipher suites",
    )?;
    let compression_len = usize::from(read_u8(
        &encoded,
        &mut cursor,
        "missing compression methods length",
    )?);
    if compression_len == 0 {
        return Err(ClientHelloError::InvalidClientHello(
            "compression methods vector is empty",
        ));
    }
    let _compression = take(
        &encoded,
        &mut cursor,
        compression_len,
        "truncated compression methods",
    )?;
    let extensions_len = usize::from(read_u16(
        &encoded,
        &mut cursor,
        "missing extensions length",
    )?);
    let extensions = take(
        &encoded,
        &mut cursor,
        extensions_len,
        "truncated extensions",
    )?;
    if cursor != encoded.len() {
        return Err(ClientHelloError::InvalidClientHello(
            "bytes remain after extensions",
        ));
    }

    let (server_name, x25519_public_key, has_x25519_mlkem768_share) =
        parse_extensions(extensions)?;
    let canonical_aad = build_canonical_aad(&encoded, session_offset)?;

    Ok(ParsedClientHello {
        encoded,
        canonical_aad,
        random,
        encrypted_session_id,
        x25519_public_key,
        has_x25519_mlkem768_share,
        server_name,
    })
}

fn parse_extensions(extensions: &[u8]) -> Result<(String, [u8; 32], bool), ClientHelloError> {
    let mut cursor = 0usize;
    let mut server_name = None;
    let mut ordinary_x25519 = None;
    let mut hybrid_x25519 = None;
    let mut saw_server_name = false;
    let mut saw_key_share = false;

    while cursor < extensions.len() {
        let extension_type = read_u16(extensions, &mut cursor, "truncated extension type")?;
        let payload_len = usize::from(read_u16(
            extensions,
            &mut cursor,
            "truncated extension length",
        )?);
        let payload = take(
            extensions,
            &mut cursor,
            payload_len,
            "truncated extension body",
        )?;
        match extension_type {
            EXT_SERVER_NAME => {
                if saw_server_name {
                    return Err(ClientHelloError::InvalidClientHello(
                        "duplicate server_name extension",
                    ));
                }
                saw_server_name = true;
                server_name = Some(parse_server_name(payload)?);
            }
            EXT_KEY_SHARE => {
                if saw_key_share {
                    return Err(ClientHelloError::InvalidClientHello(
                        "duplicate key_share extension",
                    ));
                }
                saw_key_share = true;
                let (ordinary, hybrid) = parse_key_shares(payload)?;
                ordinary_x25519 = ordinary;
                hybrid_x25519 = hybrid;
            }
            _ => {}
        }
    }

    let server_name = server_name.ok_or(ClientHelloError::MissingServerName)?;
    let has_x25519_mlkem768_share = hybrid_x25519.is_some();
    let x25519_public_key = ordinary_x25519
        .or(hybrid_x25519)
        .ok_or(ClientHelloError::MissingX25519Share)?;
    Ok((server_name, x25519_public_key, has_x25519_mlkem768_share))
}

fn parse_server_name(payload: &[u8]) -> Result<String, ClientHelloError> {
    let mut cursor = 0usize;
    let list_len = usize::from(read_u16(
        payload,
        &mut cursor,
        "missing server name list length",
    )?);
    if list_len != payload.len().saturating_sub(cursor) {
        return Err(ClientHelloError::InvalidClientHello(
            "server name list length mismatch",
        ));
    }
    while cursor < payload.len() {
        let name_type = read_u8(payload, &mut cursor, "missing server name type")?;
        let name_len = usize::from(read_u16(
            payload,
            &mut cursor,
            "missing server name length",
        )?);
        let name = take(payload, &mut cursor, name_len, "truncated server name")?;
        if name_type == 0 {
            if name.is_empty() || !name.is_ascii() {
                return Err(ClientHelloError::InvalidClientHello(
                    "DNS server name is empty or non-ASCII",
                ));
            }
            let name = std::str::from_utf8(name)
                .map_err(|_| ClientHelloError::InvalidClientHello("server name is not UTF-8"))?;
            return Ok(name.to_ascii_lowercase());
        }
    }
    Err(ClientHelloError::MissingServerName)
}

type KeySharePair = (Option<[u8; 32]>, Option<[u8; 32]>);

fn parse_key_shares(payload: &[u8]) -> Result<KeySharePair, ClientHelloError> {
    let mut cursor = 0usize;
    let list_len = usize::from(read_u16(
        payload,
        &mut cursor,
        "missing key-share list length",
    )?);
    if list_len != payload.len().saturating_sub(cursor) {
        return Err(ClientHelloError::InvalidClientHello(
            "key-share list length mismatch",
        ));
    }
    let mut ordinary = None;
    let mut hybrid = None;
    while cursor < payload.len() {
        let group = read_u16(payload, &mut cursor, "missing key-share group")?;
        let key_len = usize::from(read_u16(payload, &mut cursor, "missing key-share length")?);
        let key = take(payload, &mut cursor, key_len, "truncated key share")?;
        match (group, key.len()) {
            (X25519_GROUP, 32) if ordinary.is_none() => {
                ordinary = Some(key.try_into().map_err(|_| {
                    ClientHelloError::InvalidClientHello("invalid X25519 key-share length")
                })?);
            }
            (X25519_MLKEM768_GROUP, X25519_MLKEM768_CLIENT_SHARE_LEN) if hybrid.is_none() => {
                let x25519 = key.get(key.len().saturating_sub(32)..).ok_or(
                    ClientHelloError::InvalidClientHello("invalid X25519MLKEM768 key-share length"),
                )?;
                hybrid = Some(x25519.try_into().map_err(|_| {
                    ClientHelloError::InvalidClientHello(
                        "invalid X25519MLKEM768 X25519 share length",
                    )
                })?);
            }
            _ => {}
        }
    }
    Ok((ordinary, hybrid))
}

fn read_u8(bytes: &[u8], cursor: &mut usize, reason: &'static str) -> Result<u8, ClientHelloError> {
    take(bytes, cursor, 1, reason)?
        .first()
        .copied()
        .ok_or(ClientHelloError::InvalidClientHello(reason))
}

fn read_u16(
    bytes: &[u8],
    cursor: &mut usize,
    reason: &'static str,
) -> Result<u16, ClientHelloError> {
    let value = take(bytes, cursor, 2, reason)?;
    let pair =
        <[u8; 2]>::try_from(value).map_err(|_| ClientHelloError::InvalidClientHello(reason))?;
    Ok(u16::from_be_bytes(pair))
}

fn take<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    len: usize,
    reason: &'static str,
) -> Result<&'a [u8], ClientHelloError> {
    let end = cursor
        .checked_add(len)
        .ok_or(ClientHelloError::InvalidClientHello(reason))?;
    let value = bytes
        .get(*cursor..end)
        .ok_or(ClientHelloError::InvalidClientHello(reason))?;
    *cursor = end;
    Ok(value)
}
