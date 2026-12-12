// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use crate::{FlightError, ServerHelloShape};

const SERVER_HELLO_HANDSHAKE_TYPE: u8 = 2;
const TLS12_LEGACY_VERSION: u16 = 0x0303;
const TLS13_VERSION: u16 = 0x0304;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

pub(crate) struct ServerHelloDeframer {
    bytes: Vec<u8>,
    expected_total: Option<usize>,
    max_body_bytes: usize,
    shape: Option<ServerHelloShape>,
}

impl ServerHelloDeframer {
    pub(crate) fn new(max_body_bytes: usize) -> Self {
        Self {
            bytes: Vec::new(),
            expected_total: None,
            max_body_bytes,
            shape: None,
        }
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.shape.is_some()
    }

    pub(crate) fn shape(&self) -> Option<&ServerHelloShape> {
        self.shape.as_ref()
    }

    pub(crate) fn push(&mut self, mut input: &[u8]) -> Result<(), FlightError> {
        while !input.is_empty() && self.shape.is_none() {
            let expected = if let Some(expected) = self.expected_total {
                expected
            } else {
                let take = (4usize.saturating_sub(self.bytes.len())).min(input.len());
                let Some((chunk, rest)) = input.split_at_checked(take) else {
                    break;
                };
                self.try_extend(chunk)?;
                input = rest;
                let Some(&[handshake_type, b1, b2, b3]) = self.bytes.first_chunk::<4>() else {
                    continue;
                };

                if handshake_type != SERVER_HELLO_HANDSHAKE_TYPE {
                    return Err(FlightError::UnexpectedHandshakeType(handshake_type));
                }
                let body_len = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
                if body_len > self.max_body_bytes {
                    return Err(FlightError::ServerHelloTooLarge {
                        length: body_len,
                        limit: self.max_body_bytes,
                    });
                }
                let total = 4 + body_len;
                self.expected_total = Some(total);
                total
            };

            let take = expected.saturating_sub(self.bytes.len()).min(input.len());
            let Some((chunk, rest)) = input.split_at_checked(take) else {
                break;
            };
            self.try_extend(chunk)?;
            input = rest;
            if self.bytes.len() == expected {
                let body = self
                    .bytes
                    .get(4..)
                    .ok_or(FlightError::TruncatedServerHello)?;
                self.shape = Some(parse_server_hello(body)?);
                self.bytes.clear();
            }
        }
        Ok(())
    }

    pub(crate) fn finish_eof(&self) -> Result<(), FlightError> {
        if self.shape.is_some() {
            Ok(())
        } else {
            Err(FlightError::TruncatedServerHello)
        }
    }

    pub(crate) fn into_shape(self) -> Result<ServerHelloShape, FlightError> {
        self.shape.ok_or(FlightError::MissingServerHello)
    }

    fn try_extend(&mut self, bytes: &[u8]) -> Result<(), FlightError> {
        self.bytes
            .try_reserve(bytes.len())
            .map_err(|_| FlightError::AllocationFailed)?;
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}

fn parse_server_hello(body: &[u8]) -> Result<ServerHelloShape, FlightError> {
    let mut cursor = 0usize;
    let legacy_version = read_u16(body, &mut cursor, "missing legacy version")?;
    if legacy_version != TLS12_LEGACY_VERSION {
        return Err(FlightError::InvalidServerHello(
            "legacy version is not TLS 1.2",
        ));
    }

    let random = take(body, &mut cursor, 32, "missing random")?;
    if random == HELLO_RETRY_REQUEST_RANDOM {
        return Err(FlightError::InvalidServerHello(
            "HelloRetryRequest is not a final ServerHello",
        ));
    }

    let session_id_len = read_u8(body, &mut cursor, "missing session ID length")?;
    if session_id_len > 32 {
        return Err(FlightError::InvalidServerHello(
            "session ID is longer than 32 bytes",
        ));
    }
    let _session_id = take(
        body,
        &mut cursor,
        usize::from(session_id_len),
        "truncated session ID",
    )?;

    let cipher_suite = read_u16(body, &mut cursor, "missing cipher suite")?;
    if !matches!(cipher_suite, 0x1301..=0x1303) {
        return Err(FlightError::InvalidServerHello(
            "cipher suite is not a TLS 1.3 suite",
        ));
    }

    let compression = read_u8(body, &mut cursor, "missing compression method")?;
    if compression != 0 {
        return Err(FlightError::InvalidServerHello(
            "legacy compression method is not zero",
        ));
    }

    let extensions_total_len =
        usize::from(read_u16(body, &mut cursor, "missing extensions length")?);
    if body.len().saturating_sub(cursor) != extensions_total_len {
        return Err(FlightError::InvalidServerHello(
            "extensions vector length does not match body",
        ));
    }
    let extensions_bytes = body.get(cursor..).ok_or(FlightError::InvalidServerHello(
        "extensions vector length does not match body",
    ))?;
    let parsed_extensions = parse_extensions(extensions_bytes)?;

    Ok(ServerHelloShape::new(
        cipher_suite,
        session_id_len,
        parsed_extensions.supported_version,
        parsed_extensions.key_share_group,
        Arc::from(parsed_extensions.types),
    ))
}

struct ParsedExtensions {
    types: Vec<u16>,
    supported_version: u16,
    key_share_group: u16,
}

fn parse_extensions(bytes: &[u8]) -> Result<ParsedExtensions, FlightError> {
    let mut cursor = 0usize;
    let mut extension_types = Vec::new();
    let mut supported_version = None;
    let mut key_share_group = None;

    while cursor < bytes.len() {
        let extension_type = read_u16(bytes, &mut cursor, "truncated extension type")?;
        let entry_len = usize::from(read_u16(bytes, &mut cursor, "truncated extension length")?);
        let extension = take(bytes, &mut cursor, entry_len, "truncated extension body")?;
        if extension_types.contains(&extension_type) {
            return Err(FlightError::InvalidServerHello("duplicate extension"));
        }
        extension_types
            .try_reserve(1)
            .map_err(|_| FlightError::AllocationFailed)?;
        extension_types.push(extension_type);

        match extension_type {
            EXT_SUPPORTED_VERSIONS => {
                let Ok(version_bytes) = <[u8; 2]>::try_from(extension) else {
                    return Err(FlightError::InvalidServerHello(
                        "supported_versions has the wrong length",
                    ));
                };
                let version = u16::from_be_bytes(version_bytes);
                if version != TLS13_VERSION {
                    return Err(FlightError::InvalidServerHello(
                        "supported_versions did not select TLS 1.3",
                    ));
                }
                supported_version = Some(version);
            }
            EXT_KEY_SHARE => {
                let Some((&[g0, g1, k0, k1], key_tail)) = extension.split_first_chunk::<4>() else {
                    return Err(FlightError::InvalidServerHello(
                        "key_share entry is too short",
                    ));
                };
                if key_tail.is_empty() {
                    return Err(FlightError::InvalidServerHello(
                        "key_share entry is too short",
                    ));
                }
                let group = u16::from_be_bytes([g0, g1]);
                let key_len = usize::from(u16::from_be_bytes([k0, k1]));
                if key_len == 0 || key_len != key_tail.len() {
                    return Err(FlightError::InvalidServerHello(
                        "key_share key length does not match extension",
                    ));
                }
                key_share_group = Some(group);
            }
            _ => {}
        }
    }

    let supported_version = supported_version.ok_or(FlightError::InvalidServerHello(
        "missing supported_versions extension",
    ))?;
    let key_share_group = key_share_group.ok_or(FlightError::InvalidServerHello(
        "missing key_share extension",
    ))?;

    Ok(ParsedExtensions {
        types: extension_types,
        supported_version,
        key_share_group,
    })
}

fn read_u8(bytes: &[u8], cursor: &mut usize, reason: &'static str) -> Result<u8, FlightError> {
    take(bytes, cursor, 1, reason)?
        .first()
        .copied()
        .ok_or(FlightError::InvalidServerHello(reason))
}

fn read_u16(bytes: &[u8], cursor: &mut usize, reason: &'static str) -> Result<u16, FlightError> {
    let value = take(bytes, cursor, 2, reason)?;
    let pair = <[u8; 2]>::try_from(value).map_err(|_| FlightError::InvalidServerHello(reason))?;
    Ok(u16::from_be_bytes(pair))
}

fn take<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    len: usize,
    reason: &'static str,
) -> Result<&'a [u8], FlightError> {
    let end = cursor
        .checked_add(len)
        .ok_or(FlightError::InvalidServerHello(reason))?;
    let value = bytes
        .get(*cursor..end)
        .ok_or(FlightError::InvalidServerHello(reason))?;
    *cursor = end;
    Ok(value)
}
