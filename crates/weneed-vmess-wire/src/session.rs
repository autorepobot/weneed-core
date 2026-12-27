// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use crate::body::{BodyDecoder, BodyDirectionKeys, BodyEncoder, BodyOptions};
use crate::crypto::{
    OPTION_CHUNK_MASKING, OPTION_CHUNK_STREAM, Security, VmessAuthLengthMode, cmd_key,
    create_auth_id, fnv1a, kdf12, kdf16, open_aes_gcm, response_material, seal_aes_gcm,
};
use crate::{Destination, VmessError};

const MAX_RESPONSE_HEADER_PLAINTEXT: usize = 4 + 255;

/// `VMess` command selected for one session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Tcp,
    Udp,
    Mux,
}

impl Command {
    const fn wire_byte(self) -> u8 {
        match self {
            Self::Tcp => 0x01,
            Self::Udp => 0x02,
            Self::Mux => 0x03,
        }
    }

    fn from_wire_byte(byte: u8) -> Result<Self, VmessError> {
        match byte {
            0x01 => Ok(Self::Tcp),
            0x02 => Ok(Self::Udp),
            0x03 => Ok(Self::Mux),
            other => Err(VmessError::InvalidCommand(other)),
        }
    }
}

/// Client session configuration independent of transport and runtime clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientSessionConfig {
    pub security: Security,
    pub command: Command,
    pub global_padding: bool,
    pub auth_len: VmessAuthLengthMode,
    pub timestamp_unix_secs: Option<i64>,
}

/// Injectable session randomness used by deterministic cross-language tests.
/// Production callers normally use [`ClientSession::new`] or [`ClientSession::new_configured`].
#[derive(Clone, Copy)]
pub struct SessionMaterial {
    pub request_key: [u8; 16],
    pub request_iv: [u8; 16],
    pub response_header: u8,
    pub timestamp: i64,
    pub auth_id_random: [u8; 4],
    pub connection_nonce: [u8; 8],
    pub instruction_padding_length: u8,
    pub instruction_padding: [u8; 15],
}

impl fmt::Debug for SessionMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionMaterial")
            .field("request_key", &"[redacted]")
            .field("request_iv", &"[redacted]")
            .field("response_header", &"[redacted]")
            .field("timestamp", &self.timestamp)
            .field("auth_id_random", &"[redacted]")
            .field("connection_nonce", &"[redacted]")
            .field(
                "instruction_padding_length",
                &self.instruction_padding_length,
            )
            .field("instruction_padding", &"[redacted]")
            .finish()
    }
}

impl SessionMaterial {
    fn random(timestamp: i64) -> Result<Self, VmessError> {
        let random = SystemRandom::new();
        let mut request_key = [0u8; 16];
        let mut request_iv = [0u8; 16];
        let mut response_header = [0u8; 1];
        let mut auth_id_random = [0u8; 4];
        let mut connection_nonce = [0u8; 8];
        let mut instruction_padding = [0u8; 15];
        let mut padding_choice = [0u8; 1];
        for output in [
            &mut request_key[..],
            &mut request_iv[..],
            &mut response_header[..],
            &mut auth_id_random[..],
            &mut connection_nonce[..],
            &mut instruction_padding[..],
            &mut padding_choice[..],
        ] {
            random.fill(output).map_err(|_| VmessError::RandomFailure)?;
        }
        Ok(Self {
            request_key,
            request_iv,
            response_header: response_header[0],
            timestamp,
            auth_id_random,
            connection_nonce,
            instruction_padding_length: padding_choice[0] % 16,
            instruction_padding,
        })
    }
}

/// Authenticated `VMess` response metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResponseHeader {
    pub option: u8,
}

fn current_unix_secs() -> Result<i64, VmessError> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| VmessError::TimeFailure)?
            .as_secs(),
    )
    .map_err(|_| VmessError::TimeFailure)
}

fn build_client_options(
    security: Security,
    command: Command,
    global_padding: bool,
    auth_len: VmessAuthLengthMode,
) -> Result<BodyOptions, VmessError> {
    match security {
        Security::Aes128Gcm | Security::ChaCha20Poly1305 => Ok(BodyOptions {
            chunk_stream: true,
            chunk_masking: true,
            global_padding,
            auth_len,
        }),
        Security::None => {
            if global_padding || auth_len != VmessAuthLengthMode::Off {
                return Err(VmessError::InvalidOptions(
                    BodyOptions {
                        chunk_stream: true,
                        chunk_masking: true,
                        global_padding,
                        auth_len,
                    }
                    .to_wire_option(),
                ));
            }
            Ok(BodyOptions {
                chunk_stream: true,
                chunk_masking: true,
                global_padding: false,
                auth_len: VmessAuthLengthMode::Off,
            })
        }
        Security::Zero => {
            if global_padding || auth_len != VmessAuthLengthMode::Off {
                return Err(VmessError::InvalidOptions(
                    BodyOptions {
                        chunk_stream: command == Command::Udp,
                        chunk_masking: false,
                        global_padding,
                        auth_len,
                    }
                    .to_wire_option(),
                ));
            }
            Ok(BodyOptions {
                chunk_stream: command == Command::Udp,
                chunk_masking: false,
                global_padding: false,
                auth_len: VmessAuthLengthMode::Off,
            })
        }
        Security::Auto => unreachable!("auto must be resolved before building options"),
    }
}

/// One fully prepared client session, independent of its byte transport.
pub struct ClientSession {
    header: Vec<u8>,
    request_body: BodyEncoder,
    response: ClientResponse,
    security: Security,
}

impl ClientSession {
    /// Creates a session using default AEAD options (`globalPadding` for AEAD, `authenticatedLength = off`).
    ///
    /// # Errors
    /// Returns an invalid destination/header error, `TimeFailure`, or `RandomFailure`.
    pub fn new(
        uuid: [u8; 16],
        security: Security,
        command: Command,
        destination: &Destination,
    ) -> Result<Self, VmessError> {
        let resolved = security.resolve();
        Self::new_configured(
            uuid,
            ClientSessionConfig {
                security: resolved,
                command,
                global_padding: resolved.is_aead(),
                auth_len: VmessAuthLengthMode::Off,
                timestamp_unix_secs: None,
            },
            Some(destination),
        )
    }

    /// Creates a configured client session (supporting all `VMess` AEAD ciphers, padding, `auth_len` modes, and NTP clock).
    ///
    /// # Errors
    /// Returns an invalid option, header, time, or randomness error.
    pub fn new_configured(
        uuid: [u8; 16],
        config: ClientSessionConfig,
        destination: Option<&Destination>,
    ) -> Result<Self, VmessError> {
        let timestamp = match config.timestamp_unix_secs {
            Some(ts) => ts,
            None => current_unix_secs()?,
        };
        Self::from_material_configured(
            uuid,
            config.security,
            config.command,
            config.global_padding,
            config.auth_len,
            destination,
            SessionMaterial::random(timestamp)?,
        )
    }

    /// Creates a session from explicit material for deterministic cross-language vectors.
    ///
    /// # Errors
    /// Returns `InvalidHeader` for invalid padding or target.
    pub fn from_material(
        uuid: [u8; 16],
        security: Security,
        command: Command,
        destination: &Destination,
        material: SessionMaterial,
    ) -> Result<Self, VmessError> {
        let resolved = security.resolve();
        Self::from_material_configured(
            uuid,
            resolved,
            command,
            resolved.is_aead(),
            VmessAuthLengthMode::Off,
            Some(destination),
            material,
        )
    }

    /// Creates a configured session from explicit deterministic material.
    ///
    /// # Errors
    /// Returns `InvalidHeader` or `InvalidOptions` if inputs violate `VMess` AEAD rules.
    pub fn from_material_configured(
        uuid: [u8; 16],
        security: Security,
        command: Command,
        global_padding: bool,
        auth_len: VmessAuthLengthMode,
        destination: Option<&Destination>,
        material: SessionMaterial,
    ) -> Result<Self, VmessError> {
        if material.instruction_padding_length > 15 {
            return Err(VmessError::InvalidHeader);
        }
        if command != Command::Mux && destination.is_none() {
            return Err(VmessError::InvalidHeader);
        }
        let security = security.resolve();
        let body_options = build_client_options(security, command, global_padding, auth_len)?;
        let response_key = response_material(&material.request_key);
        let response_iv = response_material(&material.request_iv);
        let header = seal_request_header(
            &cmd_key(&uuid),
            security,
            command,
            body_options.to_wire_option(),
            destination,
            &material,
        )?;
        let request_body = BodyEncoder::new_configured(
            security,
            body_options,
            BodyDirectionKeys {
                body_key: material.request_key,
                body_iv: material.request_iv,
                request_key: material.request_key,
                request_iv: material.request_iv,
                response_key,
                response_iv,
                is_uplink: true,
            },
        );
        Ok(Self {
            header,
            request_body,
            response: ClientResponse {
                security,
                body_options,
                request_key: material.request_key,
                request_iv: material.request_iv,
                response_key,
                response_iv,
                expected_header: material.response_header,
                header: None,
                body: None,
            },
            security,
        })
    }

    #[must_use]
    pub fn header(&self) -> &[u8] {
        &self.header
    }

    #[must_use]
    pub const fn security(&self) -> Security {
        self.security
    }

    /// Splits header, upload owner, and download owner for an async transport.
    #[must_use]
    pub fn into_parts(self) -> (Vec<u8>, BodyEncoder, ClientResponse) {
        (self.header, self.request_body, self.response)
    }
}

fn seal_request_header(
    cmd_key: &[u8; 16],
    security: Security,
    command: Command,
    wire_option: u8,
    destination: Option<&Destination>,
    material: &SessionMaterial,
) -> Result<Vec<u8>, VmessError> {
    let padding_length = usize::from(material.instruction_padding_length);
    let mut instruction = Zeroizing::new(Vec::with_capacity(96));
    instruction.push(1);
    instruction.extend_from_slice(&material.request_iv);
    instruction.extend_from_slice(&material.request_key);
    instruction.push(material.response_header);
    instruction.push(wire_option);
    instruction.push((material.instruction_padding_length << 4) | security.wire_byte()?);
    instruction.push(0);
    instruction.push(command.wire_byte());
    if command != Command::Mux {
        let dest = destination.ok_or(VmessError::InvalidHeader)?;
        dest.encode(&mut instruction)?;
    }
    let padding_slice = material
        .instruction_padding
        .get(..padding_length)
        .ok_or(VmessError::InvalidHeader)?;
    instruction.extend_from_slice(padding_slice);
    let checksum = fnv1a(&instruction);
    instruction.extend_from_slice(&checksum.to_be_bytes());

    let auth_id = create_auth_id(cmd_key, material.timestamp, material.auth_id_random);
    let length_key = kdf16(
        cmd_key,
        &[
            b"VMess Header AEAD Key_Length",
            &auth_id,
            &material.connection_nonce,
        ],
    );
    let length_nonce = kdf12(
        cmd_key,
        &[
            b"VMess Header AEAD Nonce_Length",
            &auth_id,
            &material.connection_nonce,
        ],
    );
    let instruction_length =
        u16::try_from(instruction.len()).map_err(|_| VmessError::InvalidHeader)?;
    let encrypted_length = seal_aes_gcm(
        &length_key,
        &length_nonce,
        &instruction_length.to_be_bytes(),
        &auth_id,
    )?;
    let header_key = kdf16(
        cmd_key,
        &[
            b"VMess Header AEAD Key",
            &auth_id,
            &material.connection_nonce,
        ],
    );
    let header_nonce = kdf12(
        cmd_key,
        &[
            b"VMess Header AEAD Nonce",
            &auth_id,
            &material.connection_nonce,
        ],
    );
    let encrypted_header = seal_aes_gcm(&header_key, &header_nonce, &instruction, &auth_id)?;
    let mut output = Vec::with_capacity(42 + encrypted_header.len());
    output.extend_from_slice(&auth_id);
    output.extend_from_slice(&encrypted_length);
    output.extend_from_slice(&material.connection_nonce);
    output.extend_from_slice(&encrypted_header);
    Ok(output)
}

/// Download-side response-header and body state.
pub struct ClientResponse {
    security: Security,
    body_options: BodyOptions,
    request_key: [u8; 16],
    request_iv: [u8; 16],
    response_key: [u8; 16],
    response_iv: [u8; 16],
    expected_header: u8,
    header: Option<ResponseHeader>,
    body: Option<BodyDecoder>,
}

impl ClientResponse {
    /// Attempts to decode one response header from a prefix. `Ok(None)` means
    /// more transport bytes are required. The consumed count preserves any
    /// body bytes already present in the same read.
    ///
    /// # Errors
    /// Returns an authentication, response-V, bounded-length, or unsupported
    /// response-command error. The connection must then be discarded.
    pub fn decode_header(
        &mut self,
        input: &[u8],
    ) -> Result<Option<(ResponseHeader, usize)>, VmessError> {
        if self.header.is_some() {
            return Err(VmessError::InvalidResponseHeader);
        }
        let Some((length_ciphertext, rest)) = input.split_at_checked(18) else {
            return Ok(None);
        };
        let length_key = kdf16(&self.response_key, &[b"AEAD Resp Header Len Key"]);
        let length_nonce = kdf12(&self.response_iv, &[b"AEAD Resp Header Len IV"]);
        let length_plaintext = open_aes_gcm(&length_key, &length_nonce, length_ciphertext, &[])?;
        let length_bytes: [u8; 2] = length_plaintext
            .try_into()
            .map_err(|_| VmessError::InvalidResponseHeader)?;
        let plaintext_length = usize::from(u16::from_be_bytes(length_bytes));
        if !(4..=MAX_RESPONSE_HEADER_PLAINTEXT).contains(&plaintext_length) {
            return Err(VmessError::InvalidResponseHeader);
        }
        let header_ciphertext_len = plaintext_length + 16;
        let Some(header_ciphertext) = rest.get(..header_ciphertext_len) else {
            return Ok(None);
        };
        let consumed = 18 + header_ciphertext_len;
        let header_key = kdf16(&self.response_key, &[b"AEAD Resp Header Key"]);
        let header_nonce = kdf12(&self.response_iv, &[b"AEAD Resp Header IV"]);
        let plaintext = open_aes_gcm(&header_key, &header_nonce, header_ciphertext, &[])?;
        if plaintext.len() != plaintext_length {
            return Err(VmessError::InvalidResponseHeader);
        }
        let Ok([header_v, option, cmd, cmd_len]) = <[u8; 4]>::try_from(plaintext.as_slice()) else {
            return Err(VmessError::InvalidResponseHeader);
        };
        if header_v != self.expected_header {
            return Err(VmessError::ResponseAuthenticationMismatch);
        }
        if cmd != 0 {
            return Err(VmessError::UnsupportedResponseCommand(cmd));
        }
        if cmd_len != 0 {
            return Err(VmessError::InvalidResponseHeader);
        }
        let header = ResponseHeader { option };
        self.header = Some(header);
        self.body = Some(BodyDecoder::new_configured(
            self.security,
            self.body_options,
            BodyDirectionKeys {
                body_key: self.response_key,
                body_iv: self.response_iv,
                request_key: self.request_key,
                request_iv: self.request_iv,
                response_key: self.response_key,
                response_iv: self.response_iv,
                is_uplink: false,
            },
        ));
        Ok(Some((header, consumed)))
    }

    /// Returns `true` when the active cipher/option stream is unchunked (`cipher: "zero"` on TCP/Mux).
    #[must_use]
    pub const fn is_unchunked_zero(&self) -> bool {
        !self.body_options.chunk_stream
    }

    /// Decodes newly received response-body fragments after authentication.
    ///
    /// # Errors
    /// Returns `ResponseHeaderRequired` before authentication or a terminal
    /// body authentication/format error.
    pub fn decode_body(&mut self, input: &[u8]) -> Result<Vec<Vec<u8>>, VmessError> {
        self.body
            .as_mut()
            .ok_or(VmessError::ResponseHeaderRequired)?
            .decode(input)
    }

    /// Validates transport EOF after the authenticated response header.
    ///
    /// # Errors
    /// Returns `ResponseHeaderRequired` or `TruncatedBody` for incomplete input.
    pub fn finish_body(&self) -> Result<(), VmessError> {
        self.body
            .as_ref()
            .ok_or(VmessError::ResponseHeaderRequired)?
            .finish()
    }

    #[must_use]
    pub const fn header(&self) -> Option<ResponseHeader> {
        self.header
    }

    #[must_use]
    pub fn is_terminated(&self) -> bool {
        self.body.as_ref().is_some_and(BodyDecoder::is_terminated)
    }

    /// Whether the input containing the authenticated terminal also included
    /// a suffix. Already verified frames remain available to the consumer.
    #[must_use]
    pub fn saw_trailing_bytes(&self) -> bool {
        self.body.as_ref().is_some_and(BodyDecoder::saw_trailing_bytes)
    }
}

/// Decoded inbound header length stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerHeaderLength {
    pub payload_len: u16,
}

/// Opens the 18-byte encrypted instruction-header length prefix given `(cmdKey, authID, connectionNonce)`.
///
/// # Errors
/// Returns `AuthenticationFailed` if AEAD verification fails (caller should trigger deterministic
/// drain on raw plaintext TCP), or `InvalidHeader` if length is below minimum (`42`).
pub fn open_header_length(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    connection_nonce: &[u8; 8],
    encrypted_len: &[u8; 18],
) -> Result<ServerHeaderLength, VmessError> {
    let length_key = kdf16(
        cmd_key,
        &[b"VMess Header AEAD Key_Length", auth_id, connection_nonce],
    );
    let length_nonce = kdf12(
        cmd_key,
        &[b"VMess Header AEAD Nonce_Length", auth_id, connection_nonce],
    );
    let opened = open_aes_gcm(&length_key, &length_nonce, encrypted_len, auth_id)?;
    let length_bytes: [u8; 2] = opened
        .try_into()
        .map_err(|_| VmessError::InvalidHeader)?;
    let payload_len = u16::from_be_bytes(length_bytes);
    if usize::from(payload_len) < 42 {
        return Err(VmessError::InvalidHeader);
    }
    Ok(ServerHeaderLength { payload_len })
}

/// Decoded and authenticated inbound `VMess` AEAD request header.
#[derive(Clone)]
pub struct ParsedServerRequest {
    pub request_key: [u8; 16],
    pub request_iv: [u8; 16],
    pub response_header_v: u8,
    pub wire_option: u8,
    pub security: Security,
    pub command: Command,
    pub destination: Option<Destination>,
    pub body_options: BodyOptions,
}

impl fmt::Debug for ParsedServerRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ParsedServerRequest")
            .field("security", &self.security)
            .field("command", &self.command)
            .field("wire_option", &self.wire_option)
            .field("destination", &self.destination)
            .finish_non_exhaustive()
    }
}

/// Opens and parses the AEAD encrypted `VMess` request instruction payload (`header_len + 16` bytes).
///
/// # Errors
/// Returns `AuthenticationFailed` on AEAD failure (caller should drain on raw plaintext TCP) or
/// `InvalidHeader` / `InvalidOptions` / `UnsupportedSecurity` / `InvalidCommand` after AEAD open
/// succeeds (in which case caller skips drain, matching Xray/V2Fly).
pub fn open_request_header(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    connection_nonce: &[u8; 8],
    encrypted_payload: &[u8],
) -> Result<ParsedServerRequest, VmessError> {
    let header_key = kdf16(
        cmd_key,
        &[b"VMess Header AEAD Key", auth_id, connection_nonce],
    );
    let header_nonce = kdf12(
        cmd_key,
        &[b"VMess Header AEAD Nonce", auth_id, connection_nonce],
    );
    let plaintext = Zeroizing::new(open_aes_gcm(
        &header_key,
        &header_nonce,
        encrypted_payload,
        auth_id,
    )?);
    if plaintext.len() < 42 {
        return Err(VmessError::InvalidHeader);
    }
    let Some((body, &checksum_bytes)) = plaintext.split_last_chunk::<4>() else {
        return Err(VmessError::InvalidHeader);
    };
    let expected_fnv = u32::from_be_bytes(checksum_bytes);
    if fnv1a(body) != expected_fnv {
        return Err(VmessError::InvalidHeader);
    }
    let Some((fixed_prefix, dest_and_padding)) = body.split_first_chunk::<38>() else {
        return Err(VmessError::InvalidHeader);
    };
    if fixed_prefix[0] != 1 {
        return Err(VmessError::InvalidHeader);
    }

    let mut request_iv = [0u8; 16];
    request_iv.copy_from_slice(&fixed_prefix[1..17]);
    let mut request_key = [0u8; 16];
    request_key.copy_from_slice(&fixed_prefix[17..33]);
    let response_header_v = fixed_prefix[33];
    let wire_option = fixed_prefix[34];
    let padding_len = usize::from(fixed_prefix[35] >> 4);
    let security_byte = fixed_prefix[35] & 0x0F;
    let command = Command::from_wire_byte(fixed_prefix[37])?;

    let security = match security_byte {
        0x03 => Security::Aes128Gcm,
        0x04 => Security::ChaCha20Poly1305,
        0x05 | 0x06 => {
            if (wire_option & OPTION_CHUNK_STREAM) == 0 {
                Security::Zero
            } else if (wire_option & OPTION_CHUNK_MASKING) != 0 {
                Security::None
            } else {
                // `sing-vmess` sends security=0x05 + option=0x01 for UDP in "none"/"zero" mode.
                Security::Zero
            }
        }
        other => return Err(VmessError::UnsupportedSecurity(other)),
    };
    let body_options = BodyOptions::from_wire_option(
        wire_option,
        security,
        command == Command::Udp,
    )?;

    let (destination, consumed_dest) = if command == Command::Mux {
        (None, 0)
    } else {
        let (dest, len) = Destination::decode(dest_and_padding)?;
        (Some(dest), len)
    };
    if consumed_dest + padding_len != dest_and_padding.len() {
        return Err(VmessError::InvalidHeader);
    }
    Ok(ParsedServerRequest {
        request_key,
        request_iv,
        response_header_v,
        wire_option,
        security,
        command,
        destination,
        body_options,
    })
}

/// Server-side session helpers after authentication and `SessionHistory` acceptance.
pub struct ServerSession;

impl ServerSession {
    /// Seals the 38-byte AEAD response header and constructs server `(BodyDecoder, BodyEncoder)`
    /// matching `parsed`.
    ///
    /// # Errors
    /// Returns an AEAD sealing failure (only if crypto primitive errors).
    pub fn into_parts(
        parsed: &ParsedServerRequest,
    ) -> Result<(Vec<u8>, BodyDecoder, BodyEncoder), VmessError> {
        let response_key = response_material(&parsed.request_key);
        let response_iv = response_material(&parsed.request_iv);

        let plaintext = [parsed.response_header_v, 0x00, 0x00, 0x00];
        let length_key = kdf16(&response_key, &[b"AEAD Resp Header Len Key"]);
        let length_nonce = kdf12(&response_iv, &[b"AEAD Resp Header Len IV"]);
        let mut response_header =
            seal_aes_gcm(&length_key, &length_nonce, &4u16.to_be_bytes(), &[])?;
        let header_key = kdf16(&response_key, &[b"AEAD Resp Header Key"]);
        let header_nonce = kdf12(&response_iv, &[b"AEAD Resp Header IV"]);
        response_header.extend_from_slice(&seal_aes_gcm(
            &header_key,
            &header_nonce,
            &plaintext,
            &[],
        )?);

        let decoder = BodyDecoder::new_configured(
            parsed.security,
            parsed.body_options,
            BodyDirectionKeys {
                body_key: parsed.request_key,
                body_iv: parsed.request_iv,
                request_key: parsed.request_key,
                request_iv: parsed.request_iv,
                response_key,
                response_iv,
                is_uplink: true,
            },
        );
        let encoder = BodyEncoder::new_configured(
            parsed.security,
            parsed.body_options,
            BodyDirectionKeys {
                body_key: response_key,
                body_iv: response_iv,
                request_key: parsed.request_key,
                request_iv: parsed.request_iv,
                response_key,
                response_iv,
                is_uplink: false,
            },
        );
        Ok((response_header, decoder, encoder))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Address;
    use crate::crypto::{AuthIdDecipher, AuthIdDecodeOutcome};

    fn material() -> SessionMaterial {
        SessionMaterial {
            request_key: [0x11; 16],
            request_iv: [0x22; 16],
            response_header: 0x33,
            timestamp: 1_700_000_000,
            auth_id_random: [0x44; 4],
            connection_nonce: [0x55; 8],
            instruction_padding_length: 5,
            instruction_padding: [0x66; 15],
        }
    }

    fn session(security: Security) -> ClientSession {
        ClientSession::from_material(
            [0x77; 16],
            security,
            Command::Tcp,
            &Destination::new(Address::Domain("example.com".to_owned()), 443),
            material(),
        )
        .unwrap()
    }

    #[test]
    fn request_header_authenticates_length_and_instruction() {
        let session = session(Security::Aes128Gcm);
        let bytes = session.header();
        assert!(bytes.len() > 42 + 16);
        let auth_id: [u8; 16] = bytes[..16].try_into().unwrap();
        let enc_len: [u8; 18] = bytes[16..34].try_into().unwrap();
        let nonce: [u8; 8] = bytes[34..42].try_into().unwrap();
        let key = cmd_key(&[0x77; 16]);
        let decipher = AuthIdDecipher::from_cmd_key(&key);
        assert!(matches!(
            decipher.decode(&auth_id, 1_700_000_000, 120),
            AuthIdDecodeOutcome::Matched { .. }
        ));
        let hdr_len = open_header_length(&key, &auth_id, &nonce, &enc_len).unwrap();
        assert_eq!(42 + usize::from(hdr_len.payload_len) + 16, bytes.len());
        let parsed = open_request_header(&key, &auth_id, &nonce, &bytes[42..]).unwrap();
        assert_eq!(parsed.security, Security::Aes128Gcm);
        assert_eq!(parsed.command, Command::Tcp);
        assert_eq!(
            parsed.destination,
            Some(Destination::new(Address::Domain("example.com".to_owned()), 443))
        );
    }

    #[test]
    fn client_and_server_round_trip_all_modes_and_mux() {
        let uuid = [0x99; 16];
        let ck = cmd_key(&uuid);
        let decipher = AuthIdDecipher::from_cmd_key(&ck);
        let ts = 1_700_000_500;

        for (security, cmd, global_padding, auth_len) in [
            (Security::Aes128Gcm, Command::Tcp, true, VmessAuthLengthMode::Off),
            (Security::ChaCha20Poly1305, Command::Tcp, true, VmessAuthLengthMode::Legacy),
            (Security::Aes128Gcm, Command::Tcp, false, VmessAuthLengthMode::Strict),
            (Security::ChaCha20Poly1305, Command::Udp, true, VmessAuthLengthMode::Strict),
            (Security::Aes128Gcm, Command::Mux, true, VmessAuthLengthMode::Strict),
            (Security::None, Command::Tcp, false, VmessAuthLengthMode::Off),
            (Security::Zero, Command::Tcp, false, VmessAuthLengthMode::Off),
            (Security::Zero, Command::Udp, false, VmessAuthLengthMode::Off),
        ] {
            let dest = if cmd == Command::Mux {
                None
            } else {
                Some(Destination::new(Address::Domain("peer.example".to_owned()), 8443))
            };
            let client = ClientSession::new_configured(
                uuid,
                ClientSessionConfig {
                    security,
                    command: cmd,
                    global_padding,
                    auth_len,
                    timestamp_unix_secs: Some(ts),
                },
                dest.as_ref(),
            )
            .unwrap();
            let (req_hdr, mut c_enc, mut c_resp) = client.into_parts();
            let auth_id: [u8; 16] = req_hdr[..16].try_into().unwrap();
            let enc_len: [u8; 18] = req_hdr[16..34].try_into().unwrap();
            let nonce: [u8; 8] = req_hdr[34..42].try_into().unwrap();
            assert!(matches!(
                decipher.decode(&auth_id, ts, 120),
                AuthIdDecodeOutcome::Matched { .. }
            ));
            let hdr_len = open_header_length(&ck, &auth_id, &nonce, &enc_len).unwrap();
            assert_eq!(42 + usize::from(hdr_len.payload_len) + 16, req_hdr.len());
            let parsed = open_request_header(&ck, &auth_id, &nonce, &req_hdr[42..]).unwrap();
            assert_eq!(parsed.command, cmd);
            assert_eq!(parsed.destination, dest);
            let (resp_hdr, mut s_dec, mut s_enc) = ServerSession::into_parts(&parsed).unwrap();

            // Client -> Server
            let mut c2s = if cmd == Command::Udp {
                c_enc.encode_packet(b"ping-from-client").unwrap()
            } else {
                c_enc.encode_stream(b"ping-from-client").unwrap()
            };
            if cmd != Command::Udp {
                c2s.extend_from_slice(&c_enc.finish().unwrap());
            }
            let got_req = s_dec.decode(&c2s).unwrap();
            assert_eq!(got_req, vec![b"ping-from-client".to_vec()]);
            if cmd != Command::Udp && security != Security::Zero {
                assert!(s_dec.is_terminated());
            }

            // Server -> Client
            let (meta, consumed) = c_resp.decode_header(&resp_hdr).unwrap().unwrap();
            assert_eq!(consumed, 38);
            assert_eq!(meta.option, 0);
            let mut s2c = if cmd == Command::Udp {
                s_enc.encode_packet(b"pong-from-server").unwrap()
            } else {
                s_enc.encode_stream(b"pong-from-server").unwrap()
            };
            if cmd != Command::Udp {
                s2c.extend_from_slice(&s_enc.finish().unwrap());
            }
            let got_resp = c_resp.decode_body(&s2c).unwrap();
            assert_eq!(got_resp, vec![b"pong-from-server".to_vec()]);
        }
    }

    fn sealed_response(response_header: u8) -> Vec<u8> {
        let response_key = response_material(&material().request_key);
        let response_iv = response_material(&material().request_iv);
        let plaintext = [response_header, 0, 0, 0];
        let length_key = kdf16(&response_key, &[b"AEAD Resp Header Len Key"]);
        let length_nonce = kdf12(&response_iv, &[b"AEAD Resp Header Len IV"]);
        let mut output =
            seal_aes_gcm(&length_key, &length_nonce, &4u16.to_be_bytes(), &[]).unwrap();
        let header_key = kdf16(&response_key, &[b"AEAD Resp Header Key"]);
        let header_nonce = kdf12(&response_iv, &[b"AEAD Resp Header IV"]);
        output
            .extend_from_slice(&seal_aes_gcm(&header_key, &header_nonce, &plaintext, &[]).unwrap());
        output
    }

    #[test]
    fn response_header_is_incremental_and_validates_v() {
        for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
            let client = session(security);
            let (_header, _upload, mut response) = client.into_parts();
            let wire = sealed_response(0x33);
            assert!(response.decode_header(&wire[..7]).unwrap().is_none());
            let (metadata, consumed) = response.decode_header(&wire).unwrap().unwrap();
            assert_eq!(metadata, ResponseHeader { option: 0 });
            assert_eq!(consumed, wire.len());
        }

        let (_header, _upload, mut response) = session(Security::Aes128Gcm).into_parts();
        let wire = sealed_response(0x34);
        assert_eq!(
            response.decode_header(&wire),
            Err(VmessError::ResponseAuthenticationMismatch)
        );
    }

    #[test]
    fn response_body_requires_authenticated_header() {
        let (_header, _upload, mut response) = session(Security::Aes128Gcm).into_parts();
        assert_eq!(
            response.decode_body(&[]),
            Err(VmessError::ResponseHeaderRequired)
        );
    }

    #[test]
    fn auto_is_resolved_before_header_encoding() {
        let client = session(Security::Auto);
        assert_ne!(client.security(), Security::Auto);
        assert!(matches!(
            client.security(),
            Security::Aes128Gcm | Security::ChaCha20Poly1305
        ));
    }
}
