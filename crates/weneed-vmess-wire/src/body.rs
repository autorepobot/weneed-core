// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::BytesMut;

use crate::VmessError;
use crate::crypto::{
    OPTION_AUTHENTICATED_LENGTH_LEGACY, OPTION_AUTHENTICATED_LENGTH_STRICT, OPTION_CHUNK_MASKING,
    OPTION_CHUNK_STREAM, OPTION_CONNECTION_REUSE, OPTION_GLOBAL_PADDING, Security, ShakeMask,
    VmessAuthLengthMode, kdf16, open_body, open_length_aead, seal_body, seal_length_aead,
};

const BUFFER_SIZE: usize = 8192;
const AEAD_OVERHEAD: usize = 16;
const MAX_PADDING: usize = 63;
const MAX_DECODER_FRAME_SIZE: usize = (u16::MAX as usize) + AEAD_OVERHEAD;

/// Standard `VMess` AEAD stream payload capacity after length, tag, and maximum padding.
pub const MAX_STREAM_PLAINTEXT: usize = BUFFER_SIZE - 2 - AEAD_OVERHEAD - MAX_PADDING;
/// Largest AEAD datagram with an ordinary two-byte length and no padding.
/// The length field does not include itself. Authenticated lengths also
/// exclude the payload tag. The stream batching limit is independent.
pub const MAX_PACKET_PLAINTEXT: usize = (u16::MAX as usize) - AEAD_OVERHEAD;

/// Per-connection framing options governing chunk sizes, SHAKE masking, random padding,
/// and authenticated length headers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BodyOptions {
    pub chunk_stream: bool,
    pub chunk_masking: bool,
    pub global_padding: bool,
    pub auth_len: VmessAuthLengthMode,
}

impl Default for BodyOptions {
    fn default() -> Self {
        Self {
            chunk_stream: true,
            chunk_masking: true,
            global_padding: true,
            auth_len: VmessAuthLengthMode::Off,
        }
    }
}

impl BodyOptions {
    #[must_use]
    pub const fn to_wire_option(self) -> u8 {
        let mut opt = 0u8;
        if self.chunk_stream {
            opt |= OPTION_CHUNK_STREAM;
        }
        if self.chunk_masking {
            opt |= OPTION_CHUNK_MASKING;
        }
        if self.global_padding {
            opt |= OPTION_GLOBAL_PADDING;
        }
        match self.auth_len {
            VmessAuthLengthMode::Off => {}
            VmessAuthLengthMode::Legacy => opt |= OPTION_AUTHENTICATED_LENGTH_LEGACY,
            VmessAuthLengthMode::Strict => opt |= OPTION_AUTHENTICATED_LENGTH_STRICT,
        }
        opt
    }

    /// Parses and validates inbound request `Option` bits against negotiated cipher and command.
    ///
    /// # Errors
    /// Returns `InvalidOptions` if mutually exclusive (`0x10 | 0x20`), invalid padding-without-mask,
    /// non-AEAD authenticated-length, or unchunked UDP options are presented.
    pub fn from_wire_option(
        option: u8,
        security: Security,
        command_is_udp: bool,
    ) -> Result<Self, VmessError> {
        let allowed_mask = OPTION_CHUNK_STREAM
            | OPTION_CONNECTION_REUSE
            | OPTION_CHUNK_MASKING
            | OPTION_GLOBAL_PADDING
            | OPTION_AUTHENTICATED_LENGTH_LEGACY
            | OPTION_AUTHENTICATED_LENGTH_STRICT;
        if (option & !allowed_mask) != 0 {
            return Err(VmessError::InvalidOptions(option));
        }
        let has_legacy = (option & OPTION_AUTHENTICATED_LENGTH_LEGACY) != 0;
        let has_strict = (option & OPTION_AUTHENTICATED_LENGTH_STRICT) != 0;
        if has_legacy && has_strict {
            return Err(VmessError::InvalidOptions(option));
        }
        let auth_len = if has_strict {
            VmessAuthLengthMode::Strict
        } else if has_legacy {
            VmessAuthLengthMode::Legacy
        } else {
            VmessAuthLengthMode::Off
        };
        if auth_len != VmessAuthLengthMode::Off && !security.is_aead() {
            return Err(VmessError::InvalidOptions(option));
        }
        let chunk_stream = (option & OPTION_CHUNK_STREAM) != 0;
        let chunk_masking = (option & OPTION_CHUNK_MASKING) != 0;
        let global_padding = (option & OPTION_GLOBAL_PADDING) != 0;

        if global_padding && !chunk_masking {
            return Err(VmessError::InvalidOptions(option));
        }
        if command_is_udp && !chunk_stream {
            return Err(VmessError::InvalidOptions(option));
        }
        if security.is_aead() && !chunk_stream {
            return Err(VmessError::InvalidOptions(option));
        }
        if matches!(security, Security::Zero | Security::None)
            && !chunk_stream
            && (chunk_masking || global_padding || auth_len != VmessAuthLengthMode::Off)
        {
            return Err(VmessError::InvalidOptions(option));
        }
        Ok(Self {
            chunk_stream,
            chunk_masking,
            global_padding,
            auth_len,
        })
    }
}

#[derive(Clone, Copy)]
struct AuthLengthConfig {
    len_key16: [u8; 16],
    len_iv: [u8; 16],
}

impl AuthLengthConfig {
    fn derive(
        mode: VmessAuthLengthMode,
        request_key: &[u8; 16],
        request_iv: &[u8; 16],
        response_key: &[u8; 16],
        response_iv: &[u8; 16],
        is_uplink: bool,
    ) -> Self {
        match mode {
            VmessAuthLengthMode::Off => Self {
                len_key16: [0u8; 16],
                len_iv: [0u8; 16],
            },
            VmessAuthLengthMode::Legacy => Self {
                // Upstream V2Fly/Xray/sing-box 0x10 reuses requestBodyKey + "auth_len" and requestBodyIV bidirectionally.
                len_key16: kdf16(request_key, &[b"auth_len"]),
                len_iv: *request_iv,
            },
            VmessAuthLengthMode::Strict if is_uplink => Self {
                len_key16: kdf16(request_key, &[b"auth_len_req"]),
                len_iv: *request_iv,
            },
            VmessAuthLengthMode::Strict => Self {
                len_key16: kdf16(response_key, &[b"auth_len_resp"]),
                len_iv: *response_iv,
            },
        }
    }
}

fn chunk_nonce(iv: &[u8; 16], counter: u64, strict_64bit: bool) -> Result<[u8; 12], VmessError> {
    let mut nonce = [0u8; 12];
    if strict_64bit {
        if counter == u64::MAX {
            return Err(VmessError::NonceExhausted);
        }
        nonce.copy_from_slice(&iv[..12]);
        let cnt = counter.to_be_bytes();
        for (dst, src) in nonce[4..12].iter_mut().zip(cnt) {
            *dst ^= src;
        }
    } else {
        let count16 = u16::try_from(counter).map_err(|_| VmessError::NonceExhausted)?;
        nonce[..2].copy_from_slice(&count16.to_be_bytes());
        nonce[2..].copy_from_slice(&iv[2..12]);
    }
    Ok(nonce)
}

#[derive(Clone, Copy)]
pub(crate) struct BodyDirectionKeys {
    pub(crate) body_key: [u8; 16],
    pub(crate) body_iv: [u8; 16],
    pub(crate) request_key: [u8; 16],
    pub(crate) request_iv: [u8; 16],
    pub(crate) response_key: [u8; 16],
    pub(crate) response_iv: [u8; 16],
    pub(crate) is_uplink: bool,
}

/// Stateful body encoder. Each direction owns an independent counter and SHAKE stream,
/// so upload and download owners can be split safely.
pub struct BodyEncoder {
    security: Security,
    options: BodyOptions,
    key: [u8; 16],
    iv: [u8; 16],
    auth_len_cfg: AuthLengthConfig,
    mask: ShakeMask,
    counter: u64,
    terminated: bool,
    random: SystemRandom,
}

impl BodyEncoder {
    /// Whether finishing the upload emits a distinct terminal frame.
    /// Unchunked streams still rely on the underlying transport for EOF.
    #[must_use]
    pub const fn has_terminal_frame(&self) -> bool {
        self.options.chunk_stream
    }

    #[cfg(test)]
    pub(crate) fn new(security: Security, key: [u8; 16], iv: [u8; 16]) -> Self {
        Self::new_configured(
            security,
            BodyOptions::default(),
            BodyDirectionKeys {
                body_key: key,
                body_iv: iv,
                request_key: key,
                request_iv: iv,
                response_key: key,
                response_iv: iv,
                is_uplink: true,
            },
        )
    }

    pub(crate) fn new_configured(
        security: Security,
        options: BodyOptions,
        keys: BodyDirectionKeys,
    ) -> Self {
        let auth_len_cfg = AuthLengthConfig::derive(
            options.auth_len,
            &keys.request_key,
            &keys.request_iv,
            &keys.response_key,
            &keys.response_iv,
            keys.is_uplink,
        );
        Self {
            security,
            options,
            key: keys.body_key,
            iv: keys.body_iv,
            auth_len_cfg,
            mask: ShakeMask::new(&keys.body_iv),
            counter: 0,
            terminated: false,
            random: SystemRandom::new(),
        }
    }

    const fn length_bytes(&self) -> usize {
        match self.options.auth_len {
            VmessAuthLengthMode::Off => 2,
            VmessAuthLengthMode::Legacy | VmessAuthLengthMode::Strict => 2 + AEAD_OVERHEAD,
        }
    }

    const fn max_stream_plaintext(&self) -> usize {
        let pad_budget = if self.options.global_padding {
            MAX_PADDING
        } else {
            0
        };
        BUFFER_SIZE - self.length_bytes() - self.security.aead_overhead() - pad_budget
    }

    /// Maximum stream plaintext for one carrier write, including up to two
    /// `VMess` frames. The carrier hint is optional. Count a first response
    /// header only while it shares this write. Sizing must not consume the
    /// mask, random padding or frame counter.
    ///
    /// A hint too small for even one byte with worst-case overhead cannot
    /// be satisfied. Fall back to one native frame and let the carrier split
    /// it, rather than stalling the writer or changing the framing options.
    #[must_use]
    pub fn stream_batch_limit(&self, carrier: Option<usize>, prefix: usize) -> usize {
        let wire = carrier
            .unwrap_or(2 * BUFFER_SIZE)
            .min(2 * BUFFER_SIZE)
            .saturating_sub(prefix);
        if !self.options.chunk_stream {
            return wire.max(1);
        }
        let payload = self.max_stream_plaintext();
        let overhead = BUFFER_SIZE - payload;
        let first = wire.min(BUFFER_SIZE).saturating_sub(overhead);
        let second = wire.saturating_sub(BUFFER_SIZE + overhead);
        if first == 0 { payload } else { first + second }
    }

    const fn max_packet_plaintext(&self) -> usize {
        match self.options.auth_len {
            VmessAuthLengthMode::Off => (u16::MAX as usize) - self.security.aead_overhead(),
            VmessAuthLengthMode::Legacy | VmessAuthLengthMode::Strict => u16::MAX as usize,
        }
    }

    fn seal_frame(&mut self, plaintext: &[u8], wire_limit: usize) -> Result<Vec<u8>, VmessError> {
        let padding_length = if self.options.global_padding {
            // Single SHAKE128 read per chunk for padding; when auth_len is Off and
            // chunk_masking is true, encode_size reads the second SHAKE128 u16.
            usize::from(self.mask.next_padding())
        } else {
            0
        };
        self.seal_frame_with_padding(plaintext, padding_length, wire_limit)
    }

    fn seal_frame_with_padding(
        &mut self,
        plaintext: &[u8],
        padding_length: usize,
        wire_limit: usize,
    ) -> Result<Vec<u8>, VmessError> {
        let len_field_bytes = self.length_bytes();
        let unpadded_limit = wire_limit - len_field_bytes - self.security.aead_overhead();
        if plaintext.len() > unpadded_limit.saturating_sub(padding_length) {
            return Err(VmessError::PacketTooLarge {
                actual: plaintext.len(),
                maximum: unpadded_limit,
            });
        }
        let strict_nonce = self.options.auth_len == VmessAuthLengthMode::Strict;
        let current_counter = self.counter;
        let encrypted = if self.security.is_aead() {
            let nonce = chunk_nonce(&self.iv, current_counter, strict_nonce)?;
            seal_body(self.security, &self.key, &nonce, plaintext)?
        } else {
            plaintext.to_vec()
        };
        let frame_size = encrypted.len() + padding_length;
        let total_size = len_field_bytes + frame_size;
        let mut output = Vec::with_capacity(total_size);
        match self.options.auth_len {
            VmessAuthLengthMode::Off => {
                let raw_size = u16::try_from(frame_size).map_err(|_| VmessError::InvalidHeader)?;
                let encoded_size = if self.options.chunk_masking {
                    self.mask.encode_size(raw_size)
                } else {
                    raw_size.to_be_bytes()
                };
                output.extend_from_slice(&encoded_size);
            }
            VmessAuthLengthMode::Legacy | VmessAuthLengthMode::Strict => {
                // Xray/sing-vmess encode `frame_size - AEAD_OVERHEAD` (`plaintext + padding`).
                let encoded_val = u16::try_from(
                    frame_size
                        .checked_sub(AEAD_OVERHEAD)
                        .ok_or(VmessError::InvalidHeader)?,
                )
                .map_err(|_| VmessError::InvalidHeader)?;
                let len_nonce = chunk_nonce(
                    &self.auth_len_cfg.len_iv,
                    current_counter,
                    strict_nonce,
                )?;
                let token = seal_length_aead(
                    self.security,
                    &self.auth_len_cfg.len_key16,
                    &len_nonce,
                    encoded_val,
                )?;
                output.extend_from_slice(&token);
            }
        }
        self.counter = current_counter.saturating_add(1);
        output.extend_from_slice(&encrypted);
        let padding_start = output.len();
        output.resize(output.len() + padding_length, 0);
        if padding_length > 0 {
            let padding_slice = output
                .get_mut(padding_start..)
                .ok_or(VmessError::RandomFailure)?;
            self.random
                .fill(padding_slice)
                .map_err(|_| VmessError::RandomFailure)?;
        }
        Ok(output)
    }

    /// Encodes TCP/Mux bytes, either as raw unchunked pass-through (`Zero`, `Option = 0x00`)
    /// or bounded frames.
    ///
    /// # Errors
    /// Returns an error after termination, on nonce exhaustion, or if secure
    /// randomness or AEAD sealing fails.
    pub fn encode_stream(&mut self, mut plaintext: &[u8]) -> Result<Vec<u8>, VmessError> {
        if self.terminated {
            return Err(VmessError::AlreadyTerminated);
        }
        if !self.options.chunk_stream {
            return Ok(plaintext.to_vec());
        }
        let max_chunk = self.max_stream_plaintext();
        let mut output = Vec::new();
        while !plaintext.is_empty() {
            let length = plaintext.len().min(max_chunk);
            let Some((chunk, rest)) = plaintext.split_at_checked(length) else {
                return Err(VmessError::InvalidHeader);
            };
            output.extend_from_slice(&self.seal_frame(chunk, BUFFER_SIZE)?);
            plaintext = rest;
        }
        Ok(output)
    }

    /// Encodes exactly one nonempty UDP datagram as one `VMess` frame.
    ///
    /// # Errors
    /// Returns an error after termination, on unchunked mode, when oversized,
    /// or if randomness/AEAD sealing fails.
    pub fn encode_packet(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, VmessError> {
        if self.terminated {
            return Err(VmessError::AlreadyTerminated);
        }
        if !self.options.chunk_stream {
            return Err(VmessError::InvalidOptions(self.options.to_wire_option()));
        }
        let max_packet = self.max_packet_plaintext();
        if plaintext.len() > max_packet {
            return Err(VmessError::PacketTooLarge {
                actual: plaintext.len(),
                maximum: max_packet,
            });
        }
        if plaintext.is_empty() {
            return Ok(Vec::new());
        }
        // A rejected UDP datagram can be followed by another on this stream.
        // Only inspect a copy of the mask in the last 63 bytes of the budget.
        if self.options.global_padding && max_packet - plaintext.len() < MAX_PADDING {
            let available = max_packet - usize::from(self.mask.peek_padding());
            if plaintext.len() > available {
                return Err(VmessError::PacketTooLarge {
                    actual: plaintext.len(),
                    maximum: available,
                });
            }
        }
        let wire_limit = max_packet + self.length_bytes() + self.security.aead_overhead();
        self.seal_frame(plaintext, wire_limit)
    }

    /// Emits the authenticated empty termination frame (or marks unchunked `Zero` finished).
    ///
    /// # Errors
    /// Returns `AlreadyTerminated` on a repeated call, or an entropy/AEAD error.
    pub fn finish(&mut self) -> Result<Vec<u8>, VmessError> {
        if self.terminated {
            return Err(VmessError::AlreadyTerminated);
        }
        if !self.options.chunk_stream {
            self.terminated = true;
            return Ok(Vec::new());
        }
        let frame = self.seal_frame(&[], BUFFER_SIZE)?;
        self.terminated = true;
        Ok(frame)
    }

    #[must_use]
    pub const fn is_terminated(&self) -> bool {
        self.terminated
    }
}

/// Incremental response/request-body decoder used by transport-neutral tests
/// and by async network owners. Returned vectors retain frame boundaries.
pub struct BodyDecoder {
    security: Security,
    options: BodyOptions,
    key: [u8; 16],
    iv: [u8; 16],
    auth_len_cfg: AuthLengthConfig,
    mask: ShakeMask,
    counter: u64,
    buffer: BytesMut,
    pending: Option<(usize, usize)>,
    terminated: bool,
    trailing_bytes: bool,
}

impl BodyDecoder {
    #[cfg(test)]
    pub(crate) fn new(security: Security, key: [u8; 16], iv: [u8; 16]) -> Self {
        Self::new_configured(
            security,
            BodyOptions::default(),
            BodyDirectionKeys {
                body_key: key,
                body_iv: iv,
                request_key: key,
                request_iv: iv,
                response_key: key,
                response_iv: iv,
                is_uplink: true,
            },
        )
    }

    pub(crate) fn new_configured(
        security: Security,
        options: BodyOptions,
        keys: BodyDirectionKeys,
    ) -> Self {
        let auth_len_cfg = AuthLengthConfig::derive(
            options.auth_len,
            &keys.request_key,
            &keys.request_iv,
            &keys.response_key,
            &keys.response_iv,
            keys.is_uplink,
        );
        Self {
            security,
            options,
            key: keys.body_key,
            iv: keys.body_iv,
            auth_len_cfg,
            mask: ShakeMask::new(&keys.body_iv),
            counter: 0,
            buffer: BytesMut::new(),
            pending: None,
            terminated: false,
            trailing_bytes: false,
        }
    }

    const fn length_bytes(&self) -> usize {
        match self.options.auth_len {
            VmessAuthLengthMode::Off => 2,
            VmessAuthLengthMode::Legacy | VmessAuthLengthMode::Strict => 2 + AEAD_OVERHEAD,
        }
    }

    fn read_frame_length(
        &mut self,
        strict_nonce: bool,
    ) -> Result<Option<usize>, VmessError> {
        match self.options.auth_len {
            VmessAuthLengthMode::Off => {
                let Some(&encoded) = self.buffer.first_chunk::<2>() else {
                    return Ok(None);
                };
                let _ = self.buffer.split_to(2);
                let decoded = if self.options.chunk_masking {
                    self.mask.decode_size(encoded)
                } else {
                    u16::from_be_bytes(encoded)
                };
                Ok(Some(usize::from(decoded)))
            }
            VmessAuthLengthMode::Legacy | VmessAuthLengthMode::Strict => {
                let Some(token) = self.buffer.get(..18) else {
                    return Ok(None);
                };
                let len_nonce =
                    chunk_nonce(&self.auth_len_cfg.len_iv, self.counter, strict_nonce)?;
                let opened_len = open_length_aead(
                    self.security,
                    &self.auth_len_cfg.len_key16,
                    &len_nonce,
                    token,
                )?;
                let _ = self.buffer.split_to(18);
                Ok(Some(usize::from(opened_len) + AEAD_OVERHEAD))
            }
        }
    }

    /// Whether a completed terminal and trailing data shared a decoder input.
    /// Stream owners decide whether their transport permits any such suffix.
    #[must_use]
    pub const fn saw_trailing_bytes(&self) -> bool {
        self.trailing_bytes
    }

    fn observe_terminal(&mut self) {
        self.terminated = true;
        self.trailing_bytes = !self.buffer.is_empty();
        self.buffer.clear();
    }

    /// Consumes arbitrary transport fragments and returns all newly authenticated frames.
    ///
    /// # Errors
    /// Returns an authentication/format error or `NonceExhausted`.
    pub fn decode(&mut self, input: &[u8]) -> Result<Vec<Vec<u8>>, VmessError> {
        if self.terminated {
            return Ok(Vec::new());
        }
        if !self.options.chunk_stream {
            return if input.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![input.to_vec()])
            };
        }
        self.buffer.extend_from_slice(input);
        let mut frames = Vec::new();
        let len_bytes = self.length_bytes();
        let overhead = self.security.aead_overhead();
        let strict_nonce = self.options.auth_len == VmessAuthLengthMode::Strict;
        loop {
            let (size, padding) = if let Some(pending) = self.pending {
                pending
            } else {
                if self.buffer.len() < len_bytes {
                    break;
                }
                let padding = if self.options.global_padding {
                    usize::from(self.mask.next_padding())
                } else {
                    0
                };
                let Some(size) = self.read_frame_length(strict_nonce)? else {
                    break;
                };
                if size < overhead + padding || size > MAX_DECODER_FRAME_SIZE {
                    return Err(VmessError::AuthenticationFailed);
                }
                if overhead == 0 && size == 0 {
                    self.observe_terminal();
                    break;
                }
                self.pending = Some((size, padding));
                (size, padding)
            };
            if self.buffer.len() < size {
                break;
            }
            self.pending = None;
            let frame = self.buffer.split_to(size);
            let payload_len = size - padding;
            let payload = frame
                .get(..payload_len)
                .ok_or(VmessError::AuthenticationFailed)?;
            if overhead == 0 {
                if payload.is_empty() {
                    self.observe_terminal();
                    break;
                }
                frames.push(payload.to_vec());
            } else {
                let nonce = chunk_nonce(&self.iv, self.counter, strict_nonce)?;
                self.counter = self.counter.saturating_add(1);
                let plaintext = open_body(
                    self.security,
                    &self.key,
                    &nonce,
                    payload,
                )?;
                if plaintext.is_empty() {
                    self.observe_terminal();
                    break;
                }
                frames.push(plaintext);
            }
        }
        Ok(frames)
    }

    /// Checks transport EOF without accepting a partial length, ciphertext,
    /// authentication tag, or padding as a complete frame.
    ///
    /// # Errors
    /// Returns `TruncatedBody` when a nonterminal frame remains incomplete.
    pub fn finish(&self) -> Result<(), VmessError> {
        if !self.options.chunk_stream
            || self.terminated
            || (self.pending.is_none() && self.buffer.is_empty())
        {
            Ok(())
        } else {
            Err(VmessError::TruncatedBody)
        }
    }

    #[must_use]
    pub const fn is_terminated(&self) -> bool {
        self.terminated
    }
}

#[cfg(test)]
mod datagrams;

#[cfg(test)]
mod tests {
    #![allow(
        clippy::similar_names,
        clippy::cast_possible_truncation,
        reason = "deterministic test names and byte-pattern truncation are intentional"
    )]

    use super::*;
    use crate::crypto::response_material;

    fn patterned(length: usize) -> Vec<u8> {
        (0..length)
            .map(|index| (index.wrapping_mul(197).wrapping_add(41) & 0xff) as u8)
            .collect()
    }

    #[test]
    fn terminal_reports_a_coalesced_suffix_without_releasing_it_as_payload() {
        for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305, Security::None] {
            for suffix in [b"".as_slice(), b"unclaimed"] {
                let mut sender = BodyEncoder::new(security, [7; 16], [9; 16]);
                let mut receiver = BodyDecoder::new(security, [7; 16], [9; 16]);
                let mut bytes = sender.encode_stream(b"one").expect("encode payload");
                bytes.extend(sender.finish().expect("terminal"));
                bytes.extend_from_slice(suffix);
                assert_eq!(receiver.decode(&bytes).expect("decode"), [b"one"]);
                assert!(receiver.is_terminated());
                assert_eq!(receiver.saw_trailing_bytes(), !suffix.is_empty());
            }
        }
    }

    #[test]
    fn stream_batches_budget_the_header_and_each_frame_without_advancing_state() {
        let keys = BodyDirectionKeys {
            body_key: [0x31; 16],
            body_iv: [0x62; 16],
            request_key: [0x31; 16],
            request_iv: [0x62; 16],
            response_key: [0x45; 16],
            response_iv: [0x76; 16],
            is_uplink: true,
        };
        for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305, Security::None] {
            for auth_len in [
                VmessAuthLengthMode::Off,
                VmessAuthLengthMode::Legacy,
                VmessAuthLengthMode::Strict,
            ] {
                if !security.is_aead() && auth_len != VmessAuthLengthMode::Off {
                    continue;
                }
                for global_padding in [true, false] {
                    let options = BodyOptions {
                        global_padding,
                        auth_len,
                        ..BodyOptions::default()
                    };
                    let mut encoder = BodyEncoder::new_configured(security, options, keys);
                    let mut decoder = BodyDecoder::new_configured(security, options, keys);
                    let per_frame = encoder.max_stream_plaintext();
                    let cost = BUFFER_SIZE - per_frame;
                    for limit in [256, 4096, 8192, 8192 + cost, 8193 + cost, 16_375, 16_384, usize::MAX] {
                        for prefix in [0, 38] {
                            let before = encoder.counter;
                            let count = encoder.stream_batch_limit(Some(limit), prefix);
                            assert_eq!(count, encoder.stream_batch_limit(Some(limit), prefix));
                            assert_eq!(encoder.counter, before);
                            assert!((1..=2 * per_frame).contains(&count));
                            let frames = count.div_ceil(per_frame);
                            let ceiling = limit.min(2 * BUFFER_SIZE);
                            assert!(prefix + count + cost * frames <= ceiling);
                            assert!(count == 2 * per_frame
                                || prefix + count + 1 + cost * (count + 1).div_ceil(per_frame) > ceiling);
                            let plain = patterned(count);
                            let wire = encoder.encode_stream(&plain).expect("stream batch");
                            assert!(wire.len() + prefix <= ceiling);
                            let decoded = decoder.decode(&wire).expect("matching frame state");
                            assert_eq!(decoded.len(), frames);
                            assert_eq!(decoded.concat(), plain);
                        }
                    }
                    assert_eq!(encoder.stream_batch_limit(None, 0), 2 * per_frame);
                    assert_eq!(encoder.stream_batch_limit(Some(cost), 0), per_frame);
                    assert_eq!(encoder.stream_batch_limit(Some(64), usize::MAX), per_frame);
                }
            }
        }
    }

    #[test]
    fn unframed_stream_batches_preserve_the_carrier_limit() {
        let mut encoder = BodyEncoder::new(Security::Zero, [7; 16], [9; 16]);
        encoder.options = BodyOptions::from_wire_option(0, Security::Zero, false)
            .expect("unchunked stream");
        assert_eq!(encoder.stream_batch_limit(Some(1200), 38), 1162);
        let payload = patterned(1162);
        assert_eq!(encoder.encode_stream(&payload).expect("passthrough"), payload);
    }

    #[test]
    fn stream_round_trip_survives_fragmentation_for_all_ciphers_and_auth_len_modes() {
        let req_key = [0x31; 16];
        let req_iv = [0x72; 16];
        let resp_key = response_material(&req_key);
        let resp_iv = response_material(&req_iv);

        for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
            for auth_len in [
                VmessAuthLengthMode::Off,
                VmessAuthLengthMode::Legacy,
                VmessAuthLengthMode::Strict,
            ] {
                for global_padding in [false, true] {
                    for is_uplink in [true, false] {
                        let (body_key, body_iv) = if is_uplink {
                            (req_key, req_iv)
                        } else {
                            (resp_key, resp_iv)
                        };
                        let opts = BodyOptions {
                            chunk_stream: true,
                            chunk_masking: true,
                            global_padding,
                            auth_len,
                        };
                        let keys = BodyDirectionKeys {
                            body_key,
                            body_iv,
                            request_key: req_key,
                            request_iv: req_iv,
                            response_key: resp_key,
                            response_iv: resp_iv,
                            is_uplink,
                        };
                        let mut encoder = BodyEncoder::new_configured(security, opts, keys);
                        let plaintext = patterned(MAX_STREAM_PLAINTEXT * 2 + 117);
                        let encoded = encoder.encode_stream(&plaintext).unwrap();
                        let terminal = encoder.finish().unwrap();
                        let mut decoder = BodyDecoder::new_configured(security, opts, keys);
                        let mut decoded = Vec::new();
                        for fragment in encoded.chunks(37) {
                            decoded.extend(decoder.decode(fragment).unwrap().into_iter().flatten());
                        }
                        assert_eq!(decoder.decode(&terminal).unwrap(), Vec::<Vec<u8>>::new());
                        assert!(decoder.is_terminated());
                        assert_eq!(decoded, plaintext);
                    }
                }
            }
        }
    }

    #[test]
    fn strict_64bit_xor_nonce_crosses_u16_max_without_wraparound() {
        let req_key = [0x42; 16];
        let req_iv = [0x99; 16];
        let resp_key = response_material(&req_key);
        let resp_iv = response_material(&req_iv);
        let opts = BodyOptions {
            chunk_stream: true,
            chunk_masking: true,
            global_padding: true,
            auth_len: VmessAuthLengthMode::Strict,
        };
        let keys = BodyDirectionKeys {
            body_key: req_key,
            body_iv: req_iv,
            request_key: req_key,
            request_iv: req_iv,
            response_key: resp_key,
            response_iv: resp_iv,
            is_uplink: true,
        };
        let mut encoder = BodyEncoder::new_configured(Security::Aes128Gcm, opts, keys);
        let mut decoder = BodyDecoder::new_configured(Security::Aes128Gcm, opts, keys);
        encoder.counter = 65_534;
        decoder.counter = 65_534;
        for step in 0..8_u32 {
            let msg = format!("strict-chunk-cross-boundary-{step}");
            let wire = encoder.encode_stream(msg.as_bytes()).unwrap();
            let frames = decoder.decode(&wire).unwrap();
            assert_eq!(frames, vec![msg.into_bytes()]);
        }
        assert_eq!(encoder.counter, 65_542);
        let term = encoder.finish().unwrap();
        assert_eq!(decoder.decode(&term).unwrap(), Vec::<Vec<u8>>::new());
        assert!(decoder.is_terminated());

        // Legacy 0x10 still fails closed after 65535 chunks.
        let mut legacy_enc = BodyEncoder::new_configured(
            Security::Aes128Gcm,
            BodyOptions {
                auth_len: VmessAuthLengthMode::Legacy,
                ..BodyOptions::default()
            },
            keys,
        );
        legacy_enc.counter = u64::from(u16::MAX) + 1;
        assert_eq!(legacy_enc.encode_packet(b"x"), Err(VmessError::NonceExhausted));
    }

    #[test]
    fn none_and_zero_modes_round_trip() {
        let key = [0x12; 16];
        let iv = [0x34; 16];
        // "none" -> chunk_stream + chunk_masking, no AEAD overhead
        let none_opts = BodyOptions {
            chunk_stream: true,
            chunk_masking: true,
            global_padding: false,
            auth_len: VmessAuthLengthMode::Off,
        };
        let keys = BodyDirectionKeys {
            body_key: key,
            body_iv: iv,
            request_key: key,
            request_iv: iv,
            response_key: key,
            response_iv: iv,
            is_uplink: true,
        };
        let mut enc = BodyEncoder::new_configured(Security::None, none_opts, keys);
        let wire = enc.encode_stream(b"plaintext-chunked").unwrap();
        let term = enc.finish().unwrap();
        assert_eq!(term.len(), 2);
        let mut dec = BodyDecoder::new_configured(Security::None, none_opts, keys);
        let out = dec.decode(&wire).unwrap();
        assert_eq!(out, vec![b"plaintext-chunked".to_vec()]);
        assert_eq!(dec.decode(&term).unwrap(), Vec::<Vec<u8>>::new());
        assert!(dec.is_terminated());

        // "zero" TCP -> unchunked raw stream
        let zero_opts = BodyOptions {
            chunk_stream: false,
            chunk_masking: false,
            global_padding: false,
            auth_len: VmessAuthLengthMode::Off,
        };
        let mut z_enc = BodyEncoder::new_configured(Security::Zero, zero_opts, keys);
        let z_wire = z_enc.encode_stream(b"raw-zero-bytes").unwrap();
        assert_eq!(z_wire, b"raw-zero-bytes");
        assert_eq!(z_enc.finish().unwrap(), Vec::<u8>::new());
        let mut z_dec = BodyDecoder::new_configured(Security::Zero, zero_opts, keys);
        assert_eq!(z_dec.decode(&z_wire).unwrap(), vec![b"raw-zero-bytes".to_vec()]);
        assert_eq!(z_dec.finish(), Ok(()));
    }

    #[test]
    fn option_combinations_enforce_strict_invariants() {
        assert!(BodyOptions::from_wire_option(0x35, Security::Aes128Gcm, false).is_err());
        assert!(BodyOptions::from_wire_option(0x09, Security::Aes128Gcm, false).is_err());
        assert!(BodyOptions::from_wire_option(0x15, Security::None, false).is_err());
        assert!(BodyOptions::from_wire_option(0x25, Security::Zero, false).is_err());
        assert!(BodyOptions::from_wire_option(0x00, Security::Zero, true).is_err());
        assert!(BodyOptions::from_wire_option(0x01, Security::Zero, true).is_ok());
        assert!(BodyOptions::from_wire_option(0x00, Security::Zero, false).is_ok());
        assert!(BodyOptions::from_wire_option(0x2d, Security::Aes128Gcm, false).is_ok());
    }

    #[test]
    fn udp_round_trip_retains_each_datagram_boundary() {
        for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
            let key = [0x53; 16];
            let iv = [0x91; 16];
            let packets = [
                patterned(1),
                patterned(509),
                patterned(1400),
                patterned(MAX_STREAM_PLAINTEXT),
            ];
            let mut encoder = BodyEncoder::new(security, key, iv);
            let mut wire = Vec::new();
            for packet in &packets {
                wire.extend_from_slice(&encoder.encode_packet(packet).unwrap());
            }
            let mut decoder = BodyDecoder::new(security, key, iv);
            let mut decoded = Vec::new();
            for fragment in wire.chunks(113) {
                decoded.extend(decoder.decode(fragment).unwrap());
            }
            assert_eq!(decoded, packets);
        }
    }

    #[test]
    fn altered_ciphertext_and_oversized_datagram_fail_closed() {
        let mut encoder = BodyEncoder::new(Security::Aes128Gcm, [7; 16], [9; 16]);
        let mut frame = encoder.encode_packet(b"authenticated").unwrap();
        frame[5] ^= 1;
        let mut decoder = BodyDecoder::new(Security::Aes128Gcm, [7; 16], [9; 16]);
        assert_eq!(
            decoder.decode(&frame),
            Err(VmessError::AuthenticationFailed)
        );
        assert_eq!(
            encoder.encode_packet(&vec![0; MAX_PACKET_PLAINTEXT + 1]),
            Err(VmessError::PacketTooLarge {
                actual: MAX_PACKET_PLAINTEXT + 1,
                maximum: MAX_PACKET_PLAINTEXT,
            })
        );
    }

    #[test]
    fn stream_budget_includes_length_field_and_actual_padding() {
        let maximum = BUFFER_SIZE - 2 - AEAD_OVERHEAD;
        let plaintext = vec![0x5a; maximum];
        let mut exact = BodyEncoder::new(Security::Aes128Gcm, [3; 16], [4; 16]);
        let frame = exact.seal_frame_with_padding(&plaintext, 0, BUFFER_SIZE).expect("exact fit");
        assert_eq!(frame.len(), BUFFER_SIZE);

        let mut excessive = BodyEncoder::new(Security::Aes128Gcm, [3; 16], [4; 16]);
        assert_eq!(
            excessive.seal_frame_with_padding(&plaintext, 1, BUFFER_SIZE),
            Err(VmessError::PacketTooLarge {
                actual: maximum,
                maximum,
            })
        );
    }

    #[test]
    fn empty_udp_datagram_is_not_a_termination_frame() {
        let mut encoder = BodyEncoder::new(Security::Aes128Gcm, [3; 16], [4; 16]);
        assert_eq!(encoder.encode_packet(&[]).unwrap(), Vec::<u8>::new());
        assert!(!encoder.is_terminated());
        assert_ne!(encoder.finish().unwrap(), Vec::<u8>::new());
        assert_eq!(encoder.finish(), Err(VmessError::AlreadyTerminated));
    }

    #[test]
    fn nonce_counter_never_wraps_and_reuses_a_key_nonce_pair() {
        let mut encoder = BodyEncoder::new(Security::Aes128Gcm, [3; 16], [4; 16]);
        encoder.counter = u64::from(u16::MAX) + 1;
        assert_eq!(
            encoder.encode_packet(b"no-nonce-reuse"),
            Err(VmessError::NonceExhausted)
        );

        let mut decoder = BodyDecoder::new(Security::Aes128Gcm, [3; 16], [4; 16]);
        decoder.counter = u64::from(u16::MAX) + 1;
        let mut encoder = BodyEncoder::new(Security::Aes128Gcm, [3; 16], [4; 16]);
        let frame = encoder.encode_packet(b"valid-frame").unwrap();
        assert_eq!(decoder.decode(&frame), Err(VmessError::NonceExhausted));
    }

    #[test]
    fn transport_eof_rejects_every_partial_nonterminal_frame() {
        for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
            let key = [0x31; 16];
            let iv = [0x57; 16];
            let mut encoder = BodyEncoder::new(security, key, iv);
            let wire = encoder.encode_stream(b"authenticated body").unwrap();
            for end in 1..wire.len() {
                let mut decoder = BodyDecoder::new(security, key, iv);
                assert_eq!(decoder.decode(&wire[..end]).unwrap(), Vec::<Vec<u8>>::new());
                assert_eq!(decoder.finish(), Err(VmessError::TruncatedBody));
            }
            let mut decoder = BodyDecoder::new(security, key, iv);
            assert_eq!(decoder.finish(), Ok(()));
            assert_eq!(
                decoder.decode(&wire).unwrap(),
                vec![b"authenticated body".to_vec()]
            );
            assert_eq!(decoder.finish(), Ok(()));
            decoder.decode(&encoder.finish().unwrap()).unwrap();
            assert_eq!(decoder.finish(), Ok(()));
        }
    }
}
