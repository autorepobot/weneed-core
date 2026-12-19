// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stateful Morph TCP stream codec supporting `Full` and `Core` grades across
//! arbitrary partial read/write boundaries and stream exhaustion limits.

pub use crate::morph::client_hello::{ClientHelloError, ClientHelloInspector, ClientHelloStatus};

use crate::morph::cipher::{MorphCipherError, MorphStreamCipher};
use crate::morph::keys::{MorphCipher, MorphGrade};
use crate::morph::prelude::MORPH_TCP_NONCE_LEN;

/// TLS record content type for `ApplicationData` (`23`).
pub const TLS_CONTENT_TYPE_APPLICATION_DATA: u8 = 23;

/// TLS record `legacy_record_version` eligible for `Core` body passthrough (`0x0303`).
pub const TLS_LEGACY_RECORD_VERSION: u16 = 0x0303;

/// Maximum TLS record body length eligible for `Core` passthrough (`18_432` bytes).
pub const MORPH_TCP_CORE_PASSTHROUGH_MAX_LEN: usize = 18_432;

const TLS_RECORD_HEADER_LEN: usize = 5;

/// Direction mode for header classification in `MorphGrade::Core`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MorphTransformMode {
    /// Sending: classify the 5-byte clear TLS header before masking it.
    Sender,
    /// Receiving: unmask the 5-byte TLS header first, then classify the recovered clear header.
    Receiver,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CoreRecordState {
    Header { pos: usize },
    Body { remaining: usize, mask_body: bool },
}

/// Stateful per-direction Morph TCP stream transformer (`Full` or `Core`).
///
/// Transforms carrier bytes in-place across arbitrary partial slice boundaries,
/// advancing stream offsets across unmasked `Core` bodies and failing atomically
/// before consuming any byte past the cipher's stream exhaustion limit.
#[derive(Clone, Debug)]
pub struct MorphTcpCodec {
    grade: MorphGrade,
    mode: MorphTransformMode,
    cipher: MorphStreamCipher,
    header_scratch: [u8; TLS_RECORD_HEADER_LEN],
    state: CoreRecordState,
}

impl MorphTcpCodec {
    /// Creates a new sender-side (clear -> masked wire) Morph TCP codec.
    #[must_use]
    pub fn new_sender(
        grade: MorphGrade,
        cipher: MorphCipher,
        dir_key: &[u8; 32],
        client_nonce: &[u8; MORPH_TCP_NONCE_LEN],
    ) -> Self {
        Self::with_cipher(
            grade,
            MorphTransformMode::Sender,
            MorphStreamCipher::new_tcp(cipher, dir_key, client_nonce),
        )
    }

    /// Creates a new receiver-side (masked wire -> clear) Morph TCP codec.
    #[must_use]
    pub fn new_receiver(
        grade: MorphGrade,
        cipher: MorphCipher,
        dir_key: &[u8; 32],
        client_nonce: &[u8; MORPH_TCP_NONCE_LEN],
    ) -> Self {
        Self::with_cipher(
            grade,
            MorphTransformMode::Receiver,
            MorphStreamCipher::new_tcp(cipher, dir_key, client_nonce),
        )
    }

    /// Constructs a `MorphTcpCodec` from an already initialized [`MorphStreamCipher`].
    #[must_use]
    pub const fn with_cipher(
        grade: MorphGrade,
        mode: MorphTransformMode,
        cipher: MorphStreamCipher,
    ) -> Self {
        Self {
            grade,
            mode,
            cipher,
            header_scratch: [0u8; TLS_RECORD_HEADER_LEN],
            state: CoreRecordState::Header { pos: 0 },
        }
    }

    /// Current stream byte offset in this TCP direction.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.cipher.position()
    }

    /// Stream exhaustion byte limit for this TCP direction (`2^48` or `2^38 - 64`).
    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.cipher.limit()
    }

    /// Remaining byte budget before stream exhaustion.
    #[must_use]
    pub const fn remaining_bytes(&self) -> u64 {
        self.cipher.remaining()
    }

    /// Transforms `buf` in-place across arbitrary partial read/write boundaries.
    ///
    /// Checks the entire `buf.len()` against the cipher stream exhaustion limit
    /// upfront so an overrun returns [`MorphCipherError::StreamExhausted`]
    /// without consuming or modifying any byte.
    ///
    /// # Errors
    /// Returns [`MorphCipherError::StreamExhausted`] if `offset + buf.len() > limit`.
    pub fn transform_in_place(&mut self, mut buf: &mut [u8]) -> Result<(), MorphCipherError> {
        let _end = self.cipher.check_range(self.cipher.position(), buf.len())?;
        if buf.is_empty() {
            return Ok(());
        }

        if self.grade == MorphGrade::Full {
            return self.cipher.apply_next(buf);
        }

        while !buf.is_empty() {
            match self.state {
                CoreRecordState::Header { pos } => {
                    let need = TLS_RECORD_HEADER_LEN - pos;
                    let take = need.min(buf.len());
                    let (head_chunk, rest) = buf.split_at_mut(take);

                    if self.mode == MorphTransformMode::Sender {
                        self.header_scratch[pos..pos + take].copy_from_slice(head_chunk);
                        self.cipher.apply_next(head_chunk)?;
                    } else {
                        self.cipher.apply_next(head_chunk)?;
                        self.header_scratch[pos..pos + take].copy_from_slice(head_chunk);
                    }

                    let new_pos = pos + take;
                    if new_pos < TLS_RECORD_HEADER_LEN {
                        self.state = CoreRecordState::Header { pos: new_pos };
                    } else {
                        let (body_len, pass_through) =
                            classify_tls_record_header(self.header_scratch);
                        if body_len == 0 {
                            self.state = CoreRecordState::Header { pos: 0 };
                        } else {
                            self.state = CoreRecordState::Body {
                                remaining: body_len,
                                mask_body: !pass_through,
                            };
                        }
                    }
                    buf = rest;
                }
                CoreRecordState::Body {
                    remaining,
                    mask_body,
                } => {
                    let take = remaining.min(buf.len());
                    let (body_chunk, rest) = buf.split_at_mut(take);
                    if mask_body {
                        self.cipher.apply_next(body_chunk)?;
                    } else {
                        let take_u64 =
                            u64::try_from(take).map_err(|_| MorphCipherError::StreamExhausted)?;
                        self.cipher.advance(take_u64)?;
                    }
                    let left = remaining - take;
                    if left == 0 {
                        self.state = CoreRecordState::Header { pos: 0 };
                    } else {
                        self.state = CoreRecordState::Body {
                            remaining: left,
                            mask_body,
                        };
                    }
                    buf = rest;
                }
            }
        }

        Ok(())
    }
}

const fn classify_tls_record_header(clear_header: [u8; TLS_RECORD_HEADER_LEN]) -> (usize, bool) {
    let content_type = clear_header[0];
    let legacy_version = u16::from_be_bytes([clear_header[1], clear_header[2]]);
    let body_len = u16::from_be_bytes([clear_header[3], clear_header[4]]) as usize;
    let pass_through = content_type == TLS_CONTENT_TYPE_APPLICATION_DATA
        && legacy_version == TLS_LEGACY_RECORD_VERSION
        && body_len <= MORPH_TCP_CORE_PASSTHROUGH_MAX_LEN;
    (body_len, pass_through)
}
