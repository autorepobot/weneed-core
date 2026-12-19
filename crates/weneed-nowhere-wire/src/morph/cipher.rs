// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Morph stream and datagram keystream XOR engines for `ChaCha20-IETF` and
//! `AES-128-CTR` with explicit big-endian counter arithmetic and byte limits.

use std::fmt;

use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use zeroize::Zeroizing;

use crate::auth::hmac_sha256;
use crate::morph::keys::MorphCipher;
use crate::morph::prelude::MORPH_TCP_NONCE_LEN;

/// Maximum permitted TLS byte offset per TCP direction under `ChaCha20-IETF`
/// (`2^38 - 64 = 274_877_906_880`).
pub const CHACHA20_TCP_MAX_BYTES: u64 = (1u64 << 38) - 64;

/// Maximum permitted TLS byte offset per TCP direction under `AES-128-CTR`
/// (`2^48 = 281_474_976_710_656`).
pub const AES128_CTR_TCP_MAX_BYTES: u64 = 1u64 << 48;

const AES_BLOCK_SIZE: u64 = 16;
const AES_BATCH_BLOCKS: usize = 16;

/// Error returned when a Morph keystream operation would exceed its byte limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MorphCipherError {
    /// Requested offset and buffer length exceed the cipher stream exhaustion limit.
    StreamExhausted,
}

impl fmt::Display for MorphCipherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StreamExhausted => f.write_str("Morph cipher stream byte limit exhausted"),
        }
    }
}

impl std::error::Error for MorphCipherError {}

enum StreamEngine {
    Aes128Ctr {
        aes: Box<Aes128>,
    },
    ChaCha20Ietf {
        key: Zeroizing<[u8; 32]>,
        nonce: [u8; MORPH_TCP_NONCE_LEN],
        cipher: Box<ChaCha20>,
        cipher_pos: u64,
    },
}

impl Clone for StreamEngine {
    fn clone(&self) -> Self {
        match self {
            Self::Aes128Ctr { aes } => Self::Aes128Ctr { aes: aes.clone() },
            Self::ChaCha20Ietf {
                key,
                nonce,
                cipher: _,
                cipher_pos: _,
            } => {
                let key_arr = Array::from(**key);
                let iv_arr = Array::from(*nonce);
                Self::ChaCha20Ietf {
                    key: key.clone(),
                    nonce: *nonce,
                    cipher: Box::new(ChaCha20::new(&key_arr, &iv_arr)),
                    cipher_pos: 0,
                }
            }
        }
    }
}

/// Stateful per-direction TCP Morph stream cipher supporting arbitrary byte
/// offsets and zero-work advancement across unmasked `Core` regions.
#[derive(Clone)]
pub struct MorphStreamCipher {
    engine: StreamEngine,
    pos: u64,
    limit: u64,
}

impl MorphStreamCipher {
    /// Initializes a TCP directional keystream cipher from the 32-byte direction
    /// subkey and 12-byte client Nonce.
    #[must_use]
    pub fn new_tcp(
        cipher: MorphCipher,
        dir_key: &[u8; 32],
        client_nonce: &[u8; MORPH_TCP_NONCE_LEN],
    ) -> Self {
        match cipher {
            MorphCipher::Aes128Ctr => {
                let derived = Zeroizing::new(hmac_sha256(dir_key, client_nonce));
                let mut key16 = Zeroizing::new([0u8; 16]);
                key16.copy_from_slice(&derived[..16]);
                let key_arr = Array::from(*key16);
                let aes = Box::new(Aes128::new(&key_arr));
                Self {
                    engine: StreamEngine::Aes128Ctr { aes },
                    pos: 0,
                    limit: AES128_CTR_TCP_MAX_BYTES,
                }
            }
            MorphCipher::ChaCha20Ietf => {
                let mut key_copy = Zeroizing::new([0u8; 32]);
                key_copy.copy_from_slice(dir_key);
                let key_arr = Array::from(*dir_key);
                let iv_arr = Array::from(*client_nonce);
                let chacha = Box::new(ChaCha20::new(&key_arr, &iv_arr));
                Self {
                    engine: StreamEngine::ChaCha20Ietf {
                        key: key_copy,
                        nonce: *client_nonce,
                        cipher: chacha,
                        cipher_pos: 0,
                    },
                    pos: 0,
                    limit: CHACHA20_TCP_MAX_BYTES,
                }
            }
        }
    }

    /// Current stream byte offset.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.pos
    }

    /// Maximum permitted stream byte offset for this cipher (`2^48` or `2^38 - 64`).
    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// Remaining bytes available before hitting the stream exhaustion limit.
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.pos)
    }

    /// Validates that `buf_len` bytes starting at `offset` fit within `self.limit`,
    /// returning `offset + buf_len`.
    ///
    /// # Errors
    /// Returns [`MorphCipherError::StreamExhausted`] on arithmetic overflow or limit overrun.
    pub fn check_range(&self, offset: u64, buf_len: usize) -> Result<u64, MorphCipherError> {
        let len_u64 = u64::try_from(buf_len).map_err(|_| MorphCipherError::StreamExhausted)?;
        let end = offset
            .checked_add(len_u64)
            .ok_or(MorphCipherError::StreamExhausted)?;
        if end > self.limit {
            return Err(MorphCipherError::StreamExhausted);
        }
        Ok(end)
    }

    /// Advances the stream offset by `delta` unmasked bytes without generating keystream.
    ///
    /// # Errors
    /// Returns [`MorphCipherError::StreamExhausted`] before mutating state if
    /// `position + delta > limit`.
    pub fn advance(&mut self, delta: u64) -> Result<(), MorphCipherError> {
        let end = self
            .pos
            .checked_add(delta)
            .ok_or(MorphCipherError::StreamExhausted)?;
        if end > self.limit {
            return Err(MorphCipherError::StreamExhausted);
        }
        self.pos = end;
        Ok(())
    }

    /// XORs keystream bytes starting at explicit `offset` into `buf` and updates
    /// `self.position()` to `offset + buf.len()`.
    ///
    /// # Errors
    /// Returns [`MorphCipherError::StreamExhausted`] before mutating `buf` or
    /// cipher position if `offset + buf.len() > limit`.
    pub fn apply_keystream(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), MorphCipherError> {
        let end = self.check_range(offset, buf.len())?;
        if buf.is_empty() {
            self.pos = end;
            return Ok(());
        }
        match &mut self.engine {
            StreamEngine::Aes128Ctr { aes } => {
                apply_aes128_ctr(aes, 0, offset, buf);
            }
            StreamEngine::ChaCha20Ietf {
                cipher, cipher_pos, ..
            } => {
                if *cipher_pos != offset {
                    cipher
                        .try_seek(offset)
                        .map_err(|_| MorphCipherError::StreamExhausted)?;
                }
                cipher
                    .try_apply_keystream(buf)
                    .map_err(|_| MorphCipherError::StreamExhausted)?;
                *cipher_pos = end;
            }
        }
        self.pos = end;
        Ok(())
    }

    /// XORs keystream bytes at the current stream position into `buf` and
    /// advances `self.position()` by `buf.len()`.
    ///
    /// # Errors
    /// Returns [`MorphCipherError::StreamExhausted`] before mutating `buf` if
    /// `position + buf.len() > limit`.
    pub fn apply_next(&mut self, buf: &mut [u8]) -> Result<(), MorphCipherError> {
        self.apply_keystream(self.pos, buf)
    }
}

impl fmt::Debug for MorphStreamCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MorphStreamCipher")
            .field("pos", &self.pos)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

enum DatagramEngine {
    Aes128Ctr { aes: Box<Aes128> },
    ChaCha20Ietf { key: Zeroizing<[u8; 32]> },
}

impl Clone for DatagramEngine {
    fn clone(&self) -> Self {
        match self {
            Self::Aes128Ctr { aes } => Self::Aes128Ctr { aes: aes.clone() },
            Self::ChaCha20Ietf { key } => Self::ChaCha20Ietf { key: key.clone() },
        }
    }
}

/// Lock-free, immutable per-direction UDP Morph datagram cipher.
///
/// Pre-expands the AES-128 key schedule (`dir_key[0..16)`) once per direction so
/// concurrent datagram masking/unmasking requires no synchronization.
#[derive(Clone)]
pub struct MorphDatagramCipher {
    engine: DatagramEngine,
}

impl MorphDatagramCipher {
    /// Initializes a UDP directional datagram cipher from the 32-byte direction subkey.
    #[must_use]
    pub fn new_udp(cipher: MorphCipher, dir_key: &[u8; 32]) -> Self {
        match cipher {
            MorphCipher::Aes128Ctr => {
                let mut key16 = Zeroizing::new([0u8; 16]);
                key16.copy_from_slice(&dir_key[..16]);
                let key_arr = Array::from(*key16);
                Self {
                    engine: DatagramEngine::Aes128Ctr {
                        aes: Box::new(Aes128::new(&key_arr)),
                    },
                }
            }
            MorphCipher::ChaCha20Ietf => {
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(dir_key);
                Self {
                    engine: DatagramEngine::ChaCha20Ietf { key },
                }
            }
        }
    }

    /// XORs keystream bytes for `datagram_nonce` starting at datagram-relative
    /// byte `offset` into `buf`.
    ///
    /// # Errors
    /// Returns [`MorphCipherError::StreamExhausted`] if `offset + buf.len()`
    /// exceeds the underlying cipher's byte limit.
    pub fn apply_keystream(
        &self,
        datagram_nonce: &[u8; MORPH_TCP_NONCE_LEN],
        offset: u64,
        buf: &mut [u8],
    ) -> Result<(), MorphCipherError> {
        let len_u64 = u64::try_from(buf.len()).map_err(|_| MorphCipherError::StreamExhausted)?;
        match &self.engine {
            DatagramEngine::Aes128Ctr { aes } => {
                let end = offset
                    .checked_add(len_u64)
                    .ok_or(MorphCipherError::StreamExhausted)?;
                if end > AES128_CTR_TCP_MAX_BYTES {
                    return Err(MorphCipherError::StreamExhausted);
                }
                if buf.is_empty() {
                    return Ok(());
                }
                // udp_counter = (nonce96_be << 32) + block_index
                let mut base_bytes = [0u8; 16];
                base_bytes[..12].copy_from_slice(datagram_nonce);
                let base_counter = u128::from_be_bytes(base_bytes);
                apply_aes128_ctr(aes, base_counter, offset, buf);
                Ok(())
            }
            DatagramEngine::ChaCha20Ietf { key } => {
                let end = offset
                    .checked_add(len_u64)
                    .ok_or(MorphCipherError::StreamExhausted)?;
                if end > CHACHA20_TCP_MAX_BYTES {
                    return Err(MorphCipherError::StreamExhausted);
                }
                if buf.is_empty() {
                    return Ok(());
                }
                let key_arr = Array::from(**key);
                let iv_arr = Array::from(*datagram_nonce);
                let mut chacha = ChaCha20::new(&key_arr, &iv_arr);
                if offset != 0 {
                    chacha
                        .try_seek(offset)
                        .map_err(|_| MorphCipherError::StreamExhausted)?;
                }
                chacha
                    .try_apply_keystream(buf)
                    .map_err(|_| MorphCipherError::StreamExhausted)?;
                Ok(())
            }
        }
    }
}

impl fmt::Debug for MorphDatagramCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MorphDatagramCipher([REDACTED])")
    }
}

fn apply_aes128_ctr(aes: &Aes128, base_counter: u128, offset: u64, mut buf: &mut [u8]) {
    let mut block_index = offset / AES_BLOCK_SIZE;
    let first_byte_offset = usize::try_from(offset % AES_BLOCK_SIZE).unwrap_or(0);

    if first_byte_offset != 0 {
        let counter_val = base_counter.wrapping_add(u128::from(block_index));
        let mut block = Array::from(counter_val.to_be_bytes());
        aes.encrypt_block(&mut block);
        let take = (16 - first_byte_offset).min(buf.len());
        for (dst, &ks) in buf[..take]
            .iter_mut()
            .zip(&block[first_byte_offset..first_byte_offset + take])
        {
            *dst ^= ks;
        }
        buf = &mut buf[take..];
        block_index = block_index.wrapping_add(1);
    }

    while buf.len() >= 16 {
        let full_blocks = (buf.len() / 16).min(AES_BATCH_BLOCKS);
        let mut batch = [Array::from([0u8; 16]); AES_BATCH_BLOCKS];
        for (idx, slot) in batch[..full_blocks].iter_mut().enumerate() {
            let step = u128::try_from(idx).unwrap_or(0);
            let counter_val = base_counter
                .wrapping_add(u128::from(block_index))
                .wrapping_add(step);
            *slot = Array::from(counter_val.to_be_bytes());
        }
        aes.encrypt_blocks(&mut batch[..full_blocks]);
        for (b_idx, ks_block) in batch[..full_blocks].iter().enumerate() {
            let chunk = &mut buf[b_idx * 16..(b_idx + 1) * 16];
            for (dst, &ks) in chunk.iter_mut().zip(ks_block.as_slice()) {
                *dst ^= ks;
            }
        }
        let consumed = full_blocks * 16;
        buf = &mut buf[consumed..];
        let step_u64 = u64::try_from(full_blocks).unwrap_or(0);
        block_index = block_index.wrapping_add(step_u64);
    }

    if !buf.is_empty() {
        let rem_len = buf.len();
        let counter_val = base_counter.wrapping_add(u128::from(block_index));
        let mut block = Array::from(counter_val.to_be_bytes());
        aes.encrypt_block(&mut block);
        for (dst, &ks) in buf.iter_mut().zip(&block[..rem_len]) {
            *dst ^= ks;
        }
    }
}
