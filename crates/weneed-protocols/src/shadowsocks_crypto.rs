#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Cryptographic primitives for native Shadowsocks and SS-2022.
//!
//! Uses `aws_lc_rs` (`aws-lc-sys`) for hardware-accelerated AES-GCM, ChaCha20-Poly1305,
//! HKDF-SHA1, and CSPRNG; pairs `CHACHA20_POLY1305` with pure-Rust 20-round `HChaCha20`
//! for XChaCha20-Poly1305 (`xchacha20-ietf-poly1305` & `2022-blake3-chacha20-poly1305`);
//! and provides single-block FIPS-197 AES-128/256 ECB for SS-2022 separate headers & EIH.

use std::io;

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, KeyType, Salt};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use weneed_config_adapter::{ShadowsocksMethod, blake3_derive_key, blake3_eih_id};
use zeroize::{Zeroize, Zeroizing};

pub const AEAD_TAG_LEN: usize = 16;
pub const MAX_SS2022_PADDING_LEN: usize = 900;

struct SsKeyLen(usize);

impl KeyType for SsKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Fills `dest` with cryptographically strong random bytes via `aws_lc_rs::rand::SystemRandom`.
///
/// # Errors
/// Returns an `io::Error` if the platform CSPRNG fails to generate random bytes.
pub fn fill_random(dest: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(dest)
        .map_err(|_| io::Error::other("system CSPRNG failed"))
}

/// Uniformly samples a padding length in the closed interval `1..=MAX_SS2022_PADDING_LEN` (`[1, 900]`).
///
/// Uses unbiased rejection sampling over a `u16` from `SystemRandom`.
///
/// # Errors
/// Returns an `io::Error` if the platform CSPRNG fails to generate random bytes.
pub fn sample_ss2022_padding_len() -> io::Result<usize> {
    const MAX_PADDING_U16: u16 = 900;
    const _: () = assert!(MAX_PADDING_U16 as usize == MAX_SS2022_PADDING_LEN);

    let rng = SystemRandom::new();
    let reject_threshold = (u16::MAX / MAX_PADDING_U16) * MAX_PADDING_U16;
    loop {
        let mut raw = [0u8; 2];
        rng.fill(&mut raw)
            .map_err(|_| io::Error::other("system CSPRNG failed"))?;
        let val = u16::from_le_bytes(raw);
        if val < reject_threshold {
            return Ok(usize::from(val % MAX_PADDING_U16) + 1);
        }
    }
}

/// Increments a little-endian Shadowsocks AEAD nonce in place.
#[inline]
pub fn increment_le_nonce(nonce: &mut [u8]) {
    for byte in nonce {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow {
            break;
        }
    }
}

/// Derives legacy Shadowsocks AEAD per-stream/packet subkey (`HKDF-SHA1` with info `"ss-subkey"`).
///
/// # Errors
/// Returns an `io::Error` if HKDF-SHA1 expansion or output filling fails.
pub fn derive_legacy_subkey(
    master_key: &[u8],
    salt: &[u8],
    key_len: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let prk = Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(master_key);
    let okm = prk
        .expand(&[b"ss-subkey"], SsKeyLen(key_len))
        .map_err(|_| io::Error::other("HKDF-SHA1 expand failed"))?;
    let mut out = Zeroizing::new(vec![0u8; key_len]);
    okm.fill(&mut out)
        .map_err(|_| io::Error::other("HKDF-SHA1 fill failed"))?;
    Ok(out)
}

/// Derives SS-2022 session subkey (`BLAKE3::derive_key("shadowsocks 2022 session subkey", psk || salt)`).
#[must_use]
pub fn derive_ss2022_session_subkey(
    psk: &[u8],
    salt_or_session_id: &[u8],
    key_len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut km = Zeroizing::new(Vec::with_capacity(psk.len() + salt_or_session_id.len()));
    km.extend_from_slice(psk);
    km.extend_from_slice(salt_or_session_id);
    let full = blake3_derive_key("shadowsocks 2022 session subkey", &km);
    Zeroizing::new(full.iter().copied().take(key_len).collect())
}

/// Derives SS-2022 SIP023 identity subkey (`BLAKE3::derive_key("shadowsocks 2022 identity subkey", ipsk || hdr)`).
#[must_use]
pub fn derive_ss2022_identity_subkey(
    ipsk: &[u8],
    salt_or_identity_hdr: &[u8],
    key_len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut km = Zeroizing::new(Vec::with_capacity(ipsk.len() + salt_or_identity_hdr.len()));
    km.extend_from_slice(ipsk);
    km.extend_from_slice(salt_or_identity_hdr);
    let full = blake3_derive_key("shadowsocks 2022 identity subkey", &km);
    Zeroizing::new(full.iter().copied().take(key_len).collect())
}

/// Derives the 16-byte SIP023 EIH user/destination identifier `BLAKE3(psk)[..16]`.
#[must_use]
pub fn ss2022_eih_id(psk: &[u8]) -> [u8; 16] {
    blake3_eih_id(psk)
}

/// AEAD cipher wrapper supporting both 12-byte and 24-byte nonces cleanly.
pub enum ShadowsocksAeadCipher {
    Aws12 {
        key: LessSafeKey,
        nonce: Zeroizing<[u8; 12]>,
    },
    XChaCha24 {
        key: Zeroizing<[u8; 32]>,
        nonce: Zeroizing<[u8; 24]>,
    },
}

impl ShadowsocksAeadCipher {
    /// Builds a cipher initialized with the zero nonce (for streams or single-packet legacy UDP).
    ///
    /// # Errors
    /// Returns `io::ErrorKind::InvalidInput` if `subkey` has an invalid length for `method` or
    /// if `method` is `ShadowsocksMethod::None`.
    pub fn new(method: ShadowsocksMethod, subkey: &[u8]) -> io::Result<Self> {
        match method {
            ShadowsocksMethod::Aes128Gcm | ShadowsocksMethod::Ss2022Aes128Gcm => {
                let unbound = UnboundKey::new(&AES_128_GCM, subkey)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid AES-128 key"))?;
                Ok(Self::Aws12 {
                    key: LessSafeKey::new(unbound),
                    nonce: Zeroizing::new([0u8; 12]),
                })
            }
            ShadowsocksMethod::Aes256Gcm | ShadowsocksMethod::Ss2022Aes256Gcm => {
                let unbound = UnboundKey::new(&AES_256_GCM, subkey)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid AES-256 key"))?;
                Ok(Self::Aws12 {
                    key: LessSafeKey::new(unbound),
                    nonce: Zeroizing::new([0u8; 12]),
                })
            }
            ShadowsocksMethod::ChaCha20IetfPoly1305 | ShadowsocksMethod::Ss2022ChaCha20Poly1305 => {
                let unbound = UnboundKey::new(&CHACHA20_POLY1305, subkey).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid ChaCha20 key")
                })?;
                Ok(Self::Aws12 {
                    key: LessSafeKey::new(unbound),
                    nonce: Zeroizing::new([0u8; 12]),
                })
            }
            ShadowsocksMethod::XChaCha20IetfPoly1305 => {
                let arr: [u8; 32] = subkey.try_into().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid XChaCha20 key length")
                })?;
                Ok(Self::XChaCha24 {
                    key: Zeroizing::new(arr),
                    nonce: Zeroizing::new([0u8; 24]),
                })
            }
            ShadowsocksMethod::None => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot construct AEAD cipher for method \"none\"",
            )),
        }
    }

    /// Seals `in_out` in place using the internal counter nonce and advances the nonce.
    /// `in_out` contains plaintext initially; after return it contains `ciphertext || 16B tag`.
    ///
    /// # Errors
    /// Returns an `io::Error` if the underlying AEAD seal operation fails.
    pub fn seal_next_in_place(&mut self, in_out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Aws12 { key, nonce } => {
                let n = Nonce::assume_unique_for_key(**nonce);
                key.seal_in_place_append_tag(n, Aad::empty(), in_out)
                    .map_err(|_| io::Error::other("AEAD seal failed"))?;
                increment_le_nonce(&mut **nonce);
                Ok(())
            }
            Self::XChaCha24 { key, nonce } => {
                xchacha20_poly1305_seal_in_place(key, nonce, in_out)?;
                increment_le_nonce(&mut **nonce);
                Ok(())
            }
        }
    }

    /// Opens `in_out` (`ciphertext || 16B tag`) in place using the internal counter nonce,
    /// returning the plaintext length on success and advancing the nonce.
    ///
    /// # Errors
    /// Returns `io::ErrorKind::InvalidData` if AEAD authentication fails.
    pub fn open_next_in_place(&mut self, in_out: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Aws12 { key, nonce } => {
                let n = Nonce::assume_unique_for_key(**nonce);
                let plain = key
                    .open_in_place(n, Aad::empty(), in_out)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD authentication failed"))?;
                let len = plain.len();
                increment_le_nonce(&mut **nonce);
                Ok(len)
            }
            Self::XChaCha24 { key, nonce } => {
                let len = xchacha20_poly1305_open_in_place(key, nonce, in_out)?;
                increment_le_nonce(&mut **nonce);
                Ok(len)
            }
        }
    }

    /// Seals a standalone UDP packet with explicit 12-byte nonce (`SS-2022 AES UDP`).
    ///
    /// # Errors
    /// Returns `io::ErrorKind::InvalidInput` if this cipher requires 24-byte nonces, or another
    /// `io::Error` if AEAD sealing fails.
    pub fn seal_with_nonce12(
        &self,
        nonce12: [u8; 12],
        in_out: &mut Vec<u8>,
    ) -> io::Result<()> {
        match self {
            Self::Aws12 { key, .. } => key
                .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce12), Aad::empty(), in_out)
                .map_err(|_| io::Error::other("SS-2022 UDP AEAD seal failed")),
            Self::XChaCha24 { .. } => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected 12-byte nonce AEAD cipher",
            )),
        }
    }

    /// Opens a standalone UDP packet with explicit 12-byte nonce (`SS-2022 AES UDP`).
    ///
    /// # Errors
    /// Returns `io::ErrorKind::InvalidInput` if this cipher requires 24-byte nonces, or
    /// `io::ErrorKind::InvalidData` if AEAD authentication fails.
    pub fn open_with_nonce12(&self, nonce12: [u8; 12], in_out: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Aws12 { key, .. } => {
                let plain = key
                    .open_in_place(Nonce::assume_unique_for_key(nonce12), Aad::empty(), in_out)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "SS-2022 UDP AEAD authentication failed")
                    })?;
                Ok(plain.len())
            }
            Self::XChaCha24 { .. } => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected 12-byte nonce AEAD cipher",
            )),
        }
    }
}

/// Seals `in_out` using XChaCha20-Poly1305 (`draft-irtf-cfrg-xchacha`) with an arbitrary 24B nonce.
///
/// # Errors
/// Returns an `io::Error` if ChaCha20-Poly1305 subkey setup or AEAD sealing fails.
pub fn xchacha20_poly1305_seal_in_place(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    in_out: &mut Vec<u8>,
) -> io::Result<()> {
    let [
        n0, n1, n2, n3, n4, n5, n6, n7,
        n8, n9, n10, n11, n12, n13, n14, n15,
        t0, t1, t2, t3, t4, t5, t6, t7,
    ] = *nonce24;
    let nonce16 = [
        n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11, n12, n13, n14, n15,
    ];
    let subkey = hchacha20(key, &nonce16);
    let sub_nonce = [0, 0, 0, 0, t0, t1, t2, t3, t4, t5, t6, t7];
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*subkey)
        .map_err(|_| io::Error::other("ChaCha20 subkey failed"))?;
    LessSafeKey::new(unbound)
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(sub_nonce), Aad::empty(), in_out)
        .map_err(|_| io::Error::other("XChaCha20-Poly1305 seal failed"))
}

/// Opens `in_out` (`ciphertext || 16B tag`) using XChaCha20-Poly1305 with an arbitrary 24B nonce.
///
/// # Errors
/// Returns `io::ErrorKind::InvalidData` if AEAD authentication fails or another `io::Error` if
/// ChaCha20-Poly1305 subkey setup fails.
pub fn xchacha20_poly1305_open_in_place(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    in_out: &mut [u8],
) -> io::Result<usize> {
    let [
        n0, n1, n2, n3, n4, n5, n6, n7,
        n8, n9, n10, n11, n12, n13, n14, n15,
        t0, t1, t2, t3, t4, t5, t6, t7,
    ] = *nonce24;
    let nonce16 = [
        n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11, n12, n13, n14, n15,
    ];
    let subkey = hchacha20(key, &nonce16);
    let sub_nonce = [0, 0, 0, 0, t0, t1, t2, t3, t4, t5, t6, t7];
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*subkey)
        .map_err(|_| io::Error::other("ChaCha20 subkey failed"))?;
    let plain = LessSafeKey::new(unbound)
        .open_in_place(Nonce::assume_unique_for_key(sub_nonce), Aad::empty(), in_out)
        .map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "XChaCha20-Poly1305 authentication failed")
        })?;
    Ok(plain.len())
}

// ============================================================================
// Pure-Rust HChaCha20 (draft-irtf-cfrg-xchacha §2.2)
// ============================================================================

#[inline]
const fn quarter_round(
    mut a: u32,
    mut b: u32,
    mut c: u32,
    mut d: u32,
) -> (u32, u32, u32, u32) {
    a = a.wrapping_add(b);
    d = (d ^ a).rotate_left(16);
    c = c.wrapping_add(d);
    b = (b ^ c).rotate_left(12);
    a = a.wrapping_add(b);
    d = (d ^ a).rotate_left(8);
    c = c.wrapping_add(d);
    b = (b ^ c).rotate_left(7);
    (a, b, c, d)
}

#[must_use]
pub fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut state = Zeroizing::new([0u32; 16]);
    let s: &mut [u32; 16] = &mut state;
    s[0] = 0x6170_7865;
    s[1] = 0x3320_646e;
    s[2] = 0x7962_2d32;
    s[3] = 0x6b20_6574;
    let (key_words, _) = key.as_chunks::<4>();
    for (slot, &word) in s[4..12].iter_mut().zip(key_words) {
        *slot = u32::from_le_bytes(word);
    }
    let (nonce_words, _) = nonce16.as_chunks::<4>();
    for (slot, &word) in s[12..16].iter_mut().zip(nonce_words) {
        *slot = u32::from_le_bytes(word);
    }
    for _ in 0..10 {
        (s[0], s[4], s[8], s[12]) = quarter_round(s[0], s[4], s[8], s[12]);
        (s[1], s[5], s[9], s[13]) = quarter_round(s[1], s[5], s[9], s[13]);
        (s[2], s[6], s[10], s[14]) = quarter_round(s[2], s[6], s[10], s[14]);
        (s[3], s[7], s[11], s[15]) = quarter_round(s[3], s[7], s[11], s[15]);
        (s[0], s[5], s[10], s[15]) = quarter_round(s[0], s[5], s[10], s[15]);
        (s[1], s[6], s[11], s[12]) = quarter_round(s[1], s[6], s[11], s[12]);
        (s[2], s[7], s[8], s[13]) = quarter_round(s[2], s[7], s[8], s[13]);
        (s[3], s[4], s[9], s[14]) = quarter_round(s[3], s[4], s[9], s[14]);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let out_arr: &mut [u8; 32] = &mut out;
    let (out_chunks, _) = out_arr.as_chunks_mut::<4>();
    for (dst, &word) in out_chunks
        .iter_mut()
        .zip(s[0..4].iter().chain(&s[12..16]))
    {
        *dst = word.to_le_bytes();
    }
    out
}

// ============================================================================
// Pure-Rust FIPS-197 AES-128 / AES-256 Single-Block ECB (no unsafe, zero alloc)
// ============================================================================

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const RCON: [u32; 11] = [
    0x0000_0000, 0x0100_0000, 0x0200_0000, 0x0400_0000, 0x0800_0000,
    0x1000_0000, 0x2000_0000, 0x4000_0000, 0x8000_0000, 0x1b00_0000,
    0x3600_0000,
];

#[inline]
const fn xtime(x: u8) -> u8 {
    (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 }
}

#[inline]
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        a = xtime(a);
        b >>= 1;
        i += 1;
    }
    res
}

#[inline]
fn sbox(b: u8) -> u8 {
    AES_SBOX.get(usize::from(b)).copied().unwrap_or(0)
}

#[inline]
fn inv_sbox(b: u8) -> u8 {
    AES_INV_SBOX.get(usize::from(b)).copied().unwrap_or(0)
}

fn sub_word(w: u32) -> u32 {
    let [b0, b1, b2, b3] = w.to_be_bytes();
    u32::from_be_bytes([sbox(b0), sbox(b1), sbox(b2), sbox(b3)])
}

/// Precomputed round keys for single-block AES-128 or AES-256 ECB (`Zeroize` on drop).
#[derive(Clone)]
pub struct AesEcbBlockCipher {
    rounds: usize,
    round_keys: [[u32; 4]; 15],
}

impl Drop for AesEcbBlockCipher {
    fn drop(&mut self) {
        self.round_keys.zeroize();
    }
}

impl AesEcbBlockCipher {
    /// Expands a 16-byte (AES-128) or 32-byte (AES-256) key into round keys.
    ///
    /// # Errors
    /// Returns `io::ErrorKind::InvalidInput` if `key.len()` is neither 16 nor 32.
    pub fn new(key: &[u8]) -> io::Result<Self> {
        let (nk, rounds) = match key.len() {
            16 => (4usize, 10usize),
            32 => (8usize, 14usize),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "AES-ECB key must be 16 or 32 bytes",
                ));
            }
        };
        let mut w = [0u32; 60];
        let (key_words, _) = key.as_chunks::<4>();
        for (slot, &word) in w.iter_mut().zip(key_words) {
            *slot = u32::from_be_bytes(word);
        }
        let total_words = 4 * (rounds + 1);
        for i in nk..total_words {
            let mut temp = w.get(i - 1).copied().unwrap_or(0);
            if i % nk == 0 {
                let rcon = RCON.get(i / nk).copied().unwrap_or(0);
                temp = sub_word(temp.rotate_left(8)) ^ rcon;
            } else if nk > 6 && i % nk == 4 {
                temp = sub_word(temp);
            }
            let prev = w.get(i - nk).copied().unwrap_or(0);
            if let Some(slot) = w.get_mut(i) {
                *slot = prev ^ temp;
            }
        }
        let mut round_keys = [[0u32; 4]; 15];
        let (rk_chunks, _) = w.as_chunks::<4>();
        for (dst, &rk) in round_keys.iter_mut().zip(rk_chunks) {
            *dst = rk;
        }
        w.zeroize();
        Ok(Self { rounds, round_keys })
    }

    #[must_use]
    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut s = block;
        add_round_key(&mut s, &self.round_keys[0]);
        for rk in self.round_keys.get(1..self.rounds).unwrap_or(&[]) {
            for b in &mut s {
                *b = sbox(*b);
            }
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, rk);
        }
        for b in &mut s {
            *b = sbox(*b);
        }
        shift_rows(&mut s);
        if let Some(last_rk) = self.round_keys.get(self.rounds) {
            add_round_key(&mut s, last_rk);
        }
        s
    }

    #[must_use]
    pub fn decrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut s = block;
        if let Some(last_rk) = self.round_keys.get(self.rounds) {
            add_round_key(&mut s, last_rk);
        }
        for rk in self
            .round_keys
            .get(1..self.rounds)
            .unwrap_or(&[])
            .iter()
            .rev()
        {
            inv_shift_rows(&mut s);
            for b in &mut s {
                *b = inv_sbox(*b);
            }
            add_round_key(&mut s, rk);
            inv_mix_columns(&mut s);
        }
        inv_shift_rows(&mut s);
        for b in &mut s {
            *b = inv_sbox(*b);
        }
        add_round_key(&mut s, &self.round_keys[0]);
        s
    }
}

fn add_round_key(state: &mut [u8; 16], rk: &[u32; 4]) {
    let (cols, _) = state.as_chunks_mut::<4>();
    for (col, &word) in cols.iter_mut().zip(rk) {
        for (s_byte, k_byte) in col.iter_mut().zip(word.to_be_bytes()) {
            *s_byte ^= k_byte;
        }
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
    s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
    s[3] = t[15]; s[7] = t[3]; s[11] = t[7]; s[15] = t[11];
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1] = t[13]; s[5] = t[1]; s[9] = t[5]; s[13] = t[9];
    s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
    s[3] = t[7]; s[7] = t[11]; s[11] = t[15]; s[15] = t[3];
}

fn mix_columns(s: &mut [u8; 16]) {
    let (cols, _) = s.as_chunks_mut::<4>();
    for col in cols {
        let [a0, a1, a2, a3] = *col;
        *col = [
            gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3,
            a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3,
            a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3),
            gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2),
        ];
    }
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    let (cols, _) = s.as_chunks_mut::<4>();
    for col in cols {
        let [a0, a1, a2, a3] = *col;
        *col = [
            gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9),
            gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13),
            gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11),
            gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14),
        ];
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::cipher::{
        AES_128, AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey,
    };

    use super::*;

    #[test]
    fn fips197_aes128_and_aes256_ecb_match_vectors_and_aws_lc() {
        // FIPS 197 Appendix C.1 AES-128
        let key128 = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f];
        let pt = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let exp128 = [0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a];
        let c128 = AesEcbBlockCipher::new(&key128).unwrap();
        let cipher_128 = c128.encrypt_block(pt);
        assert_eq!(cipher_128, exp128);
        assert_eq!(c128.decrypt_block(cipher_128), pt);

        // FIPS 197 Appendix C.3 AES-256
        let key256: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let exp256 = [0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89];
        let c256 = AesEcbBlockCipher::new(&key256).unwrap();
        let cipher_256 = c256.encrypt_block(pt);
        assert_eq!(cipher_256, exp256);
        assert_eq!(c256.decrypt_block(cipher_256), pt);

        // Cross-check against aws-lc-rs ECB encrypt
        let mut aws_out = pt;
        let sk = EncryptingKey::ecb(UnboundCipherKey::new(&AES_256, &key256).unwrap()).unwrap();
        let _ = sk
            .less_safe_encrypt(&mut aws_out, EncryptionContext::None)
            .unwrap();
        assert_eq!(aws_out, cipher_256);
        let _ = AES_128;
    }

    #[test]
    fn draft_irtf_xchacha_hchacha20_and_aead_vectors() {
        // draft-irtf-cfrg-xchacha §2.2.1 HChaCha20 vector
        let key: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let nonce16 = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41,
            0x59, 0x27,
        ];
        let expected_subkey = [
            0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87,
            0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13,
            0x26, 0xd3, 0xec, 0xdc,
        ];
        assert_eq!(*hchacha20(&key, &nonce16), expected_subkey);

        let mut buf = b"Shadowsocks XChaCha20 roundtrip".to_vec();
        let nonce24 = [0x42u8; 24];
        xchacha20_poly1305_seal_in_place(&key, &nonce24, &mut buf).unwrap();
        let len = xchacha20_poly1305_open_in_place(&key, &nonce24, &mut buf).unwrap();
        assert_eq!(&buf[..len], b"Shadowsocks XChaCha20 roundtrip");
    }

    #[test]
    fn blake3_matches_vless_encryption_crate_derive_key() {
        let psk = [0x5au8; 32];
        let salt = [0xa5u8; 32];
        let derived = derive_ss2022_session_subkey(&psk, &salt, 32);
        let mut mat = Vec::new();
        mat.extend_from_slice(&psk);
        mat.extend_from_slice(&salt);
        let ref_key = weneed_vless_encryption::derive_key("shadowsocks 2022 session subkey", &mat);
        assert_eq!(derived.as_slice(), ref_key.as_slice());
    }
}
