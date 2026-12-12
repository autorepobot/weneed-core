// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cryptographic primitives for WireGuard, Cloudflare WARP, and AmneziaWG.
//!
//! Provides RFC 7693 BLAKE2s (keyed and unkeyed) + WireGuard HKDF, X25519 key
//! agreement with all-zero/low-order point checks, ChaCha20-Poly1305 and
//! XChaCha20-Poly1305 AEAD, IETF ChaCha20 header-protection stream XOR, and
//! monotonic TAI64N timestamps.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroize;

/// Canonical RFC 7748 Curve25519 low-order points (little-endian 32 bytes).
/// Includes the RFC 7748 §6.1 list and high-bit / non-canonical small-order representatives.
const RFC7748_LOW_ORDER_POINTS: [[u8; 32]; 7] = [
    // 0
    [0; 32],
    // 1
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xaf, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1 = 2^255 - 20 (order 2)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p = 2^255 - 19 (equivalent to 0 mod p)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1 = 2^255 - 18 (equivalent to 1 mod p)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

const BLAKE2S_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Tai64n base offset for `1970-01-01T00:00:00Z` per WireGuard / `tai64n` spec.
const TAI64_UNIX_OFFSET: u64 = 4_611_686_018_427_387_914;

/// Cryptographic errors surfaced by WireGuard operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WgCryptoError {
    InvalidPrivateKey,
    LowOrderPublicKey,
    RandomFailure,
    AeadFailed,
    InvalidInput,
}

impl fmt::Display for WgCryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrivateKey => f.write_str("invalid WireGuard X25519 private key"),
            Self::LowOrderPublicKey => {
                f.write_str("rejected low-order or invalid WireGuard X25519 public key")
            }
            Self::RandomFailure => f.write_str("CSPRNG failure"),
            Self::AeadFailed => f.write_str("AEAD authentication failed"),
            Self::InvalidInput => f.write_str("invalid cryptographic input"),
        }
    }
}

impl std::error::Error for WgCryptoError {}

/// Clamped WireGuard static or ephemeral X25519 private key, automatically zeroized on drop.
#[derive(Clone)]
pub struct WgSecretKey([u8; 32]);

impl Zeroize for WgSecretKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for WgSecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for WgSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WgSecretKey([REDACTED])")
    }
}

impl WgSecretKey {
    /// Constructs from raw 32-byte input, rejecting all-zero before RFC 7748 clamping.
    pub fn from_raw_bytes(mut raw: [u8; 32]) -> Result<Self, WgCryptoError> {
        if constant_time_is_zero(&raw) {
            raw.zeroize();
            return Err(WgCryptoError::InvalidPrivateKey);
        }
        clamp_x25519(&mut raw);
        Ok(Self(raw))
    }

    /// Generates a fresh random clamped X25519 private key.
    pub fn generate() -> Result<Self, WgCryptoError> {
        let mut raw = [0u8; 32];
        fill_random(&mut raw)?;
        if constant_time_is_zero(&raw) {
            raw[0] = 1;
        }
        clamp_x25519(&mut raw);
        Ok(Self(raw))
    }

    /// Derives the corresponding 32-byte X25519 public key.
    pub fn public_key(&self) -> Result<[u8; 32], WgCryptoError> {
        let priv_key = PrivateKey::from_private_key(&X25519, &self.0)
            .map_err(|_| WgCryptoError::InvalidPrivateKey)?;
        let pub_bytes = priv_key
            .compute_public_key()
            .map_err(|_| WgCryptoError::InvalidPrivateKey)?;
        let arr: [u8; 32] = pub_bytes
            .as_ref()
            .try_into()
            .map_err(|_| WgCryptoError::InvalidPrivateKey)?;
        validate_x25519_public_key(&arr)?;
        Ok(arr)
    }

    /// Computes X25519 Diffie-Hellman shared secret, rejecting non-contributory / low-order outputs.
    pub fn agree(&self, peer_public: &[u8; 32]) -> Result<ZeroizingBytes32, WgCryptoError> {
        validate_x25519_public_key(peer_public)?;
        let priv_key = PrivateKey::from_private_key(&X25519, &self.0)
            .map_err(|_| WgCryptoError::InvalidPrivateKey)?;
        let peer_pk = UnparsedPublicKey::new(&X25519, peer_public);
        agreement::agree(
            &priv_key,
            peer_pk,
            WgCryptoError::LowOrderPublicKey,
            |shared| {
                let Ok(arr): Result<[u8; 32], _> = shared.try_into() else {
                    return Err(WgCryptoError::LowOrderPublicKey);
                };
                if constant_time_is_zero(&arr) {
                    return Err(WgCryptoError::LowOrderPublicKey);
                }
                Ok(ZeroizingBytes32(arr))
            },
        )
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// 32-byte key buffer zeroized on drop.
#[derive(Clone)]
pub struct ZeroizingBytes32(pub [u8; 32]);

impl Zeroize for ZeroizingBytes32 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for ZeroizingBytes32 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for ZeroizingBytes32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingBytes32([REDACTED])")
    }
}

/// Constant-time zero check for 32-byte buffers.
#[must_use]
pub fn constant_time_is_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

/// Constant-time equality comparison for equal-length slices.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// RFC 7748 scalar clamping for X25519.
pub const fn clamp_x25519(sk: &mut [u8; 32]) {
    sk[0] &= 0xf8;
    sk[31] &= 0x7f;
    sk[31] |= 0x40;
}

/// Validates a peer X25519 public key against low-order small-subgroup points.
pub fn validate_x25519_public_key(pk: &[u8; 32]) -> Result<(), WgCryptoError> {
    let mut masked = *pk;
    // RFC 7748 clears bit 255 during X25519 decoding; check both raw and bit-255-cleared forms.
    masked[31] &= 0x7f;
    for bad in RFC7748_LOW_ORDER_POINTS {
        if constant_time_eq(pk, &bad) || constant_time_eq(&masked, &bad) {
            return Err(WgCryptoError::LowOrderPublicKey);
        }
    }
    // Check contributory behavior with a clamped non-zero test scalar (`8 * 1 + 2^254`).
    // Any point in the 8-torsion subgroup E[8] yields an all-zero shared secret.
    let mut probe_sk = [0u8; 32];
    probe_sk[0] = 8;
    probe_sk[31] = 64;
    let priv_key = PrivateKey::from_private_key(&X25519, &probe_sk)
        .map_err(|_| WgCryptoError::InvalidPrivateKey)?;
    let peer_pk = UnparsedPublicKey::new(&X25519, pk);
    let ok = agreement::agree(&priv_key, peer_pk, (), |shared| {
        Ok::<bool, ()>(!constant_time_is_zero(shared))
    })
    .unwrap_or(false);
    if !ok {
        return Err(WgCryptoError::LowOrderPublicKey);
    }
    Ok(())
}

/// Fills `dst` from the system CSPRNG.
pub fn fill_random(dst: &mut [u8]) -> Result<(), WgCryptoError> {
    if dst.is_empty() {
        return Ok(());
    }
    SystemRandom::new()
        .fill(dst)
        .map_err(|_| WgCryptoError::RandomFailure)
}

/// Samples a uniform integer in inclusive `[min, max]` via CSPRNG rejection sampling.
pub fn sample_u64_inclusive(min: u64, max: u64) -> Result<u64, WgCryptoError> {
    if min >= max {
        return Ok(min);
    }
    let span = max - min;
    if span == u64::MAX {
        let mut buf = [0u8; 8];
        fill_random(&mut buf)?;
        return Ok(u64::from_le_bytes(buf));
    }
    let range = span + 1;
    let zone = u64::MAX - (u64::MAX % range);
    loop {
        let mut buf = [0u8; 8];
        fill_random(&mut buf)?;
        let val = u64::from_le_bytes(buf);
        if val < zone {
            return Ok(min + (val % range));
        }
    }
}

/// Incremental RFC 7693 BLAKE2s hasher (supports unkeyed and up to 32B keyed MAC).
#[derive(Clone)]
pub struct Blake2s {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buf_len: usize,
    out_len: usize,
}

impl Zeroize for Blake2s {
    fn zeroize(&mut self) {
        self.h.zeroize();
        self.t.zeroize();
        self.buf.zeroize();
        self.buf_len.zeroize();
        self.out_len.zeroize();
    }
}

impl Drop for Blake2s {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for Blake2s {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Blake2s")
            .field("out_len", &self.out_len)
            .finish_non_exhaustive()
    }
}

impl Blake2s {
    /// Creates a BLAKE2s context with optional key (0..=32 bytes) and output size (1..=32 bytes).
    pub fn new(key: &[u8], out_len: usize) -> Result<Self, WgCryptoError> {
        if out_len == 0 || out_len > 32 || key.len() > 32 {
            return Err(WgCryptoError::InvalidInput);
        }
        Ok(Self::new_clamped(key, out_len))
    }

    fn new_clamped(key: &[u8], out_len: usize) -> Self {
        let key = key.get(..32).unwrap_or(key);
        let out_len = out_len.clamp(1, 32);
        let mut h = BLAKE2S_IV;
        let key_len = u32::try_from(key.len()).unwrap_or(0);
        let out_u32 = u32::try_from(out_len).unwrap_or(32);
        h[0] ^= 0x0101_0000 ^ (key_len << 8) ^ out_u32;

        let mut ctx = Self {
            h,
            t: 0,
            buf: [0u8; 64],
            buf_len: 0,
            out_len,
        };
        if !key.is_empty()
            && let Some(dst) = ctx.buf.get_mut(..key.len())
        {
            dst.copy_from_slice(key);
            ctx.buf_len = 64;
        }
        ctx
    }

    /// Feeds input bytes into the hash/MAC state.
    pub fn update(&mut self, mut input: &[u8]) {
        if input.is_empty() {
            return;
        }
        if self.buf_len + input.len() > 64 {
            let take = 64 - self.buf_len;
            if let (Some((head, rest)), Some(dst)) =
                (input.split_at_checked(take), self.buf.get_mut(self.buf_len..64))
            {
                dst.copy_from_slice(head);
                self.t = self.t.wrapping_add(64);
                let block = self.buf;
                compress_blake2s(&mut self.h, &block, self.t, false);
                self.buf.zeroize();
                self.buf_len = 0;
                input = rest;
            }

            while input.len() > 64 {
                let Some((block_ref, rest)) = input.split_first_chunk::<64>() else {
                    break;
                };
                let mut block = *block_ref;
                self.t = self.t.wrapping_add(64);
                compress_blake2s(&mut self.h, &block, self.t, false);
                block.zeroize();
                input = rest;
            }
        }
        if let Some(dst) = self.buf.get_mut(self.buf_len..self.buf_len + input.len()) {
            dst.copy_from_slice(input);
            self.buf_len += input.len();
        }
    }

    /// Finalizes and copies digest into `out[..self.out_len]`.
    pub fn finalize_into(mut self, out: &mut [u8]) {
        self.t = self
            .t
            .wrapping_add(u64::try_from(self.buf_len).unwrap_or(0));
        if let Some(tail) = self.buf.get_mut(self.buf_len..) {
            tail.fill(0);
        }
        let block = self.buf;
        compress_blake2s(&mut self.h, &block, self.t, true);
        let mut raw = [0u8; 32];
        for (dst, word) in raw.as_chunks_mut::<4>().0.iter_mut().zip(self.h.iter()) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        let n = self.out_len.min(out.len());
        if let (Some(dst), Some(src)) = (out.get_mut(..n), raw.get(..n)) {
            dst.copy_from_slice(src);
        }
        raw.zeroize();
    }
}

#[inline]
fn blake2s_msg_word(m: &[u32; 16], idx: usize) -> u32 {
    m.get(idx).copied().unwrap_or(0)
}

fn compress_blake2s(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut m = [0u32; 16];
    let (word_chunks, _) = block.as_chunks::<4>();
    for (slot, &chunk) in m.iter_mut().zip(word_chunks) {
        *slot = u32::from_le_bytes(chunk);
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= (t & 0xFFFF_FFFF) as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
    }

    for sigma in BLAKE2S_SIGMA {
        (v[0], v[4], v[8], v[12]) = g(
            v[0],
            v[4],
            v[8],
            v[12],
            blake2s_msg_word(&m, sigma[0]),
            blake2s_msg_word(&m, sigma[1]),
        );
        (v[1], v[5], v[9], v[13]) = g(
            v[1],
            v[5],
            v[9],
            v[13],
            blake2s_msg_word(&m, sigma[2]),
            blake2s_msg_word(&m, sigma[3]),
        );
        (v[2], v[6], v[10], v[14]) = g(
            v[2],
            v[6],
            v[10],
            v[14],
            blake2s_msg_word(&m, sigma[4]),
            blake2s_msg_word(&m, sigma[5]),
        );
        (v[3], v[7], v[11], v[15]) = g(
            v[3],
            v[7],
            v[11],
            v[15],
            blake2s_msg_word(&m, sigma[6]),
            blake2s_msg_word(&m, sigma[7]),
        );
        (v[0], v[5], v[10], v[15]) = g(
            v[0],
            v[5],
            v[10],
            v[15],
            blake2s_msg_word(&m, sigma[8]),
            blake2s_msg_word(&m, sigma[9]),
        );
        (v[1], v[6], v[11], v[12]) = g(
            v[1],
            v[6],
            v[11],
            v[12],
            blake2s_msg_word(&m, sigma[10]),
            blake2s_msg_word(&m, sigma[11]),
        );
        (v[2], v[7], v[8], v[13]) = g(
            v[2],
            v[7],
            v[8],
            v[13],
            blake2s_msg_word(&m, sigma[12]),
            blake2s_msg_word(&m, sigma[13]),
        );
        (v[3], v[4], v[9], v[14]) = g(
            v[3],
            v[4],
            v[9],
            v[14],
            blake2s_msg_word(&m, sigma[14]),
            blake2s_msg_word(&m, sigma[15]),
        );
    }

    for ((h_word, &lo), &hi) in h.iter_mut().zip(v.iter()).zip(v.iter().skip(8)) {
        *h_word ^= lo ^ hi;
    }
    m.zeroize();
    v.zeroize();
}

#[inline]
const fn g(
    mut a: u32,
    mut b: u32,
    mut c: u32,
    mut d: u32,
    x: u32,
    y: u32,
) -> (u32, u32, u32, u32) {
    a = a.wrapping_add(b).wrapping_add(x);
    d = (d ^ a).rotate_right(16);
    c = c.wrapping_add(d);
    b = (b ^ c).rotate_right(12);
    a = a.wrapping_add(b).wrapping_add(y);
    d = (d ^ a).rotate_right(8);
    c = c.wrapping_add(d);
    b = (b ^ c).rotate_right(7);
    (a, b, c, d)
}

/// Computes unkeyed BLAKE2s-256 over two concatenated slices.
#[must_use]
pub fn blake2s_256_two(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut ctx = Blake2s::new_clamped(&[], 32);
    ctx.update(a);
    ctx.update(b);
    let mut out = [0u8; 32];
    ctx.finalize_into(&mut out);
    out
}

/// Computes unkeyed BLAKE2s-256 over a single slice.
#[must_use]
pub fn blake2s_256(data: &[u8]) -> [u8; 32] {
    blake2s_256_two(data, &[])
}

/// Computes keyed BLAKE2s-128 MAC (`mac1`/`mac2`/`cookie` in WireGuard).
#[must_use]
pub fn blake2s_mac_128(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut ctx = Blake2s::new_clamped(key, 16);
    ctx.update(data);
    let mut out = [0u8; 16];
    ctx.finalize_into(&mut out);
    out
}

/// Computes HMAC-BLAKE2s-256 (`RFC 2104` over `BLAKE2s-256` with 64B block size).
#[must_use]
pub fn blake2s_hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hashed = blake2s_256(key);
        k_pad[..32].copy_from_slice(&hashed);
    } else if let Some(dst) = k_pad.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    for ((i_byte, o_byte), &k_byte) in i_pad.iter_mut().zip(&mut o_pad).zip(&k_pad) {
        *i_byte ^= k_byte;
        *o_byte ^= k_byte;
    }
    let inner = blake2s_256_two(&i_pad, data);
    let out = blake2s_256_two(&o_pad, &inner);
    k_pad.zeroize();
    i_pad.zeroize();
    o_pad.zeroize();
    out
}

/// WireGuard 1-output KDF (`KDF1(key, input) -> t0`).
#[must_use]
pub fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut prk = blake2s_hmac(key, input);
    let t0 = blake2s_hmac(&prk, &[0x01]);
    prk.zeroize();
    t0
}

/// WireGuard 2-output KDF (`KDF2(key, input) -> (t0, t1)`).
#[must_use]
pub fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut prk = blake2s_hmac(key, input);
    let t0 = blake2s_hmac(&prk, &[0x01]);
    let mut in1 = [0u8; 33];
    in1[..32].copy_from_slice(&t0);
    in1[32] = 0x02;
    let t1 = blake2s_hmac(&prk, &in1);
    in1.zeroize();
    prk.zeroize();
    (t0, t1)
}

/// WireGuard 3-output KDF (`KDF3(key, input) -> (t0, t1, t2)`).
#[must_use]
pub fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut prk = blake2s_hmac(key, input);
    let t0 = blake2s_hmac(&prk, &[0x01]);
    let mut in1 = [0u8; 33];
    in1[..32].copy_from_slice(&t0);
    in1[32] = 0x02;
    let t1 = blake2s_hmac(&prk, &in1);
    in1[..32].copy_from_slice(&t1);
    in1[32] = 0x03;
    let t2 = blake2s_hmac(&prk, &in1);
    in1.zeroize();
    prk.zeroize();
    (t0, t1, t2)
}

#[inline]
const fn wg_nonce12(counter: u64) -> [u8; 12] {
    let c = counter.to_le_bytes();
    [0, 0, 0, 0, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]
}

/// Encrypts and authenticates `buf[..pt_len]` in place using WireGuard ChaCha20-Poly1305,
/// appending the 16-byte authentication tag (`buf` grows to `pt_len + 16`).
pub fn chacha20_poly1305_seal_in_place(
    key: &[u8; 32],
    nonce: u64,
    ad: &[u8],
    buf: &mut Vec<u8>,
) -> Result<(), WgCryptoError> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| WgCryptoError::AeadFailed)?;
    let aead = LessSafeKey::new(unbound);
    let n = Nonce::assume_unique_for_key(wg_nonce12(nonce));
    aead.seal_in_place_append_tag(n, Aad::from(ad), buf)
        .map_err(|_| WgCryptoError::AeadFailed)
}

/// Decrypts and authenticates `ct_and_tag` using WireGuard ChaCha20-Poly1305, returning plaintext length.
pub fn chacha20_poly1305_open_in_place<'a>(
    key: &[u8; 32],
    nonce: u64,
    ad: &[u8],
    ct_and_tag: &'a mut [u8],
) -> Result<&'a mut [u8], WgCryptoError> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| WgCryptoError::AeadFailed)?;
    let aead = LessSafeKey::new(unbound);
    let n = Nonce::assume_unique_for_key(wg_nonce12(nonce));
    aead.open_in_place(n, Aad::from(ad), ct_and_tag)
        .map_err(|_| WgCryptoError::AeadFailed)
}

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

#[inline]
const fn chacha20_rounds(state: &mut [u32; 16]) {
    let mut i = 0;
    while i < 10 {
        (state[0], state[4], state[8], state[12]) =
            quarter_round(state[0], state[4], state[8], state[12]);
        (state[1], state[5], state[9], state[13]) =
            quarter_round(state[1], state[5], state[9], state[13]);
        (state[2], state[6], state[10], state[14]) =
            quarter_round(state[2], state[6], state[10], state[14]);
        (state[3], state[7], state[11], state[15]) =
            quarter_round(state[3], state[7], state[11], state[15]);
        (state[0], state[5], state[10], state[15]) =
            quarter_round(state[0], state[5], state[10], state[15]);
        (state[1], state[6], state[11], state[12]) =
            quarter_round(state[1], state[6], state[11], state[12]);
        (state[2], state[7], state[8], state[13]) =
            quarter_round(state[2], state[7], state[8], state[13]);
        (state[3], state[4], state[9], state[14]) =
            quarter_round(state[3], state[4], state[9], state[14]);
        i += 1;
    }
}

#[must_use]
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[..4].copy_from_slice(&CHACHA_CONSTANTS);
    let (key_words, _) = key.as_chunks::<4>();
    for (slot, &word) in initial[4..12].iter_mut().zip(key_words) {
        *slot = u32::from_le_bytes(word);
    }
    initial[12] = counter;
    let (nonce_words, _) = nonce.as_chunks::<4>();
    for (slot, &word) in initial[13..16].iter_mut().zip(nonce_words) {
        *slot = u32::from_le_bytes(word);
    }
    let mut work = initial;
    chacha20_rounds(&mut work);
    let mut out = [0u8; 64];
    let (out_chunks, _) = out.as_chunks_mut::<4>();
    for ((dst, &w_word), &init_word) in out_chunks.iter_mut().zip(&work).zip(&initial) {
        *dst = w_word.wrapping_add(init_word).to_le_bytes();
    }
    initial.zeroize();
    work.zeroize();
    out
}

/// Computes HChaCha20 subkey for XChaCha20-Poly1305.
#[must_use]
pub fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> ZeroizingBytes32 {
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&CHACHA_CONSTANTS);
    let (key_words, _) = key.as_chunks::<4>();
    for (slot, &word) in state[4..12].iter_mut().zip(key_words) {
        *slot = u32::from_le_bytes(word);
    }
    let (nonce_words, _) = nonce16.as_chunks::<4>();
    for (slot, &word) in state[12..16].iter_mut().zip(nonce_words) {
        *slot = u32::from_le_bytes(word);
    }
    chacha20_rounds(&mut state);
    let mut out = [0u8; 32];
    let (out_chunks, _) = out.as_chunks_mut::<4>();
    for (dst, &word) in out_chunks
        .iter_mut()
        .zip(state[0..4].iter().chain(&state[12..16]))
    {
        *dst = word.to_le_bytes();
    }
    state.zeroize();
    ZeroizingBytes32(out)
}

/// Applies IETF ChaCha20 keystream starting at `byte_offset` in the stream (matching Go `XORKeyStream`).
pub fn chacha20_xor_at_offset(
    key: &[u8; 32],
    nonce: &[u8; 12],
    byte_offset: usize,
    data: &mut [u8],
) {
    let mut pos = 0usize;
    while pos < data.len() {
        let abs = byte_offset + pos;
        let block_idx = u32::try_from(abs / 64).unwrap_or(u32::MAX);
        let in_block = abs % 64;
        let mut ks = chacha20_block(key, block_idx, nonce);
        let take = (64 - in_block).min(data.len() - pos);
        if let (Some(dst), Some(src)) = (
            data.get_mut(pos..pos + take),
            ks.get(in_block..in_block + take),
        ) {
            for (d, &k) in dst.iter_mut().zip(src.iter()) {
                *d ^= k;
            }
        }
        ks.zeroize();
        pos += take;
    }
}

/// Encrypts `pt` using XChaCha20-Poly1305 (used for WireGuard `MessageCookieReply`).
pub fn xchacha20_poly1305_seal(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    ad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, WgCryptoError> {
    let (n16, tail) = nonce24
        .split_first_chunk::<16>()
        .ok_or(WgCryptoError::InvalidInput)?;
    let n8 = tail
        .first_chunk::<8>()
        .ok_or(WgCryptoError::InvalidInput)?;
    let subkey = hchacha20(key, n16);
    let mut n12 = [0u8; 12];
    n12[4..12].copy_from_slice(n8);
    let unbound =
        UnboundKey::new(&CHACHA20_POLY1305, &subkey.0).map_err(|_| WgCryptoError::AeadFailed)?;
    let aead = LessSafeKey::new(unbound);
    let mut out = pt.to_vec();
    aead.seal_in_place_append_tag(Nonce::assume_unique_for_key(n12), Aad::from(ad), &mut out)
        .map_err(|_| WgCryptoError::AeadFailed)?;
    Ok(out)
}

/// Decrypts `ct_and_tag` using XChaCha20-Poly1305 (used for WireGuard `MessageCookieReply`).
pub fn xchacha20_poly1305_open(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    ad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, WgCryptoError> {
    let (n16, tail) = nonce24
        .split_first_chunk::<16>()
        .ok_or(WgCryptoError::InvalidInput)?;
    let n8 = tail
        .first_chunk::<8>()
        .ok_or(WgCryptoError::InvalidInput)?;
    let subkey = hchacha20(key, n16);
    let mut n12 = [0u8; 12];
    n12[4..12].copy_from_slice(n8);
    let unbound =
        UnboundKey::new(&CHACHA20_POLY1305, &subkey.0).map_err(|_| WgCryptoError::AeadFailed)?;
    let aead = LessSafeKey::new(unbound);
    let mut buf = ct_and_tag.to_vec();
    let pt_len = aead
        .open_in_place(Nonce::assume_unique_for_key(n12), Aad::from(ad), &mut buf)
        .map_err(|_| WgCryptoError::AeadFailed)?
        .len();
    buf.truncate(pt_len);
    Ok(buf)
}

/// Thread-safe monotonic 12-byte TAI64N timestamp clock for WireGuard initiation anti-replay.
#[derive(Debug, Default)]
pub struct Tai64nClock {
    last_secs: AtomicU64,
    last_nanos: AtomicU64,
}

impl Tai64nClock {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_secs: AtomicU64::new(0),
            last_nanos: AtomicU64::new(0),
        }
    }

    /// Generates a strictly monotonic 12-byte TAI64N timestamp.
    #[must_use]
    pub fn now(&self) -> [u8; 12] {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut secs = TAI64_UNIX_OFFSET.saturating_add(now.as_secs());
        let mut nanos = u64::from(now.subsec_nanos());

        let prev_s = self.last_secs.load(Ordering::Acquire);
        let prev_n = self.last_nanos.load(Ordering::Acquire);
        if secs < prev_s || (secs == prev_s && nanos <= prev_n) {
            secs = prev_s;
            nanos = prev_n.saturating_add(1);
            if nanos >= 1_000_000_000 {
                secs = secs.saturating_add(1);
                nanos = 0;
            }
        }
        self.last_secs.store(secs, Ordering::Release);
        self.last_nanos.store(nanos, Ordering::Release);

        let mut out = [0u8; 12];
        out[..8].copy_from_slice(&secs.to_be_bytes());
        let nanos_u32 = u32::try_from(nanos).unwrap_or(0);
        out[8..12].copy_from_slice(&nanos_u32.to_be_bytes());
        out
    }
}

/// Computes domain-separated redacted WireGuard `accountId`:
/// `wireguard:<SHA256("weneed-account-id:wireguard:" || peerPubKey_32B)_hex_12>`.
#[must_use]
pub fn wireguard_account_id(peer_public_key: &[u8; 32]) -> Box<str> {
    use aws_lc_rs::digest::{Context, SHA256};
    use std::fmt::Write as _;

    let mut ctx = Context::new(&SHA256);
    ctx.update(b"weneed-account-id:wireguard:");
    ctx.update(peer_public_key);
    let digest = ctx.finish();
    let mut out = String::with_capacity("wireguard:".len() + 12);
    out.push_str("wireguard:");
    for &b in digest.as_ref().iter().take(6) {
        let _ = write!(&mut out, "{b:02x}");
    }
    out.into_boxed_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2s_256_kat_abc() {
        let digest = blake2s_256(b"abc");
        let expected = [
            0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2, 0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb,
            0x45, 0x2f, 0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29, 0x4d, 0x99, 0x9b, 0x4c,
            0x86, 0x67, 0x59, 0x82,
        ];
        assert_eq!(digest, expected);
    }

    #[test]
    fn xchacha20_poly1305_kat_roundtrip() {
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce24: [u8; 24] = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        ];
        let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct_prefix = [0xbd, 0x6d, 0x17, 0x9d, 0x3e, 0x83, 0xd4, 0x3b];
        let sealed = xchacha20_poly1305_seal(&key, &nonce24, &aad, pt).expect("seal");
        assert_eq!(&sealed[..8], &expected_ct_prefix);
        let opened = xchacha20_poly1305_open(&key, &nonce24, &aad, &sealed).expect("open");
        assert_eq!(opened.as_slice(), pt);
    }

    #[test]
    fn chacha20_incremental_offset_matches_single_stream() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 12];
        let mut full = vec![0xAAu8; 148];
        let mut split = full.clone();
        chacha20_xor_at_offset(&key, &nonce, 0, &mut full);
        chacha20_xor_at_offset(&key, &nonce, 0, &mut split[..4]);
        chacha20_xor_at_offset(&key, &nonce, 4, &mut split[4..]);
        assert_eq!(full, split);
    }

    #[test]
    fn x25519_rejects_zero_sk_and_low_order_pks() {
        assert_eq!(
            WgSecretKey::from_raw_bytes([0u8; 32]).unwrap_err(),
            WgCryptoError::InvalidPrivateKey
        );
        let alice = WgSecretKey::generate().expect("alice");
        for bad in RFC7748_LOW_ORDER_POINTS {
            assert_eq!(
                validate_x25519_public_key(&bad),
                Err(WgCryptoError::LowOrderPublicKey)
            );
            assert_eq!(
                alice.agree(&bad).unwrap_err(),
                WgCryptoError::LowOrderPublicKey
            );
        }
        let bob = WgSecretKey::generate().expect("bob");
        let alice_pk = alice.public_key().expect("alice pk");
        let bob_pk = bob.public_key().expect("bob pk");
        assert_eq!(
            alice.agree(&bob_pk).expect("ab").0,
            bob.agree(&alice_pk).expect("ba").0
        );
    }

    #[test]
    fn tai64n_is_strictly_monotonic() {
        let clock = Tai64nClock::new();
        let t1 = clock.now();
        let t2 = clock.now();
        let t3 = clock.now();
        assert!(t1 < t2);
        assert!(t2 < t3);
    }
}
