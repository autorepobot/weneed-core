// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure-Rust FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256 primitives with
//! explicit big-endian byte conversions and zero C/FFI dependencies.

use zeroize::{Zeroize, Zeroizing};

const INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const ROUND_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming pure-Rust SHA-256 hasher (FIPS 180-4) that zeroizes internal state on drop.
#[derive(Clone)]
pub struct PureSha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bits: u64,
}

impl PureSha256 {
    /// Creates a new SHA-256 hasher initialized to the FIPS 180-4 IV.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            block: [0u8; 64],
            block_len: 0,
            total_bits: 0,
        }
    }

    /// Feeds `data` into the SHA-256 state across arbitrary chunk boundaries.
    pub fn update(&mut self, mut data: &[u8]) {
        let added_bits = u64::try_from(data.len()).unwrap_or(0).wrapping_mul(8);
        self.total_bits = self.total_bits.wrapping_add(added_bits);

        if self.block_len > 0 {
            let need = 64 - self.block_len;
            if data.len() < need {
                self.block[self.block_len..self.block_len + data.len()].copy_from_slice(data);
                self.block_len += data.len();
                return;
            }
            self.block[self.block_len..64].copy_from_slice(&data[..need]);
            compress_block(&mut self.state, &self.block);
            self.block_len = 0;
            data = &data[need..];
        }

        let (full_blocks, remainder) = data.as_chunks::<64>();
        for chunk in full_blocks {
            compress_block(&mut self.state, chunk);
        }

        if !remainder.is_empty() {
            self.block[..remainder.len()].copy_from_slice(remainder);
            self.block_len = remainder.len();
        }
    }

    /// Completes padding and returns the 32-byte big-endian SHA-256 digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 32] {
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            compress_block(&mut self.state, &self.block);
            self.block[..56].fill(0);
        } else {
            self.block[self.block_len..56].fill(0);
        }

        self.block[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
        compress_block(&mut self.state, &self.block);

        let mut out = [0u8; 32];
        for (idx, &word) in self.state.iter().enumerate() {
            out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Default for PureSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PureSha256 {
    fn drop(&mut self) {
        self.state.zeroize();
        self.block.zeroize();
        self.block_len = 0;
        self.total_bits = 0;
    }
}

/// Computes `SHA256(data)` in pure Rust with explicit big-endian word encoding.
#[must_use]
pub fn sha256_pure(data: &[u8]) -> [u8; 32] {
    let mut hasher = PureSha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes `HMAC-SHA256(key, data)` (RFC 2104) in pure Rust with zero heap allocations.
#[must_use]
pub fn hmac_sha256_pure(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if key.len() <= 64 {
        key_block[..key.len()].copy_from_slice(key);
    } else {
        let hashed_key = Zeroizing::new(sha256_pure(key));
        key_block[..32].copy_from_slice(&*hashed_key);
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for idx in 0..64 {
        ipad[idx] ^= key_block[idx];
        opad[idx] ^= key_block[idx];
    }

    let mut inner = PureSha256::new();
    inner.update(&*ipad);
    inner.update(data);
    let inner_digest = Zeroizing::new(inner.finalize());

    let mut outer = PureSha256::new();
    outer.update(&*opad);
    outer.update(&*inner_digest);
    outer.finalize()
}

/// Constant-time slice equality helper used when `aws-lc-rs` is disabled.
#[must_use]
pub fn constant_time_eq_pure(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= core::hint::black_box(a ^ b);
    }
    core::hint::black_box(diff) == 0
}

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut schedule = Zeroizing::new([0u32; 64]);
    for (idx, &word_bytes) in block.as_chunks::<4>().0.iter().enumerate() {
        schedule[idx] = u32::from_be_bytes(word_bytes);
    }
    for idx in 16..64 {
        let w15 = schedule[idx - 15];
        let w2 = schedule[idx - 2];
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        schedule[idx] = schedule[idx - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[idx - 7])
            .wrapping_add(s1);
    }

    let [mut w_a, mut w_b, mut w_c, mut w_d, mut w_e, mut w_f, mut w_g, mut w_h] = *state;
    for idx in 0..64 {
        let sum1 = w_e.rotate_right(6) ^ w_e.rotate_right(11) ^ w_e.rotate_right(25);
        let ch = (w_e & w_f) ^ ((!w_e) & w_g);
        let temp1 = w_h
            .wrapping_add(sum1)
            .wrapping_add(ch)
            .wrapping_add(ROUND_CONSTANTS[idx])
            .wrapping_add(schedule[idx]);
        let sum0 = w_a.rotate_right(2) ^ w_a.rotate_right(13) ^ w_a.rotate_right(22);
        let maj = (w_a & w_b) ^ (w_a & w_c) ^ (w_b & w_c);
        let temp2 = sum0.wrapping_add(maj);

        w_h = w_g;
        w_g = w_f;
        w_f = w_e;
        w_e = w_d.wrapping_add(temp1);
        w_d = w_c;
        w_c = w_b;
        w_b = w_a;
        w_a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(w_a);
    state[1] = state[1].wrapping_add(w_b);
    state[2] = state[2].wrapping_add(w_c);
    state[3] = state[3].wrapping_add(w_d);
    state[4] = state[4].wrapping_add(w_e);
    state[5] = state[5].wrapping_add(w_f);
    state[6] = state[6].wrapping_add(w_g);
    state[7] = state[7].wrapping_add(w_h);
}
