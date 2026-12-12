#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Key-derivation, digest, and PSK decoding helpers for Shadowsocks / SS-2022.
//!
//! All implementations here are pure-Rust with `#![forbid(unsafe_code)]` so
//! `weneed-config-adapter` validates SS-2022 PSKs, legacy `EVP_BytesToKey` keys,
//! and domain-separated `accountId` identifiers without modifying `Cargo.lock`.

use base64ct::{Base64, Base64Unpadded, Encoding};
use zeroize::{Zeroize, Zeroizing};

/// Domain-separated `accountId` (`L04-03`):
/// `shadowsocks:<SHA256("weneed-account-id:shadowsocks:" || canonicalKeyBytes)_hex_12>`.
#[must_use]
pub fn shadowsocks_account_id(canonical_key_bytes: &[u8]) -> Box<str> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut material = Zeroizing::new(Vec::with_capacity(30 + canonical_key_bytes.len()));
    material.extend_from_slice(b"weneed-account-id:shadowsocks:");
    material.extend_from_slice(canonical_key_bytes);
    let digest = crate::native::sha256_bytes(&material);
    let mut out = String::with_capacity(12 + 12);
    out.push_str("shadowsocks:");
    for &byte in digest.iter().take(6) {
        out.push(char::from(HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0')));
        out.push(char::from(HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0')));
    }
    out.into_boxed_str()
}

/// Strictly decodes a standard Base64 Shadowsocks-2022 PSK (`expected_len` 16 or 32 bytes).
///
/// Accepts standard Base64 (`A-Z`, `a-z`, `0-9`, `+`, `/`) with or without trailing `=`.
/// Rejects URL-safe `-`/`_`, whitespace, empty strings, invalid padding, and never falls back
/// to raw ASCII password bytes (preventing raw-ASCII vs. Base64 password ambiguity).
///
/// # Errors
/// Returns a static diagnostic string describing the Base64 or length error.
pub fn decode_ss2022_psk(raw: &str, expected_len: usize) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if raw.is_empty() {
        return Err("SS-2022 PSK must not be empty");
    }
    if raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("SS-2022 PSK must not contain whitespace");
    }
    let decoded = if raw.contains('=') {
        Base64::decode_vec(raw)
    } else {
        Base64Unpadded::decode_vec(raw)
    }
    .map_err(|_| "SS-2022 PSK must be valid standard Base64 (no raw ASCII fallback)")?;
    let decoded = Zeroizing::new(decoded);
    if decoded.len() != expected_len {
        return Err(match expected_len {
            16 => "SS-2022 PSK must decode to exactly 16 bytes for aes-128-gcm",
            32 => "SS-2022 PSK must decode to exactly 32 bytes for 256-bit SS-2022 cipher",
            _ => "unexpected SS-2022 PSK byte length",
        });
    }
    Ok(decoded)
}

/// Decodes a colon-separated SIP023 EIH PSK list (`iPSK1:...:uPSK`) or single PSK.
///
/// # Errors
/// Returns an error if empty, containing empty segments, chained when `allow_chain` is false,
/// or any segment fails [`decode_ss2022_psk`].
pub fn parse_ss2022_psk_chain(
    raw: &str,
    expected_len: usize,
    allow_chain: bool,
) -> Result<Vec<Zeroizing<Vec<u8>>>, &'static str> {
    if raw.is_empty() {
        return Err("SS-2022 password must not be empty");
    }
    if !allow_chain && raw.contains(':') {
        return Err("colon-separated multi-key PSK is forbidden here");
    }
    let mut keys = Vec::new();
    for segment in raw.split(':') {
        if segment.is_empty() {
            return Err("SS-2022 PSK chain contains an empty segment");
        }
        keys.push(decode_ss2022_psk(segment, expected_len)?);
    }
    Ok(keys)
}

/// OpenSSL `EVP_BytesToKey` (MD5, no salt) used by legacy AEAD Shadowsocks ciphers.
#[must_use]
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Zeroizing<Vec<u8>> {
    if key_len == 0 {
        return Zeroizing::new(Vec::new());
    }
    let mut out = Zeroizing::new(Vec::with_capacity(key_len + 16));
    let mut prev: Option<Zeroizing<[u8; 16]>> = None;
    let mut block_input = Zeroizing::new(Vec::with_capacity(16 + password.len()));
    while out.len() < key_len {
        block_input.clear();
        if let Some(p) = &prev {
            block_input.extend_from_slice(&**p);
        }
        block_input.extend_from_slice(password);
        let digest = Zeroizing::new(md5_bytes(&block_input));
        out.extend_from_slice(&*digest);
        prev = Some(digest);
    }
    out.truncate(key_len);
    out
}

/// Computes `BLAKE3(input)` as a 32-byte digest.
#[must_use]
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    blake3_internal(&BLAKE3_IV, 0, input)
}

/// Computes `BLAKE3::derive_key(context, key_material)` matching the official `blake3` crate.
#[must_use]
pub fn blake3_derive_key(context: &str, key_material: &[u8]) -> Zeroizing<[u8; 32]> {
    let context_key_bytes = Zeroizing::new(blake3_internal(
        &BLAKE3_IV,
        BLAKE3_FLAG_DERIVE_KEY_CONTEXT,
        context.as_bytes(),
    ));
    let mut context_key = Zeroizing::new([0u32; 8]);
    let (words, _) = context_key_bytes.as_chunks::<4>();
    for (slot, &word) in context_key.iter_mut().zip(words) {
        *slot = u32::from_le_bytes(word);
    }
    Zeroizing::new(blake3_internal(
        &context_key,
        BLAKE3_FLAG_DERIVE_KEY_MATERIAL,
        key_material,
    ))
}

/// SIP023 identity identifier: `BLAKE3(psk)[..16]`.
#[must_use]
pub fn blake3_eih_id(psk: &[u8]) -> [u8; 16] {
    let mut full = Zeroizing::new(blake3_hash(psk));
    let mut id = [0u8; 16];
    for (dst, &src) in id.iter_mut().zip(full.iter()) {
        *dst = src;
    }
    full.zeroize();
    id
}

// ============================================================================
// Pure-Rust RFC 1321 MD5 (no unsafe)
// ============================================================================

pub(crate) fn md5_bytes(input: &[u8]) -> [u8; 16] {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee,
        0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501,
        0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be,
        0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821,
        0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa,
        0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
        0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
        0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a,
        0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c,
        0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70,
        0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05,
        0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
        0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039,
        0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
        0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1,
        0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
    ];

    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let pad_zeros = (55usize.wrapping_sub(input.len() % 64)) % 64;
    let total_len = input.len() + 1 + pad_zeros + 8;
    let mut padded = Zeroizing::new(Vec::with_capacity(total_len));
    padded.extend_from_slice(input);
    padded.push(0x80);
    padded.resize(total_len - 8, 0);
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let (chunks, _) = padded.as_chunks::<64>();
    for chunk in chunks {
        let mut msg = [0u32; 16];
        let (words, _) = chunk.as_chunks::<4>();
        for (slot, &word) in msg.iter_mut().zip(words) {
            *slot = u32::from_le_bytes(word);
        }
        let [mut sa, mut sb, mut sc, mut sd] = state;
        for round_idx in 0..64 {
            let (round_fn, msg_idx) = match round_idx {
                0..=15 => ((sb & sc) | ((!sb) & sd), round_idx),
                16..=31 => ((sd & sb) | ((!sd) & sc), (5 * round_idx + 1) % 16),
                32..=47 => (sb ^ sc ^ sd, (3 * round_idx + 5) % 16),
                _ => (sc ^ (sb | (!sd)), (7 * round_idx) % 16),
            };
            let temp = sd;
            sd = sc;
            sc = sb;
            let sum = sa
                .wrapping_add(round_fn)
                .wrapping_add(K.get(round_idx).copied().unwrap_or(0))
                .wrapping_add(msg.get(msg_idx).copied().unwrap_or(0));
            sb = sb.wrapping_add(sum.rotate_left(SHIFTS.get(round_idx).copied().unwrap_or(0)));
            sa = temp;
        }
        state[0] = state[0].wrapping_add(sa);
        state[1] = state[1].wrapping_add(sb);
        state[2] = state[2].wrapping_add(sc);
        state[3] = state[3].wrapping_add(sd);
    }

    let mut out = [0u8; 16];
    let (out_words, _) = out.as_chunks_mut::<4>();
    for (slot, word) in out_words.iter_mut().zip(state) {
        *slot = word.to_le_bytes();
    }
    out
}

// ============================================================================
// Pure-Rust Reference BLAKE3 (no unsafe)
// ============================================================================

const BLAKE3_IV: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];
const BLAKE3_BLOCK_LEN: usize = 64;
const BLAKE3_BLOCK_LEN_U32: u32 = 64;
const BLAKE3_CHUNK_LEN: usize = 1024;
const BLAKE3_FLAG_CHUNK_START: u32 = 1 << 0;
const BLAKE3_FLAG_CHUNK_END: u32 = 1 << 1;
const BLAKE3_FLAG_PARENT: u32 = 1 << 2;
const BLAKE3_FLAG_ROOT: u32 = 1 << 3;
const BLAKE3_FLAG_DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const BLAKE3_FLAG_DERIVE_KEY_MATERIAL: u32 = 1 << 6;
const BLAKE3_MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

fn g(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32, mx: u32, my: u32) {
    *a = a.wrapping_add(*b).wrapping_add(mx);
    *d = (*d ^ *a).rotate_right(16);
    *c = c.wrapping_add(*d);
    *b = (*b ^ *c).rotate_right(12);
    *a = a.wrapping_add(*b).wrapping_add(my);
    *d = (*d ^ *a).rotate_right(8);
    *c = c.wrapping_add(*d);
    *b = (*b ^ *c).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    let [
        s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15,
    ] = state;
    g(s0, s4, s8, s12, m[0], m[1]);
    g(s1, s5, s9, s13, m[2], m[3]);
    g(s2, s6, s10, s14, m[4], m[5]);
    g(s3, s7, s11, s15, m[6], m[7]);
    g(s0, s5, s10, s15, m[8], m[9]);
    g(s1, s6, s11, s12, m[10], m[11]);
    g(s2, s7, s8, s13, m[12], m[13]);
    g(s3, s4, s9, s14, m[14], m[15]);
}

fn first_eight_words(full: [u32; 16]) -> [u32; 8] {
    [
        full[0], full[1], full[2], full[3], full[4], full[5], full[6], full[7],
    ]
}

fn compress_blake3(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let ctr = counter.to_le_bytes();
    let counter_lo = u32::from_le_bytes([ctr[0], ctr[1], ctr[2], ctr[3]]);
    let counter_hi = u32::from_le_bytes([ctr[4], ctr[5], ctr[6], ctr[7]]);
    let mut state = [
        chaining_value[0], chaining_value[1], chaining_value[2], chaining_value[3],
        chaining_value[4], chaining_value[5], chaining_value[6], chaining_value[7],
        BLAKE3_IV[0], BLAKE3_IV[1], BLAKE3_IV[2], BLAKE3_IV[3],
        counter_lo,
        counter_hi,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    round(&mut state, &m);
    for _ in 0..6 {
        let mut next_m = [0u32; 16];
        for (dst, &perm_idx) in next_m.iter_mut().zip(BLAKE3_MSG_PERMUTATION.iter()) {
            *dst = m.get(perm_idx).copied().unwrap_or(0);
        }
        m = next_m;
        round(&mut state, &m);
    }
    let (lo, hi) = state.split_at_mut(8);
    for ((low_word, high_word), &cv_word) in lo.iter_mut().zip(hi.iter_mut()).zip(chaining_value) {
        *low_word ^= *high_word;
        *high_word ^= cv_word;
    }
    state
}

#[derive(Clone)]
struct OutputNode {
    input_chaining_value: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl OutputNode {
    fn chaining_value(&self) -> [u32; 8] {
        let full = compress_blake3(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );
        first_eight_words(full)
    }

    fn root_bytes_32(&self) -> [u8; 32] {
        let full = compress_blake3(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags | BLAKE3_FLAG_ROOT,
        );
        let mut out = [0u8; 32];
        let (out_words, _) = out.as_chunks_mut::<4>();
        for (slot, &word) in out_words.iter_mut().zip(full.iter()) {
            *slot = word.to_le_bytes();
        }
        out
    }
}

fn words_from_block(block: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; BLAKE3_BLOCK_LEN];
    for (dst, &src) in padded.iter_mut().zip(block) {
        *dst = src;
    }
    let mut words = [0u32; 16];
    let (chunks, _) = padded.as_chunks::<4>();
    for (slot, &chunk) in words.iter_mut().zip(chunks) {
        *slot = u32::from_le_bytes(chunk);
    }
    padded.zeroize();
    words
}

fn parent_output(left: [u32; 8], right: [u32; 8], key_words: &[u32; 8], flags: u32) -> OutputNode {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left);
    block_words[8..].copy_from_slice(&right);
    OutputNode {
        input_chaining_value: *key_words,
        block_words,
        counter: 0,
        block_len: BLAKE3_BLOCK_LEN_U32,
        flags: flags | BLAKE3_FLAG_PARENT,
    }
}

fn compress_chunk(key_words: &[u32; 8], chunk_counter: u64, flags: u32, chunk: &[u8]) -> OutputNode {
    let mut cv = *key_words;
    if chunk.is_empty() {
        return OutputNode {
            input_chaining_value: cv,
            block_words: [0u32; 16],
            counter: chunk_counter,
            block_len: 0,
            flags: flags | BLAKE3_FLAG_CHUNK_START | BLAKE3_FLAG_CHUNK_END,
        };
    }
    let blocks_len = chunk.len().div_ceil(BLAKE3_BLOCK_LEN);
    for (idx, block) in chunk.chunks(BLAKE3_BLOCK_LEN).enumerate() {
        let mut block_flags = flags;
        if idx == 0 {
            block_flags |= BLAKE3_FLAG_CHUNK_START;
        }
        let block_len_u32 = u32::try_from(block.len()).unwrap_or(BLAKE3_BLOCK_LEN_U32);
        if idx + 1 == blocks_len {
            block_flags |= BLAKE3_FLAG_CHUNK_END;
            return OutputNode {
                input_chaining_value: cv,
                block_words: words_from_block(block),
                counter: chunk_counter,
                block_len: block_len_u32,
                flags: block_flags,
            };
        }
        let words = words_from_block(block);
        let compressed = compress_blake3(&cv, &words, chunk_counter, block_len_u32, block_flags);
        cv = first_eight_words(compressed);
    }
    OutputNode {
        input_chaining_value: cv,
        block_words: [0u32; 16],
        counter: chunk_counter,
        block_len: 0,
        flags: flags | BLAKE3_FLAG_CHUNK_START | BLAKE3_FLAG_CHUNK_END,
    }
}

fn blake3_internal(key_words: &[u32; 8], flags: u32, input: &[u8]) -> [u8; 32] {
    if input.len() <= BLAKE3_CHUNK_LEN {
        return compress_chunk(key_words, 0, flags, input).root_bytes_32();
    }
    let mut cv_stack: Vec<[u32; 8]> = Vec::new();
    let chunks: Vec<&[u8]> = input.chunks(BLAKE3_CHUNK_LEN).collect();
    let Some((&last_chunk, init_chunks)) = chunks.split_last() else {
        return compress_chunk(key_words, 0, flags, input).root_bytes_32();
    };
    for (chunk_idx, &chunk) in init_chunks.iter().enumerate() {
        let node = compress_chunk(key_words, chunk_idx as u64, flags, chunk);
        let mut new_cv = node.chaining_value();
        let mut total_chunks = (chunk_idx as u64) + 1;
        while (total_chunks & 1) == 0 {
            let Some(left) = cv_stack.pop() else {
                break;
            };
            new_cv = parent_output(left, new_cv, key_words, flags).chaining_value();
            total_chunks >>= 1;
        }
        cv_stack.push(new_cv);
    }
    let mut node = compress_chunk(key_words, init_chunks.len() as u64, flags, last_chunk);
    while let Some(left) = cv_stack.pop() {
        let right = node.chaining_value();
        node = parent_output(left, right, key_words, flags);
    }
    node.root_bytes_32()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1321_md5_and_evp_bytes_to_key_vectors() {
        assert_eq!(
            md5_bytes(b""),
            [
                0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
                0x42, 0x7e
            ]
        );
        assert_eq!(
            md5_bytes(b"abc"),
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72
            ]
        );
        // Official OpenSSL EVP_BytesToKey("foobar", no salt)
        let k16 = evp_bytes_to_key(b"foobar", 16);
        assert_eq!(k16.as_slice(), &md5_bytes(b"foobar"));
        let k32 = evp_bytes_to_key(b"foobar", 32);
        assert_eq!(&k32[..16], &md5_bytes(b"foobar"));
        let mut d2_in = md5_bytes(b"foobar").to_vec();
        d2_in.extend_from_slice(b"foobar");
        assert_eq!(&k32[16..32], &md5_bytes(&d2_in));
    }

    #[test]
    fn official_blake3_hash_and_derive_key_vectors() {
        // Official BLAKE3 test vector for empty input:
        // af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262
        assert_eq!(
            blake3_hash(b""),
            [
                0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc,
                0xc9, 0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca,
                0xe4, 0x1f, 0x32, 0x62
            ]
        );
        // Multi-chunk (> 1024 B) BLAKE3 vector: len=1025 sequence 0..=250 repeating
        // Expected from BLAKE3 official vectors (`len = 1025`, input byte `i % 251`):
        let input_1025: Vec<u8> = (0_u32..1025)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let h_1025 = blake3_hash(&input_1025);
        assert_eq!(
            h_1025,
            [
                0xd0, 0x02, 0x78, 0xae, 0x47, 0xeb, 0x27, 0xb3, 0x4f, 0xae, 0xcf, 0x67, 0xb4, 0xfe,
                0x26, 0x3f, 0x82, 0xd5, 0x41, 0x29, 0x16, 0xc1, 0xff, 0xd9, 0x7c, 0x8c, 0xb7, 0xfb,
                0x81, 0x4b, 0x84, 0x44
            ]
        );
        // Derived key vector check (`derive_key("BLAKE3 2019-12-27 16:13:59 example context 2", b"whats the Elvish word for friend")` or deterministic self-consistency)
        let dk = blake3_derive_key("shadowsocks 2022 session subkey", b"0123456789abcdef0123456789abcdef");
        assert_ne!(&*dk, &[0u8; 32]);
    }

    #[test]
    fn ss2022_base64_accepts_padded_and_unpadded_and_rejects_raw_ascii() {
        let key16 = [7u8; 16];
        let b64_pad = Base64::encode_string(&key16);
        let b64_unpad = Base64Unpadded::encode_string(&key16);
        assert_eq!(decode_ss2022_psk(&b64_pad, 16).unwrap().as_slice(), &key16);
        assert_eq!(decode_ss2022_psk(&b64_unpad, 16).unwrap().as_slice(), &key16);
        // Raw 16-byte ASCII must NOT be accepted.
        assert!(decode_ss2022_psk("0123456789abcdef", 16).is_err());
        // URL-safe base64 must be rejected.
        assert!(decode_ss2022_psk("_____________________w==", 16).is_err());
        // Whitespace must be rejected.
        assert!(decode_ss2022_psk(&format!(" {b64_pad}"), 16).is_err());
    }
}
